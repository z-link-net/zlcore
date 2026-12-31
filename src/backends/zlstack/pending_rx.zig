//! 待接收 RX 描述符的分片队列与重放。
const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const event_queue = @import("event_queue.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const EventType = zabi.EventType;

const PendingRxQueue = struct {
    descs: std.ArrayList(ShmDescriptor) = .empty,
    created_at_ms: i64,
    failed: bool = false,
};

/// 分片降低锁竞争。原实现为单全局 mutex + 单 map，所有 IO worker 的（P2-perf）
/// append/replay/cleanup 在同一把锁上串行。改为 8 个 shard：conn_id 经 fmix64
/// 混合后取低位（避免 fd/queue 派生 id 的低位偏斜），mutex 按 cache line 对齐
/// 防 false sharing。跨 shard 聚合走 ctx.pending_rx_count 原子计数；不变量为
/// 各 shard map 条目之和（更新在锁内完成，跨线程读取为弱一致）。entries_full
/// 上限判断因此是软边界（并发 append 可能短暂超限 1 个条目）——强一致需要
/// 退回全局锁，与分片目标矛盾，可接受。
const PENDING_RX_SHARDS = 8;
const PendingRxShard = struct {
    mutex: Mutex align(64) = .{},
    map: std.AutoHashMap(u64, PendingRxQueue),
};

fn pendingRxShardIndex(conn_id: u64) usize {
    var x = conn_id;
    x ^= x >> 33;
    x *%= 0xff51afd7ed558ccd;
    x ^= x >> 29;
    return @intCast(x & (PENDING_RX_SHARDS - 1));
}

/// 显式待接收暂存队列上下文（支持多实例隔离与可重入测试）。
pub const PendingRxContext = struct {
    shards: [PENDING_RX_SHARDS]PendingRxShard = initPendingRxShards(std.heap.c_allocator),
    last_cleanup_ms: std.atomic.Value(i64) = std.atomic.Value(i64).init(0),
    pending_rx_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    descriptor_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    backpressure_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    terminal_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    /// 隔离上下文使用的 SHM/连接依赖句柄。
    shm_ctx: *shm.ShmContext = &shm.default_context,
    conn_ctx: *conn.ConnTableContext = &conn.default_conn_table,

    pub fn init(allocator: std.mem.Allocator) PendingRxContext {
        return .{ .shards = initPendingRxShards(allocator) };
    }
};

pub var default_pending_rx: PendingRxContext = .{};

fn pendingRxShard(ctx: *PendingRxContext, conn_id: u64) *PendingRxShard {
    return &ctx.shards[pendingRxShardIndex(conn_id)];
}

fn initPendingRxShards(allocator: std.mem.Allocator) [PENDING_RX_SHARDS]PendingRxShard {
    var shards: [PENDING_RX_SHARDS]PendingRxShard = undefined;
    for (&shards) |*shard| shard.* = .{
        .map = std.AutoHashMap(u64, PendingRxQueue).init(allocator),
    };
    return shards;
}

/// 热路径时钟统一走 runtime.monotonicNowMs（全仓单一时钟源），避免各模块
/// 各自 clock_gettime 造成口径漂移。
inline fn nowMs() i64 {
    return runtime.monotonicNowMs();
}

pub const AppendResult = enum { queued, registered, blocked };

/// 已排队则转移所有权，阻塞则留在 RX 环中。
/// 在 pending 锁下复查连接表，以覆盖查找后的注册。
pub fn tryAppendPendingRxIn(ctx: *PendingRxContext, conn_id: u64, desc: ShmDescriptor) AppendResult {
    const shard = pendingRxShard(ctx, conn_id);
    shard.mutex.lock();
    defer shard.mutex.unlock();
    if (conn.getConnIn(ctx.conn_ctx, conn_id) != null) return .registered;
    if (shard.map.getPtr(conn_id)) |queue| {
        if (queue.failed) {
            if (desc.len > 0) ctx.shm_ctx.releaseBuffer(desc.buf_index);
            return .queued;
        }
    }
    const header = ctx.shm_ctx.pool_header orelse return .blocked;
    // 用协商的几何参数界定墓碑与零长记录。
    // 到达上限时环保留所有权，直到 accept 释放队列槽位。
    const entries_full = !shard.map.contains(conn_id) and ctx.pending_rx_count.load(.acquire) >= header.ring_capacity;
    const descriptor_limit = @as(usize, header.buffer_count) + header.ring_capacity;
    if (entries_full or ctx.descriptor_count.load(.monotonic) >= descriptor_limit) return blocked(ctx);
    const gop = shard.map.getOrPut(conn_id) catch return blocked(ctx);
    if (!gop.found_existing) gop.value_ptr.* = .{ .created_at_ms = nowMs() };
    gop.value_ptr.descs.append(shard.map.allocator, desc) catch {
        if (!gop.found_existing) _ = shard.map.remove(conn_id);
        return blocked(ctx);
    };
    if (!gop.found_existing) _ = ctx.pending_rx_count.fetchAdd(1, .release);
    _ = ctx.descriptor_count.fetchAdd(1, .monotonic);
    return .queued;
}

fn blocked(ctx: *PendingRxContext) AppendResult {
    _ = ctx.backpressure_count.fetchAdd(1, .monotonic);
    return .blocked;
}

pub fn hasPendingRxIn(ctx: *PendingRxContext, conn_id: u64) bool {
    const shard = pendingRxShard(ctx, conn_id);
    shard.mutex.lock();
    defer shard.mutex.unlock();
    return shard.map.contains(conn_id);
}

pub fn replayPendingRxForConnIn(ctx: *PendingRxContext, conn_id: u64) void {
    replayPendingRxForConnWithAllocatorsIn(ctx, conn_id, std.heap.c_allocator, std.heap.c_allocator);
}

fn replayPendingRxForConnWithAllocatorsIn(ctx: *PendingRxContext, conn_id: u64, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) void {
    if (ctx.pending_rx_count.load(.acquire) == 0) return;
    const shard = pendingRxShard(ctx, conn_id);
    shard.mutex.lock();
    const entry = shard.map.fetchRemove(conn_id) orelse {
        shard.mutex.unlock();
        return;
    };
    var val = entry.value;
    const allocator = shard.map.allocator;
    const c = conn.getConnIn(ctx.conn_ctx, conn_id) orelse {
        _ = ctx.pending_rx_count.fetchSub(1, .release);
        _ = ctx.descriptor_count.fetchSub(val.descs.items.len, .monotonic);
        shard.mutex.unlock();
        releaseDescriptors(ctx, val.descs.items);
        val.descs.deinit(allocator);
        return;
    };
    c.mutex.lock();
    var failed = val.failed or c.rx_failed;
    if (!failed) c.rx_descs.ensureUnusedCapacity(rx_allocator, val.descs.items.len) catch {
        failed = true;
    };
    var has_data = false;
    var close_evt: ?EventType = null;
    if (failed) {
        c.rx_failed = true;
        c.setState(.closed);
        close_evt = .err;
        _ = ctx.terminal_count.fetchAdd(1, .monotonic);
    } else {
        for (val.descs.items) |desc| {
            c.rx_descs.appendAssumeCapacity(desc);
            if (desc.len > 0) {
                has_data = true;
            } else if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                close_evt = .closed;
                c.setState(.closing);
            } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                close_evt = .reset;
                c.setState(.closed);
            } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                close_evt = .err;
                c.setState(.closed);
            }
        }
    }
    const worker = c.owner_worker_id;
    c.mutex.unlock();
    // 保持计数非零并持有 pending 分片锁直到传输完成：
    // 第二个读者不得在该前缀之前追加新数据。
    _ = ctx.pending_rx_count.fetchSub(1, .release);
    _ = ctx.descriptor_count.fetchSub(val.descs.items.len, .monotonic);
    shard.mutex.unlock();
    if (failed) releaseDescriptors(ctx, val.descs.items);
    val.descs.deinit(allocator);
    // 就绪分配失败已安排 ERR。不要为同一重放再排队
    // 一个成功的关闭事件。
    if (has_data and !event_queue.publishRxEvent(worker, .{ .typ = .recv_ready, .conn_id = conn_id }, event_allocator)) return;
    if (close_evt) |evt| _ = event_queue.publishRxEvent(worker, .{ .typ = evt, .conn_id = conn_id }, event_allocator);
}

fn releaseDescriptors(ctx: *PendingRxContext, descs: []const ShmDescriptor) void {
    for (descs) |desc| if (desc.len > 0) {
        ctx.shm_ctx.releaseBuffer(desc.buf_index);
    };
}

pub fn cleanupPendingRxIn(ctx: *PendingRxContext) void {
    cleanupPendingRxAt(ctx, nowMs());
}

fn cleanupPendingRxAt(ctx: *PendingRxContext, now_ms: i64) void {
    if (ctx.pending_rx_count.load(.acquire) == 0) return;
    if (now_ms - ctx.last_cleanup_ms.load(.acquire) < 1000) return;
    ctx.last_cleanup_ms.store(now_ms, .release);
    for (&ctx.shards) |*shard| cleanupShardPendingRx(ctx, shard, now_ms);
}

fn cleanupShardPendingRx(ctx: *PendingRxContext, shard: *PendingRxShard, now_ms: i64) void {
    shard.mutex.lock();
    defer shard.mutex.unlock();
    var it = shard.map.valueIterator();
    while (it.next()) |queue| {
        if (queue.failed or now_ms - queue.created_at_ms <= 1000) continue;
        // 切勿遗忘被丢弃的 TCP 前缀：保留有界墓碑，直到
        // accept 消费它并报告 ERR，而非成功的短流。
        queue.failed = true;
        _ = ctx.descriptor_count.fetchSub(queue.descs.items.len, .monotonic);
        releaseDescriptors(ctx, queue.descs.items);
        queue.descs.deinit(shard.map.allocator);
        queue.descs = .empty;
    }
}

/// 测试/诊断辅助：跨 shard 汇总待回队条目数。
pub fn pendingRxEntryCountIn(ctx: *PendingRxContext) usize {
    var total: usize = 0;
    for (&ctx.shards) |*shard| {
        shard.mutex.lock();
        total += shard.map.count();
        shard.mutex.unlock();
    }
    return total;
}

pub const PendingRxSnapshot = struct {
    created_at_ms: i64,
    failed: bool,
    len: usize,
    capacity: usize,
};

/// 测试辅助：加锁读取某 conn 的 pending 队列快照（值拷贝，不外露内部指针）。
pub fn testPeekPendingRxIn(ctx: *PendingRxContext, conn_id: u64) ?PendingRxSnapshot {
    const shard = pendingRxShard(ctx, conn_id);
    shard.mutex.lock();
    defer shard.mutex.unlock();
    const queue = shard.map.get(conn_id) orelse return null;
    return .{
        .created_at_ms = queue.created_at_ms,
        .failed = queue.failed,
        .len = queue.descs.items.len,
        .capacity = queue.descs.capacity,
    };
}

const PendingRxTestFixture = struct {
    pool: zabi.shm_pool.ShmPool,
    saved_shards: [PENDING_RX_SHARDS]PendingRxShard,
    saved_header: @TypeOf(shm.default_context.pool_header),
    saved_ring: @TypeOf(shm.default_context.rx_ring),
    saved_rx_sub_rings: @TypeOf(shm.default_context.rx_sub_rings),
    saved_udp_sub_rings: @TypeOf(shm.default_context.udp_rx_sub_rings),
    saved_shard_count: usize,
    saved_refs: @TypeOf(shm.default_context.ref_counts),
    saved_free: @TypeOf(shm.default_context.free_stack),
    saved_buffers: @TypeOf(shm.default_context.buffers),
    saved_size: u32,
    saved_buffer_count: u32,
    saved_count: usize,
    saved_descriptors: usize,
    saved_cleanup: i64,
    saved_init: u8,

    fn init(allocator: std.mem.Allocator) !@This() {
        const self = @This(){
            .pool = try zabi.shm_pool.ShmPool.createOrOpen("/dev/shm/zlcore_pending_rx_test", 64, 64, 16, true), // allow-hardcoded: 单元测试固定 SHM 名称
            .saved_shards = default_pending_rx.shards,
            .saved_header = shm.default_context.pool_header,
            .saved_ring = shm.default_context.rx_ring,
            .saved_rx_sub_rings = shm.default_context.rx_sub_rings,
            .saved_udp_sub_rings = shm.default_context.udp_rx_sub_rings,
            .saved_shard_count = shm.default_context.shard_count,
            .saved_refs = shm.default_context.ref_counts,
            .saved_free = shm.default_context.free_stack,
            .saved_buffers = shm.default_context.buffers,
            .saved_size = shm.default_context.buffer_size,
            .saved_buffer_count = shm.default_context.buffer_count,
            .saved_count = default_pending_rx.pending_rx_count.load(.acquire),
            .saved_descriptors = default_pending_rx.descriptor_count.load(.monotonic),
            .saved_cleanup = default_pending_rx.last_cleanup_ms.load(.acquire),
            .saved_init = runtime.default_runtime.init_state.load(.acquire),
        };
        default_pending_rx.shards = initPendingRxShards(allocator);
        default_pending_rx.pending_rx_count.store(0, .release);
        default_pending_rx.descriptor_count.store(0, .monotonic);
        default_pending_rx.last_cleanup_ms.store(0, .release);
        shm.default_context.pool_header = self.pool.header;
        shm.default_context.rx_ring = self.pool.rx_ring.ptr;
        shm.default_context.rx_sub_rings = self.pool.rx_sub_rings.ptr;
        shm.default_context.udp_rx_sub_rings = self.pool.udp_rx_sub_rings.ptr;
        shm.default_context.shard_count = self.pool.header.shard_count;
        shm.default_context.ref_counts = self.pool.ref_counts.ptr;
        shm.default_context.free_stack = self.pool.free_stack.ptr;
        shm.default_context.buffers = self.pool.buffers.ptr;
        shm.default_context.buffer_size = 64;
        shm.default_context.buffer_count = 64;
        runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
        @import("worker_epoll.zig").initTestWorkers();
        return self;
    }

    fn deinit(self: *@This()) void {
        for (&default_pending_rx.shards) |*shard| {
            var it = shard.map.valueIterator();
            while (it.next()) |q| {
                releaseDescriptors(&default_pending_rx, q.descs.items);
                q.descs.deinit(shard.map.allocator);
            }
            shard.map.deinit();
        }
        default_pending_rx.shards = self.saved_shards;
        default_pending_rx.pending_rx_count.store(self.saved_count, .release);
        default_pending_rx.descriptor_count.store(self.saved_descriptors, .monotonic);
        default_pending_rx.last_cleanup_ms.store(self.saved_cleanup, .release);
        shm.default_context.pool_header = self.saved_header;
        shm.default_context.rx_ring = self.saved_ring;
        shm.default_context.rx_sub_rings = self.saved_rx_sub_rings;
        shm.default_context.udp_rx_sub_rings = self.saved_udp_sub_rings;
        shm.default_context.shard_count = self.saved_shard_count;
        shm.default_context.ref_counts = self.saved_refs;
        shm.default_context.free_stack = self.saved_free;
        shm.default_context.buffers = self.saved_buffers;
        shm.default_context.buffer_size = self.saved_size;
        shm.default_context.buffer_count = self.saved_buffer_count;
        runtime.default_runtime.init_state.store(self.saved_init, .release);
        for (&@import("worker_epoll.zig").default_worker_context.states) |*ws| ws.event_queue.deinit(std.heap.c_allocator);
        self.pool.unlink();
        self.pool.close();
    }

    fn descriptor(self: *@This(), id: u64, index: u32) ShmDescriptor {
        self.pool.ref_counts[index].store(2, .release);
        self.pool.buffers[index * 64] = @intCast(index);
        return .{ .conn_id = id, .buf_index = index, .offset = 0, .len = 1, .flags = 0 };
    }
};

fn testConnection(id: u64) conn.Connection {
    return .{ .conn_id = id, .state = .connected, .rx_eventfd = -1, .tx_eventfd = -1, .rx_descs = .empty, .mutex = .{} };
}

fn cleanTestConnection(c: *conn.Connection) void {
    _ = conn.removeConnCached(c.conn_id);
    if (c.partial_desc) |desc| releaseDescriptors(&default_pending_rx, &.{desc});
    releaseDescriptors(&default_pending_rx, c.rx_descs.items[c.rx_head..]);
    c.rx_descs.deinit(std.heap.c_allocator);
}

pub fn tryAppendPendingRx(conn_id: u64, desc: ShmDescriptor) AppendResult {
    return tryAppendPendingRxIn(&default_pending_rx, conn_id, desc);
}

pub fn hasPendingRx(conn_id: u64) bool {
    return hasPendingRxIn(&default_pending_rx, conn_id);
}

pub fn replayPendingRxForConn(conn_id: u64) void {
    replayPendingRxForConnIn(&default_pending_rx, conn_id);
}

pub fn cleanupPendingRx() void {
    cleanupPendingRxIn(&default_pending_rx);
}

pub fn pendingRxEntryCount() usize {
    return pendingRxEntryCountIn(&default_pending_rx);
}

pub fn testPeekPendingRx(conn_id: u64) ?PendingRxSnapshot {
    return testPeekPendingRxIn(&default_pending_rx, conn_id);
}

fn replayPendingRxForConnWithAllocators(conn_id: u64, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) void {
    replayPendingRxForConnWithAllocatorsIn(&default_pending_rx, conn_id, rx_allocator, event_allocator);
}

test "pending_rx: pending RX map and list OOM keep ring ownership and retry without a stream gap" {
    const testing = std.testing;
    for ([_]usize{ 0, 1 }) |fail_index| {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index, .resize_fail_index = 0 });
        var fixture = try PendingRxTestFixture.init(failing.allocator());
        defer fixture.deinit();
        const id: u64 = 0xF300;
        var healthy = testConnection(0xF301);
        try conn.putConnCached(healthy.conn_id, &healthy);
        defer cleanTestConnection(&healthy);
        try testing.expect(fixture.pool.rxPushShard(0, fixture.descriptor(id, 1)));
        try testing.expect(fixture.pool.rxPushShard(0, fixture.descriptor(id, 2)));
        try testing.expect(fixture.pool.rxPushShard(1, fixture.descriptor(healthy.conn_id, 3)));
        try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
        try testing.expectEqual(@as(u64, 0), fixture.pool.rx_sub_rings[0].read_index.load(.acquire));
        for (1..4) |i| try testing.expectEqual(@as(u32, 2), fixture.pool.ref_counts[i].load(.acquire));
        try testing.expect(!healthy.rx_failed);
        try testing.expectEqual(@as(usize, 1), healthy.rx_descs.items.len);
        try testing.expectEqual(@as(usize, 0), default_pending_rx.pending_rx_count.load(.acquire));
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        try testing.expectEqual(@as(usize, 2), event_queue.drainRxRingForWorker(0));
        try testing.expectEqual(@as(u64, 2), fixture.pool.rx_sub_rings[0].read_index.load(.acquire));
        var accepted = testConnection(id);
        try conn.putConnCached(id, &accepted);
        defer cleanTestConnection(&accepted);
        replayPendingRxForConn(id);
        try testing.expect(!accepted.rx_failed);
        try testing.expectEqual(@as(usize, 2), accepted.rx_descs.items.len);
        var byte: [1]u8 = undefined;
        for (1..3) |i| {
            try testing.expectEqual(@as(usize, 1), try @import("transfer.zig").recv(id, &byte));
            try testing.expectEqual(@as(u8, @intCast(i)), byte[0]);
            try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[i].load(.acquire));
        }
        try testing.expectError(error.WouldBlock, @import("transfer.zig").recv(id, &byte));
        try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
        try testing.expectEqual(@as(usize, 0), default_pending_rx.pending_rx_count.load(.acquire));
    }
}

test "pending_rx: pending RX replay OOM preserves existing prefix and delivers one allocation-free ERR" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF310;
    for (2..4) |i| try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, @intCast(i))));
    var accepted = testConnection(id);
    const storage = try std.heap.c_allocator.alloc(ShmDescriptor, 1);
    storage[0] = fixture.descriptor(id, 1);
    accepted.rx_descs = .fromOwnedSlice(storage);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    var failing = testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    replayPendingRxForConnWithAllocators(id, failing.allocator(), failing.allocator());
    try testing.expect(accepted.rx_failed);
    try testing.expectEqual(@as(usize, 1), accepted.rx_descs.items.len);
    for (2..4) |i| try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[i].load(.acquire));
    const event = event_queue.dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
    try testing.expectEqual(EventType.err, event.typ);
    try testing.expectEqual(@as(?u64, id), event.conn_id);
    try testing.expect(event_queue.dequeueLocalEvent(0) == null);
    try testing.expect(fixture.pool.rxPushShard(0, fixture.descriptor(id, 4)));
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[4].load(.acquire));
    var byte: [1]u8 = undefined;
    try testing.expectEqual(@as(usize, 1), try @import("transfer.zig").recv(id, &byte));
    try testing.expectEqual(@as(u8, 1), byte[0]);
    try testing.expectError(error.ConnectionResetByPeer, @import("transfer.zig").recv(id, &byte));
    replayPendingRxForConn(id);
    try testing.expect(event_queue.dequeueLocalEvent(0) == null);
}

test "pending_rx: pending RX timeout retains terminal identity and bounds unknown connection metadata" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF320;
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
    const created = testPeekPendingRx(id).?.created_at_ms;
    cleanupPendingRxAt(&default_pending_rx, created + 1001);
    try testing.expect(hasPendingRx(id));
    try testing.expect(testPeekPendingRx(id).?.failed);
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[1].load(.acquire));
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 2)));
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[2].load(.acquire));
    try testing.expectEqual(@as(usize, 0), default_pending_rx.descriptor_count.load(.monotonic));
    const terminal = ShmDescriptor{ .conn_id = 0, .buf_index = 0, .offset = 0, .len = 0, .flags = ShmDescriptor.FLAG_FIN };
    for (1..fixture.pool.header.ring_capacity) |i| {
        var desc = terminal;
        desc.conn_id = id + i;
        try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(desc.conn_id, desc));
    }
    const extra_id = id + fixture.pool.header.ring_capacity;
    try testing.expect(fixture.pool.rxPushShard(0, .{ .conn_id = extra_id, .buf_index = 0, .offset = 0, .len = 0, .flags = ShmDescriptor.FLAG_FIN }));
    try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(@as(u64, 0), fixture.pool.rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(fixture.pool.header.ring_capacity, pendingRxEntryCount());
    var accepted = testConnection(id);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    replayPendingRxForConn(id);
    try testing.expect(accepted.rx_failed);
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(fixture.pool.header.ring_capacity, pendingRxEntryCount());
    const event = event_queue.dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
    try testing.expectEqual(EventType.err, event.typ);
    try testing.expect(event_queue.dequeueLocalEvent(0) == null);
}

test "pending_rx: pending RX registration handoff replays older data before newly drained data" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF330;
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
    // 注册在其显式重放之前可见。并发排空者
    // 必须先完成该旧前缀，而不是先追加更新的环数据。
    var accepted = testConnection(id);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    const newer = fixture.descriptor(id, 2);
    try testing.expectEqual(AppendResult.registered, tryAppendPendingRx(id, newer));
    try testing.expect(fixture.pool.rxPushShard(0, newer));
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(@as(usize, 2), accepted.rx_descs.items.len);
    try testing.expectEqual(@as(u32, 1), accepted.rx_descs.items[0].buf_index);
    try testing.expectEqual(@as(u32, 2), accepted.rx_descs.items[1].buf_index);
    try testing.expectEqual(@as(usize, 0), default_pending_rx.pending_rx_count.load(.acquire));
    replayPendingRxForConn(id);
    try testing.expectEqual(@as(usize, 2), accepted.rx_descs.items.len);
}

test "pending_rx: pending RX readiness event OOM preserves prefix and overrides queued FIN in both receive APIs" {
    const testing = std.testing;
    const transfer = @import("transfer.zig");
    for ([_]bool{ false, true }) |zero_copy| {
        var fixture = try PendingRxTestFixture.init(testing.allocator);
        defer fixture.deinit();
        const id: u64 = 0xF340;
        try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
        try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, .{
            .conn_id = id,
            .buf_index = 0,
            .offset = 0,
            .len = 0,
            .flags = 0,
        }));
        try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 2)));
        try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, .{
            .conn_id = id,
            .buf_index = 0,
            .offset = 0,
            .len = 0,
            .flags = ShmDescriptor.FLAG_FIN,
        }));
        var accepted = testConnection(id);
        try conn.putConnCached(id, &accepted);
        defer cleanTestConnection(&accepted);
        var failing = testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
        replayPendingRxForConnWithAllocators(id, std.heap.c_allocator, failing.allocator());
        try testing.expect(accepted.rx_failed);
        try testing.expectEqual(@as(usize, 4), accepted.rx_descs.items.len);
        try testing.expectEqual(@as(u32, 2), fixture.pool.ref_counts[1].load(.acquire));
        const event = event_queue.dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
        try testing.expectEqual(EventType.err, event.typ);
        try testing.expect(event_queue.dequeueLocalEvent(0) == null);
        if (zero_copy) {
            for ([_]u8{ 1, 2 }) |expected| {
                const buffer = try transfer.recvZcTcp(id);
                try testing.expectEqualSlices(u8, &.{expected}, buffer.data);
                transfer.releaseZcBuffer(buffer.handle);
            }
            try testing.expectError(error.ConnectionResetByPeer, transfer.recvZcTcp(id));
        } else {
            var byte: [1]u8 = undefined;
            for ([_]u8{ 1, 2 }) |expected| {
                try testing.expectEqual(@as(usize, 1), try transfer.recv(id, &byte));
                try testing.expectEqual(expected, byte[0]);
            }
            try testing.expectError(error.ConnectionResetByPeer, transfer.recv(id, &byte));
        }
        for (1..3) |index| try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[index].load(.acquire));
    }
}

test "pending_rx: pending RX descriptor budget also bounds repeated zero-length records" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF350;
    const desc = ShmDescriptor{ .conn_id = id, .buf_index = 0, .offset = 0, .len = 0, .flags = ShmDescriptor.FLAG_FIN };
    const limit = @as(usize, fixture.pool.header.buffer_count) + fixture.pool.header.ring_capacity;
    for (0..limit) |_| try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, desc));
    try testing.expectEqual(AppendResult.blocked, tryAppendPendingRx(id, desc));
    try testing.expectEqual(limit, default_pending_rx.descriptor_count.load(.monotonic));
    try testing.expect(fixture.pool.rxPushShard(0, desc));
    try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
    var accepted = testConnection(id);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(limit, accepted.rx_descs.items.len);
    try testing.expectEqual(@as(usize, 0), default_pending_rx.descriptor_count.load(.monotonic));
}

test "pending_rx: pending RX ring transaction excludes a competing consumer until commit" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const Probe = struct {
        stage: std.atomic.Value(u8) = .init(0),
        calls: std.atomic.Value(usize) = .init(0),
        consumed: usize = 0,
        fn consume(self: *@This(), desc: ShmDescriptor) bool {
            _ = self.calls.fetchAdd(1, .monotonic);
            self.stage.store(1, .release);
            while (self.stage.load(.acquire) != 2) std.atomic.spinLoopHint();
            shm.shmReleaseBuffer(desc.buf_index);
            return true;
        }
        fn run(self: *@This()) void {
            self.consumed = shm.poolRxConsumeForWorker(0, self, consume);
        }
    };
    var probe = Probe{};
    try testing.expect(fixture.pool.rxPushShard(0, fixture.descriptor(0xF360, 1)));
    const thread = try std.Thread.spawn(.{}, Probe.run, .{&probe});
    while (probe.stage.load(.acquire) != 1) std.atomic.spinLoopHint();
    const read_before = fixture.pool.rx_sub_rings[0].read_index.load(.acquire);
    const competing = shm.poolRxConsumeForWorker(0, &probe, Probe.consume);
    probe.stage.store(2, .release);
    thread.join();
    try testing.expectEqual(@as(u64, 0), read_before);
    try testing.expectEqual(@as(usize, 0), competing);
    try testing.expectEqual(@as(usize, 1), probe.consumed);
    try testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), fixture.pool.rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[1].load(.acquire));
}

test "pending_rx: pending RX list growth OOM keeps its queued prefix and retries the ring suffix" {
    const testing = std.testing;
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PendingRxTestFixture.init(failing.allocator());
    defer fixture.deinit();
    const id: u64 = 0xF370;
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
    const capacity = testPeekPendingRx(id).?.capacity;
    try testing.expect(capacity < fixture.pool.header.buffer_count - 1);
    for (2..capacity + 1) |i| try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, @intCast(i))));
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try testing.expect(fixture.pool.rxPushShard(0, fixture.descriptor(id, @intCast(capacity + 1))));
    try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(capacity, testPeekPendingRx(id).?.len);
    try testing.expectEqual(capacity, default_pending_rx.descriptor_count.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), fixture.pool.rx_sub_rings[0].read_index.load(.acquire));
    for (1..capacity + 2) |i| try testing.expectEqual(@as(u32, 2), fixture.pool.ref_counts[i].load(.acquire));
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    var accepted = testConnection(id);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    replayPendingRxForConn(id);
    try testing.expect(!accepted.rx_failed);
    var byte: [1]u8 = undefined;
    for (1..capacity + 2) |i| {
        try testing.expectEqual(@as(usize, 1), try @import("transfer.zig").recv(id, &byte));
        try testing.expectEqual(@as(u8, @intCast(i)), byte[0]);
        try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[i].load(.acquire));
    }
    try testing.expectError(error.WouldBlock, @import("transfer.zig").recv(id, &byte));
}

test "pending_rx: independent PendingRxContext instances isolate state" {
    const ctx_a = PendingRxContext.init(std.testing.allocator);
    var ctx_b = PendingRxContext.init(std.testing.allocator);

    _ = ctx_b.pending_rx_count.fetchAdd(1, .release);
    try std.testing.expectEqual(@as(usize, 0), ctx_a.pending_rx_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), ctx_b.pending_rx_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), default_pending_rx.pending_rx_count.load(.acquire));
}
