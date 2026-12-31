//! Shard-Direct copy TX 发布（P3 D3.2）。
//!
//! App worker 在已协商的独立 region 中按 per-(worker, shard) SPSC lane 发布
//! copy TX 提交，daemon 的 AppShard 直接消费；不再写入旧 App SHM TX ring。

const std = @import("std");
const zabi = @import("zlstack_abi");
const shm = @import("shm.zig");
const sd = zabi.shard_direct_shm;

const WakeTestProbe = struct {
    threadlocal var calls: usize = 0;
    threadlocal var last_result: usize = 0;
};

pub const Route = struct {
    worker: u16,
    shard: u16,
    lane_index: usize,
};

pub fn isAttached(shm_ctx: *const shm.ShmContext) bool {
    return shm_ctx.shard_direct_region != null and shm_ctx.shard_direct_layout != null;
}

/// 每线程采样计数：仅 1/64 的提交写入单调时钟，控制 D3.7 排队年龄采样开销。
threadlocal var tx_timestamp_tick: u32 = 0;
/// 线程本地 full-barrier 字：Zig 0.16 无独立 @fence 内建，用 seq_cst
/// 原子 RMW 提供屏障且不触碰共享 cacheline（x86 编译为本地 xchg）。
threadlocal var local_fence_word: std.atomic.Value(u8) = std.atomic.Value(u8).init(0);

inline fn fullFence() void {
    _ = local_fence_word.swap(0, .seq_cst);
}

fn monotonicNowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn laneIndex(layout: sd.Layout, worker: u16, shard: u16) usize {
    return (@as(usize, worker) * @as(usize, layout.shard_count) + @as(usize, shard)) * 2 +
        @intFromEnum(sd.LaneKind.app_tx_submit);
}

/// 解析当前线程（worker）与连接所属 AppShard 对应的 TX lane。
/// 未知 worker/连接路由返回 null，调用方必须拒绝而不是回退旧 ring。
pub fn routeFor(shm_ctx: *const shm.ShmContext, conn_shard: u16) ?Route {
    const layout = shm_ctx.shard_direct_layout orelse return null;
    const worker: u16 = shm.tl_worker_id orelse 0;
    if (worker >= layout.worker_count) return null;
    if (conn_shard >= layout.shard_count) return null;
    return .{
        .worker = worker,
        .shard = conn_shard,
        .lane_index = laneIndex(layout, worker, conn_shard),
    };
}

fn pushSubmit(
    shm_ctx: *const shm.ShmContext,
    route: Route,
    conn_id: u64,
    buf_index: u32,
    offset: u32,
    len: u32,
    flags: u16,
    generation: u32,
    kind: sd.SubmitKind,
) bool {
    const layout = shm_ctx.shard_direct_layout orelse return false;
    const region = shm_ctx.shard_direct_region orelse return false;
    if (route.lane_index >= layout.lane_count) return false;
    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    const capacity: u64 = lane.capacity;
    if (capacity == 0) return false;
    const w = lane.write_index.load(.monotonic);
    const r = lane.read_index.load(.acquire);
    if (w -% r >= capacity) return false;
    const slot = sd.slotDescPtr(region, layout, route.lane_index, w);
    slot.* = .{
        .conn_id = conn_id,
        .submit_seq = @truncate(w),
        .generation = generation,
        .buf_index = buf_index,
        .buf_offset = offset,
        .len = len,
        .worker_index = route.worker,
        .shard_index = route.shard,
        .flags = flags,
        .kind = @intFromEnum(kind),
    };
    tx_timestamp_tick +%= 1;
    if ((tx_timestamp_tick & 63) == 0) slot.setEnqueueNs(monotonicNowNs());
    // release 发布描述符与 write_index；消费者 acquire 读取 write_index。
    lane.write_index.store(w + 1, .release);
    return true;
}

/// Shard-Direct：直接唤醒目标 AppShard worker。生产者仅在目标 worker
/// 睡眠位已发布时对共享唤醒字做非 private futex WAKE，跳过旧共享
/// app_tx_eventfd → IO worker → wakeAppWorkers 的唤醒链。
pub fn wakeShardIfSleeping(shm_ctx: *const shm.ShmContext, shard: u16) void {
    const layout = shm_ctx.shard_direct_layout orelse return;
    const region = shm_ctx.shard_direct_region orelse return;
    const pool_header = shm_ctx.pool_header orelse return;
    const bit = zabi.shm_pool.ShmWakeFlags.appWorkerSleepingBit(shard) orelse return;
    // The common response path runs while the AppShard is awake. Avoid the
    // thread-local seq_cst fence in that case. The worker's sleep handshake
    // rechecks published lane work after setting the sleeping bit, so a
    // producer that observes the awake state cannot create a lost wake.
    if ((pool_header.flags.load(.acquire) & bit) == 0) return;
    // 与消费者 sleeping 位发布构成 Dekker 顺序：确保前面 lane 描述符/
    // write_index 发布在读取 sleeping 位之前对消费者可见。
    fullFence();
    const flags = pool_header.flags.load(.seq_cst);
    if ((flags & bit) == 0) return;
    const seq = sd.shardWakeSeqPtr(region, layout, shard) orelse return;
    _ = seq.fetchAdd(1, .release);
    // 独立 claimed 可被上一睡眠周期的迟到生产者污染；推进 seq 后必须 WAKE。
    const result = std.os.linux.futex(
        @ptrCast(&seq.raw),
        .{ .cmd = .WAKE, .private = false },
        1,
        .{ .val2 = 0 },
        null,
        0,
    );
    if (@import("builtin").is_test) {
        WakeTestProbe.calls += 1;
        WakeTestProbe.last_result = result;
    }
}

/// 向 lane 发布一条 copy TX 提交；lane 满返回 false（调用方归还 buffer 并
/// 返回 WouldBlock）。单生产者 SPSC：仅由拥有该 worker 身份的线程调用。
pub fn pushCopy(
    shm_ctx: *const shm.ShmContext,
    route: Route,
    conn_id: u64,
    buf_index: u32,
    offset: u32,
    len: u32,
    flags: u16,
) bool {
    return pushSubmit(shm_ctx, route, conn_id, buf_index, offset, len, flags, 0, .copy_tx);
}

/// D4.2: 向 lane 发布 lent TX 提交（UMEM chunk 序号 + 借出代次）。
/// generation 存入描述符 `generation` 字段，flags 只保留 FLAG_LENT 低 16 位。
pub fn pushLent(
    shm_ctx: *const shm.ShmContext,
    route: Route,
    conn_id: u64,
    chunk_idx: u32,
    offset: u32,
    len: u32,
    generation: u32,
) bool {
    if (generation == 0 or generation > 0x00FF_FFFF) return false;
    return pushSubmit(
        shm_ctx,
        route,
        conn_id,
        chunk_idx,
        offset,
        len,
        @intCast(zabi.ipc.ShmDescriptor.FLAG_LENT),
        generation,
        .lent_tx,
    );
}

fn initTestRegion(region: []u8, layout: sd.Layout, generation: u64) void {
    const header: *sd.ShardDirectRegionHeader = @ptrCast(@alignCast(region.ptr));
    sd.initHeader(header, 1, generation, layout);
    for (0..layout.lane_count) |lane_index| {
        const lane = sd.laneControlPtr(region, layout, lane_index);
        lane.* = .{
            .capacity = layout.ring_capacity,
            .mask = layout.ring_mask,
            .epoch = generation,
        };
    }
}

test "shard_direct_tx: pushCopy publishes copy descriptor with release ordering" {
    const layout = try sd.computeLayout(2, 2, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 9);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 1;

    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const route = routeFor(&ctx, 1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 1), route.worker);
    try std.testing.expectEqual(@as(u16, 1), route.shard);
    try std.testing.expectEqual(@as(usize, (1 * 2 + 1) * 2), route.lane_index);

    tx_timestamp_tick = 63;
    try std.testing.expect(pushCopy(&ctx, route, 0x1234, 7, 3, 11, 0));
    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    try std.testing.expectEqual(@as(u64, 0), lane.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    const desc = sd.slotDescPtr(region, layout, route.lane_index, 0);
    try std.testing.expectEqual(@as(u64, 0x1234), desc.conn_id);
    try std.testing.expectEqual(@as(u32, 7), desc.buf_index);
    try std.testing.expectEqual(@as(u32, 3), desc.buf_offset);
    try std.testing.expectEqual(@as(u32, 11), desc.len);
    try std.testing.expectEqual(@as(u16, 1), desc.worker_index);
    try std.testing.expectEqual(@as(u16, 1), desc.shard_index);
    try std.testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.copy_tx)), desc.kind);
    try std.testing.expect(desc.enqueueNs() != 0);
}

test "shard_direct_tx: full lane backpressures and wraps after consumer release" {
    const layout = try sd.computeLayout(1, 1, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 5);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 0;

    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const route = routeFor(&ctx, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(pushCopy(&ctx, route, 1, 1, 0, 1, 0));
    try std.testing.expect(pushCopy(&ctx, route, 2, 2, 0, 1, 0));
    try std.testing.expect(!pushCopy(&ctx, route, 3, 3, 0, 1, 0));

    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    lane.read_index.store(1, .release);
    try std.testing.expect(pushCopy(&ctx, route, 4, 4, 0, 1, 0));
    const wrapped = sd.slotDescPtr(region, layout, route.lane_index, 2);
    try std.testing.expectEqual(@as(u64, 4), wrapped.conn_id);
}

test "shard_direct_tx: unknown worker or shard route is rejected" {
    const layout = try sd.computeLayout(1, 2, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 1);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    shm.tl_worker_id = 1;
    try std.testing.expect(routeFor(&ctx, 0) == null);
    shm.tl_worker_id = 0;
    try std.testing.expect(routeFor(&ctx, 0) != null);
    try std.testing.expect(routeFor(&ctx, 2) == null);
}
test "shard_direct_tx: direct wake only signals a sleeping target shard" {
    WakeTestProbe.calls = 0;
    const layout = try sd.computeLayout(1, 2, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 4);
    var pool_header = std.mem.zeroes(zabi.shm_pool.ShmPoolHeader);
    var ctx = shm.ShmContext{
        .pool_header = &pool_header,
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const wake0 = sd.shardWakeSeqPtr(region, layout, 0) orelse return error.TestUnexpectedResult;
    const wake1 = sd.shardWakeSeqPtr(region, layout, 1) orelse return error.TestUnexpectedResult;
    wakeShardIfSleeping(&ctx, 1);
    try std.testing.expectEqual(@as(u32, 0), wake1.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), WakeTestProbe.calls);

    const sleep_bit = zabi.shm_pool.ShmWakeFlags.appWorkerSleepingBit(1) orelse return error.TestUnexpectedResult;
    _ = pool_header.flags.fetchOr(sleep_bit, .seq_cst);
    wakeShardIfSleeping(&ctx, 1);
    try std.testing.expectEqual(@as(u32, 1), wake1.load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), wake0.load(.acquire));
    const claimed1 = sd.shardWakeClaimedPtr(region, layout, 1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 0), claimed1.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), WakeTestProbe.calls);
    try std.testing.expectEqual(@as(usize, 0), WakeTestProbe.last_result);
    // ABI 保留字段即使已有旧认领，也不能抑制实际的共享 futex WAKE。
    claimed1.store(1, .release);
    wakeShardIfSleeping(&ctx, 1);
    try std.testing.expectEqual(@as(u32, 2), wake1.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), claimed1.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), WakeTestProbe.calls);
    try std.testing.expectEqual(@as(usize, 0), WakeTestProbe.last_result);
    _ = pool_header.flags.fetchAnd(~sleep_bit, .seq_cst);
    wakeShardIfSleeping(&ctx, 1);
    try std.testing.expectEqual(@as(u32, 2), wake1.load(.acquire));
    try std.testing.expectEqual(@as(usize, 2), WakeTestProbe.calls);
    try std.testing.expectEqual(@as(u32, 1), claimed1.load(.acquire));
}

test "shard_direct_tx: late claim from previous sleep cannot suppress next wake" {
    WakeTestProbe.calls = 0;
    const layout = try sd.computeLayout(1, 1, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 4);
    var pool_header = std.mem.zeroes(zabi.shm_pool.ShmPoolHeader);
    var ctx = shm.ShmContext{
        .pool_header = &pool_header,
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const seq = sd.shardWakeSeqPtr(region, layout, 0) orelse return error.TestUnexpectedResult;
    const claimed = sd.shardWakeClaimedPtr(region, layout, 0) orelse return error.TestUnexpectedResult;
    const sleep_bit = zabi.shm_pool.ShmWakeFlags.appWorkerSleepingBit(0) orelse return error.TestUnexpectedResult;
    _ = pool_header.flags.fetchOr(sleep_bit, .seq_cst);
    // 旧 P1 在 seq++ 后暂停；消费者处理其工作并重新登记睡眠，吸收该 seq。
    _ = seq.fetchAdd(1, .release);
    _ = pool_header.flags.fetchAnd(~sleep_bit, .seq_cst);
    claimed.store(0, .release);
    _ = pool_header.flags.fetchOr(sleep_bit, .seq_cst);
    const observed = seq.load(.acquire);
    // P1 跨周期迟到认领，其 WAKE 早于 WAIT，不会留下可供下次使用的通知。
    try std.testing.expectEqual(@as(u32, 0), claimed.swap(1, .acq_rel));
    try std.testing.expectEqual(@as(usize, 0), std.os.linux.futex(
        @ptrCast(&seq.raw),
        .{ .cmd = .WAKE, .private = false },
        1,
        .{ .val2 = 0 },
        null,
        0,
    ));
    try std.testing.expectEqual(observed, seq.load(.acquire));
    // P2 必须真正调用 WAKE；仅推进 seq 无法唤醒已经进入内核的 waiter。
    wakeShardIfSleeping(&ctx, 0);
    try std.testing.expectEqual(observed + 1, seq.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), WakeTestProbe.calls);
    try std.testing.expectEqual(@as(usize, 0), WakeTestProbe.last_result);
    try std.testing.expectEqual(@as(u32, 1), claimed.load(.acquire));
}

test "shard_direct_tx: pushLent publishes lent descriptor carrying generation" {
    const layout = try sd.computeLayout(1, 1, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 3);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 0;

    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const route = routeFor(&ctx, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!pushLent(&ctx, route, 9, 4096, 0, 32, 0));
    try std.testing.expect(pushLent(&ctx, route, 9, 4096, 0, 32, 7));
    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    try std.testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    const desc = sd.slotDescPtr(region, layout, route.lane_index, 0);
    try std.testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.lent_tx)), desc.kind);
    try std.testing.expectEqual(@as(u32, 4096), desc.buf_index);
    try std.testing.expectEqual(@as(u32, 7), desc.generation);
    try std.testing.expectEqual(@as(u16, @intCast(zabi.ipc.ShmDescriptor.FLAG_LENT)), desc.flags);
    try std.testing.expectEqual(@as(u64, 9), desc.conn_id);
}

const SharedWakeTest = struct {
    pool_header: zabi.shm_pool.ShmPoolHeader,
    proceed: std.atomic.Value(u32) = .init(0),
    armed: std.atomic.Value(u32) = .init(0),
    consumed: std.atomic.Value(u32) = .init(0),
    payload: [64]u8 = @splat(0),

    fn pausePoll() void {
        // 仅让出轮询 CPU；成功由共享状态、wchan 和 WAKE 返回值决定。
        const delay = std.os.linux.timespec{ .sec = 0, .nsec = 100_000 };
        _ = std.os.linux.nanosleep(&delay, null);
    }

    fn waitValue(value: *std.atomic.Value(u32), expected: u32) !void {
        const deadline = monotonicNowNs() + 3 * std.time.ns_per_s;
        while (value.load(.acquire) != expected) {
            if (monotonicNowNs() >= deadline) return error.TestSharedStateTimeout;
            pausePoll();
        }
    }

    fn waitBlocked(child: std.os.linux.pid_t, armed: *std.atomic.Value(u32), cycle: u32) !void {
        const linux = std.os.linux;
        var path_buf: [64]u8 = undefined;
        const path = try std.fmt.bufPrintZ(&path_buf, "/proc/{d}/wchan", .{child});
        const opened = linux.openat(linux.AT.FDCWD, path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(opened) != .SUCCESS) return error.TestWchanOpenFailed;
        const fd: i32 = @intCast(opened);
        defer _ = linux.close(fd);
        const deadline = monotonicNowNs() + 3 * std.time.ns_per_s;
        while (monotonicNowNs() < deadline) {
            var buf: [128]u8 = undefined;
            const n = linux.pread(fd, &buf, buf.len, 0);
            if (linux.errno(n) != .SUCCESS) return error.TestWchanReadFailed;
            if (armed.load(.acquire) == cycle and std.mem.indexOf(u8, buf[0..n], "futex") != null) return;
            pausePoll();
        }
        return error.TestBlockedWaiterTimeout;
    }

    fn reap(child: std.os.linux.pid_t) !u32 {
        const linux = std.os.linux;
        const deadline = monotonicNowNs() + 3 * std.time.ns_per_s;
        while (monotonicNowNs() < deadline) {
            var status: u32 = 0;
            const result = linux.waitpid(child, &status, linux.W.NOHANG);
            switch (linux.errno(result)) {
                .SUCCESS => if (result != 0) return status,
                .INTR => continue,
                else => return error.TestWaitFailed,
            }
            pausePoll();
        }
        return error.TestChildExitTimeout;
    }

    fn consume(shared: *SharedWakeTest, region: []u8, layout: sd.Layout) !void {
        const linux = std.os.linux;
        const seq = sd.shardWakeSeqPtr(region, layout, 0) orelse return error.TestMissingSeq;
        const claimed = sd.shardWakeClaimedPtr(region, layout, 0) orelse return error.TestMissingClaim;
        const sleep_bit = zabi.shm_pool.ShmWakeFlags.appWorkerSleepingBit(0) orelse return error.TestMissingSleepBit;
        const lane = sd.laneControlPtr(region, layout, 0);
        for (1..33) |iteration| {
            const cycle: u32 = @intCast(iteration);
            try waitValue(&shared.proceed, cycle);
            const observed = seq.load(.acquire);
            claimed.store(0, .release);
            _ = shared.pool_header.flags.fetchOr(sleep_bit, .seq_cst);
            fullFence();
            if (lane.write_index.load(.acquire) != cycle - 1) return error.TestLaneNotEmpty;
            shared.armed.store(cycle, .release);
            const timeout = linux.timespec{ .sec = 3, .nsec = 0 };
            const result = linux.futex(@ptrCast(&seq.raw), .{ .cmd = .WAIT, .private = false }, observed, .{ .timeout = &timeout }, null, 0);
            if (linux.errno(result) != .SUCCESS) return error.TestSharedWaitFailed;
            _ = shared.pool_header.flags.fetchAnd(~sleep_bit, .seq_cst);
            if (seq.load(.acquire) != cycle) return error.TestWakeSeqMismatch;
            if (lane.write_index.load(.acquire) != cycle) return error.TestPublishNotVisible;
            const desc = sd.slotDescPtr(region, layout, 0, cycle - 1);
            if (desc.conn_id != 0x1234 + cycle or desc.submit_seq != cycle - 1 or
                desc.buf_index != cycle or desc.buf_offset != 0 or desc.len != shared.payload.len or
                desc.worker_index != 0 or desc.shard_index != 0 or desc.kind != @intFromEnum(sd.SubmitKind.copy_tx))
                return error.TestDescriptorMismatch;
            for (shared.payload, 0..) |byte, index| {
                if (byte != @as(u8, @truncate(iteration * 7 + index))) return error.TestPayloadNotVisible;
            }
            lane.read_index.store(cycle, .release);
            shared.consumed.store(cycle, .release);
        }
    }
};

test "shard_direct_tx: memfd cross-process blocked shared futex wake and payload over 32 cycles" {
    const linux = std.os.linux;
    const layout = try sd.computeLayout(1, 1, 2);
    const shared_offset = std.mem.alignForward(usize, layout.total_size, @alignOf(SharedWakeTest));
    const mapped_size = shared_offset + @sizeOf(SharedWakeTest);
    const created = linux.memfd_create("shard-direct-wake-test", linux.MFD.CLOEXEC);
    if (linux.errno(created) != .SUCCESS) return error.TestMemfdFailed;
    const fd: i32 = @intCast(created);
    defer _ = linux.close(fd);
    if (linux.errno(linux.ftruncate(fd, @intCast(mapped_size))) != .SUCCESS) return error.TestTruncateFailed;
    const mapped = linux.mmap(null, mapped_size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
    if (linux.errno(mapped) != .SUCCESS) return error.TestMapFailed;
    const memory: [*]align(4096) u8 = @ptrFromInt(mapped);
    defer _ = linux.munmap(memory, mapped_size);
    const region = memory[0..layout.total_size];
    initTestRegion(region, layout, 1);
    const shared: *SharedWakeTest = @ptrCast(@alignCast(memory + shared_offset));
    shared.* = .{ .pool_header = std.mem.zeroes(zabi.shm_pool.ShmPoolHeader) };
    var ctx = shm.ShmContext{
        .pool_header = &shared.pool_header,
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const seq = sd.shardWakeSeqPtr(region, layout, 0) orelse return error.TestUnexpectedResult;
    const claimed = sd.shardWakeClaimedPtr(region, layout, 0) orelse return error.TestUnexpectedResult;
    const child = linux.fork();
    if (linux.errno(child) != .SUCCESS) return error.TestForkFailed;
    if (child == 0) {
        SharedWakeTest.consume(shared, region, layout) catch linux.exit_group(1);
        linux.exit_group(0);
    }
    const pid: linux.pid_t = @intCast(child);
    var reaped = false;
    defer if (!reaped) {
        // 任意父进程断言失败都先终止子进程，再有界回收，不能留下 waiter。
        _ = linux.kill(pid, .KILL);
        _ = SharedWakeTest.reap(pid) catch |err| @panic(@errorName(err));
    };
    WakeTestProbe.calls = 0;
    for (1..33) |iteration| {
        const cycle: u32 = @intCast(iteration);
        shared.proceed.store(cycle, .release);
        try SharedWakeTest.waitBlocked(pid, &shared.armed, cycle);
        // 模拟上一周期迟到的 claimed；即使为 1，已阻塞 waiter 仍必须被唤醒。
        claimed.store(1, .release);
        for (&shared.payload, 0..) |*byte, index| byte.* = @truncate(iteration * 7 + index);
        try std.testing.expect(pushCopy(&ctx, .{ .worker = 0, .shard = 0, .lane_index = 0 }, 0x1234 + cycle, cycle, 0, shared.payload.len, 0));
        wakeShardIfSleeping(&ctx, 0);
        try std.testing.expectEqual(@as(usize, 1), WakeTestProbe.last_result);
        try SharedWakeTest.waitValue(&shared.consumed, cycle);
        try std.testing.expectEqual(cycle, seq.load(.acquire));
        try std.testing.expectEqual(@as(u32, 1), claimed.load(.acquire));
        try std.testing.expectEqual(@as(u64, 0), shared.pool_header.flags.load(.acquire));
        // 消费者在 proceed 握手前保持 awake，验证此路径既不写 seq 也不调用 WAKE。
        wakeShardIfSleeping(&ctx, 0);
        try std.testing.expectEqual(cycle, seq.load(.acquire));
        try std.testing.expectEqual(@as(usize, cycle), WakeTestProbe.calls);
    }
    const status = try SharedWakeTest.reap(pid);
    reaped = true;
    try std.testing.expect(linux.W.IFEXITED(status));
    try std.testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(status));
}
