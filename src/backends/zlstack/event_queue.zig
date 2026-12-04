const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const swallowed = @import("../../utils/swallowed.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;
const pending_rx = @import("pending_rx.zig");
const socket_traits = @import("../../traits/socket.zig");

const SocketEvent = socket_traits.SocketEvent;
const EventType = zabi.EventType;
const AsyncEvent = zabi.ipc.AsyncEvent;
const ShmDescriptor = zabi.ipc.ShmDescriptor;

pub var g_rx_queue_oom_count = std.atomic.Value(u64).init(0);
pub var g_rx_error_fallback_count = std.atomic.Value(u64).init(0);

/// Append one descriptor or terminalize the connection on OOM. The caller
/// retains ownership and must release `desc` when this returns false.
fn appendRxDescriptor(c: *conn.Connection, desc: ShmDescriptor, allocator: std.mem.Allocator) bool {
    if (c.rx_failed) return false;
    c.rx_descs.append(allocator, desc) catch {
        _ = g_rx_queue_oom_count.fetchAdd(1, .monotonic);
        c.rx_failed = true;
        c.setState(.closed);
        return false;
    };
    return true;
}

fn releaseRejectedRxDescriptor(desc: ShmDescriptor, ctx: ?*anyopaque, release_buffer: *const fn (?*anyopaque, u32) void) void {
    if (desc.len > 0) release_buffer(ctx, desc.buf_index);
}

fn releaseShmBuffer(_: ?*anyopaque, buf_index: u32) void {
    shm.shmReleaseBuffer(buf_index);
}

pub fn enqueueLocalEventNoWakeIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent) !void {
    return enqueueLocalEventNoWakeWithAllocatorIn(zlctx, worker_id, event, std.heap.c_allocator);
}

pub fn enqueueLocalEventNoWake(worker_id: u16, event: SocketEvent) !void {
    return enqueueLocalEventNoWakeIn(default_zlstack_context, worker_id, event);
}

fn enqueueLocalEventNoWakeWithAllocatorIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) !void {
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    try ws.event_queue.append(allocator, event);
}

pub fn enqueueLocalEventNoWakeWithAllocator(worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) !void {
    return enqueueLocalEventNoWakeWithAllocatorIn(default_zlstack_context, worker_id, event, allocator);
}

pub fn wakeWorkerDirectIn(zlctx: *ZlstackContext, worker_id: u16) void {
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];
    const target_efd = if (ws.queue_eventfd >= 0) ws.queue_eventfd else zlctx.ipc_ctx.queue_eventfd;
    if (target_efd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(target_efd, @ptrCast(&one), @sizeOf(u64));
    }
}

pub fn wakeWorkerDirect(worker_id: u16) void {
    wakeWorkerDirectIn(default_zlstack_context, worker_id);
}

pub fn enqueueLocalEventIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent) !void {
    try enqueueLocalEventNoWakeIn(zlctx, worker_id, event);
    wakeWorkerDirectIn(zlctx, worker_id);
}

pub fn enqueueLocalEvent(worker_id: u16, event: SocketEvent) !void {
    return enqueueLocalEventIn(default_zlstack_context, worker_id, event);
}

/// P0-3 CPU-OPT 2026-09-03: 唤醒目标 worker 的 epoll_wait（写其 queue_eventfd）。
pub fn wakeWorkerIn(zlctx: *ZlstackContext, worker_id: u16) void {
    wakeWorkerDirectIn(zlctx, worker_id);
}

pub fn wakeWorker(worker_id: u16) void {
    wakeWorkerIn(default_zlstack_context, worker_id);
}

pub fn dequeueLocalEventBatchIn(zlctx: *ZlstackContext, worker_id: u16, out: []SocketEvent) usize {
    if (out.len == 0) return 0;
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];

    // Fast path: 无锁探测队列是否为空，且无 pending rx errors 时直接返回 0，消除空转互斥锁开销
    if (@as(*const volatile usize, &ws.event_head).* >= @as(*const volatile usize, &ws.event_queue.items.len).*) {
        if (zlctx.conn_ctx.pending_rx_errors.load(.monotonic) == 0) return 0;
    }

    ws.mutex.lock();
    defer ws.mutex.unlock();

    if (ws.event_head >= ws.event_queue.items.len) {
        ws.event_head = 0;
        ws.event_queue.clearRetainingCapacity();
        const failed_id = conn.takePendingRxErrorIn(zlctx.conn_ctx, actual_id) orelse return 0;
        out[0] = .{ .typ = .err, .conn_id = failed_id };
        return 1;
    }

    const available = ws.event_queue.items.len - ws.event_head;
    const n = @min(available, out.len);
    @memcpy(out[0..n], ws.event_queue.items[ws.event_head .. ws.event_head + n]);
    ws.event_head += n;

    // Compact: 当已消费超过一半时，将剩余元素移到前面
    if (ws.event_head >= ws.event_queue.items.len / 2 and ws.event_head > 0) {
        const remaining = ws.event_queue.items.len - ws.event_head;
        if (remaining > 0) {
            std.mem.copyForwards(SocketEvent, ws.event_queue.items[0..remaining], ws.event_queue.items[ws.event_head..ws.event_queue.items.len]);
        }
        ws.event_queue.items.len = remaining;
        ws.event_head = 0;
    }
    return n;
}

pub fn dequeueLocalEventBatch(worker_id: u16, out: []SocketEvent) usize {
    return dequeueLocalEventBatchIn(default_zlstack_context, worker_id, out);
}

pub fn dequeueLocalEventIn(zlctx: *ZlstackContext, worker_id: u16) ?SocketEvent {
    var ev: [1]SocketEvent = undefined;
    if (dequeueLocalEventBatchIn(zlctx, worker_id, &ev) > 0) return ev[0];
    return null;
}

pub fn dequeueLocalEvent(worker_id: u16) ?SocketEvent {
    return dequeueLocalEventIn(default_zlstack_context, worker_id);
}

pub fn queueAsyncEventIn(zlctx: *ZlstackContext, record: *const ipc.IpcRecord) !void {
    if (record.payload_len != @sizeOf(AsyncEvent) or record.fd_count != 0) return error.InvalidAsyncEvent;
    const event: *align(1) const AsyncEvent = @ptrCast(record.payload[0..@sizeOf(AsyncEvent)].ptr);
    if (!std.mem.allEqual(u8, &event.reserved, 0) or event.event_type != .accept_ready or event.handle == 0) return error.InvalidAsyncEvent;
    // P0-3 2026-09-02: accept_ready 是共享的全局信号（per-listener 布尔合并），
    // 不是 per-conn 事件。原 round-robin 分发到单一 owner 存在映射错位：
    // owner = mixed % g_worker_count，而 decouple 消费侧 shard = worker_id %
    // zlstack_shards_count，两者不同源（且 many_to_many 下有 q_count 偏移），
    // 导致大量 accept_ready 入队到无 worker 消费的槽位（实测 1006 事件仅 303
    // 送达，丢 70%）。改为广播到所有 worker：任一 worker 的 reapOn 都能消费，
    // 彻底消除错位丢失。accept_ready 事件本身极轻量（listener_id 布尔信号），
    // 广播成本可忽略。
    var worker_id: usize = 0;
    while (worker_id < @min(zlctx.worker_ctx.states.len, @max(zlctx.runtime_ctx.worker_count, 16))) : (worker_id += 1) {
        enqueueLocalEventIn(zlctx, @intCast(worker_id), .{
            .typ = .accept_ready,
            .listener_id = event.handle,
        }) catch {
            swallowed.note(.event_enqueue);
        };
    }
}

pub fn queueAsyncEvent(record: *const ipc.IpcRecord) !void {
    return queueAsyncEventIn(default_zlstack_context, record);
}

pub fn testQueueShmEvent(worker_id: u16, event: SocketEvent) !void {
    worker_epoll.initTestWorkers();
    try enqueueLocalEvent(worker_id, event);
}

pub fn drainRxRingIn(zlctx: *ZlstackContext) usize {
    return drainRxRingForWorkerIn(zlctx, null);
}

pub fn drainRxRing() usize {
    return drainRxRingIn(default_zlstack_context);
}

pub fn drainRxRingForWorkerIn(zlctx: *ZlstackContext, caller_worker_id: ?u16) usize {
    return drainRxRingForWorkerWithAllocatorsIn(zlctx, caller_worker_id, std.heap.c_allocator, std.heap.c_allocator);
}

pub fn drainRxRingForWorker(caller_worker_id: ?u16) usize {
    return drainRxRingForWorkerIn(default_zlstack_context, caller_worker_id);
}

/// RX delivery must remain observable even if allocating the event also fails.
/// Preserve queued data, then report the failure with a per-connection marker.
pub fn publishRxEventIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    const queued = enqueueRxEventNoWakeIn(zlctx, worker_id, event, allocator);
    wakeWorkerDirectIn(zlctx, worker_id);
    return queued;
}

pub fn publishRxEvent(worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    return publishRxEventIn(default_zlstack_context, worker_id, event, allocator);
}

fn enqueueRxEventNoWakeIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    enqueueLocalEventNoWakeWithAllocatorIn(zlctx, worker_id, event, allocator) catch {
        if (event.conn_id) |id| {
            if (conn.getConnIn(zlctx.conn_ctx, id)) |c| {
                c.mutex.lock();
                c.rx_failed = true;
                c.setState(.closed);
                c.mutex.unlock();
            }
            if (conn.markPendingRxErrorIn(zlctx.conn_ctx, id, worker_id))
                _ = g_rx_error_fallback_count.fetchAdd(1, .monotonic);
        }
        wakeWorkerDirectIn(zlctx, worker_id);
        return false;
    };
    return true;
}

pub fn enqueueRxEventNoWake(worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    return enqueueRxEventNoWakeIn(default_zlstack_context, worker_id, event, allocator);
}

const RxConsumer = struct {
    zlctx: *ZlstackContext,
    caller_worker_id: ?u16,
    rx_allocator: std.mem.Allocator,
    event_allocator: std.mem.Allocator,
    conn_ctx: *conn.ConnTableContext,
    pending_rx_ctx: *pending_rx.PendingRxContext,
    wake_mask: u128 = 0,
    recent_conns: [64]u64 = [_]u64{0} ** 64,
    recent_count: usize = 0,
    control_retry: bool = false,

    fn consume(self: *@This(), desc: ShmDescriptor) bool {
        if (desc.len == 0 and (desc.flags & (ShmDescriptor.FLAG_CONNECTED | ShmDescriptor.FLAG_SEND_READY) != 0)) {
            const event_type: EventType = if (desc.flags & ShmDescriptor.FLAG_CONNECTED != 0) .connected else .send_ready;
            const target_worker = conn.eventQueueProjectionIn(self.conn_ctx, desc.conn_id);
            enqueueLocalEventNoWakeWithAllocatorIn(self.zlctx, target_worker, .{ .typ = event_type, .conn_id = desc.conn_id }, self.event_allocator) catch {
                // Leave the descriptor at the head of this shard until the
                // event owns it. Later events cannot overtake it.
                self.control_retry = true;
                return false;
            };
            self.noteWake(target_worker);
            return true;
        }

        var c = conn.getConnCachedIn(self.conn_ctx, desc.conn_id);
        if (c == null) {
            const res = pending_rx.tryAppendPendingRxIn(self.pending_rx_ctx, desc.conn_id, desc);
            switch (res) {
                .queued => return true,
                .blocked => return false,
                // Registration may have completed after the first lookup.
                .registered => c = conn.getConnCachedIn(self.conn_ctx, desc.conn_id),
            }
            if (c == null) return false;
        }
        // Finish the pre-registration prefix before appending newer RX data.
        pending_rx.replayPendingRxForConnIn(self.pending_rx_ctx, desc.conn_id);
        const current = c.?;
        current.mutex.lock();
        if (current.rx_failed) {
            current.mutex.unlock();
            releaseRejectedRxDescriptor(desc, null, releaseShmBuffer);
            return true;
        }
        var event_type: EventType = .recv_ready;
        var is_close_event = false;
        var release_desc = false;
        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                event_type = .closed;
                current.setState(.closing);
                is_close_event = true;
            } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                event_type = .reset;
                current.setState(.closed);
                is_close_event = true;
            } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                event_type = .err;
                current.setState(.closed);
                is_close_event = true;
            }
        }
        if (!is_close_event and !appendRxDescriptor(current, desc, self.rx_allocator)) {
            event_type = .err;
            release_desc = desc.len > 0;
            if (!@import("builtin").is_test) {
                std.log.warn("RX descriptor queue OOM; terminating conn_id={} and preserving queued prefix", .{desc.conn_id});
            }
        }
        const owner_worker = current.owner_worker_id;
        current.mutex.unlock();
        if (release_desc) releaseRejectedRxDescriptor(desc, null, releaseShmBuffer);

        var already_enqueued = false;
        if (event_type == .recv_ready) {
            for (self.recent_conns[0..self.recent_count]) |id| {
                if (id == desc.conn_id) {
                    already_enqueued = true;
                    break;
                }
            }
            if (!already_enqueued and self.recent_count < self.recent_conns.len) {
                self.recent_conns[self.recent_count] = desc.conn_id;
                self.recent_count += 1;
            }
        }

        if (!already_enqueued) {
            _ = enqueueRxEventNoWakeIn(self.zlctx, owner_worker, .{ .typ = event_type, .conn_id = desc.conn_id }, self.event_allocator);
            self.noteWake(owner_worker);
        }
        return true;
    }

    fn noteWake(self: *@This(), worker: u16) void {
        if (self.caller_worker_id == null or worker != self.caller_worker_id.?)
            self.wake_mask |= @as(u128, 1) << @intCast(worker % 128);
    }
};

fn drainRxRingForWorkerWithAllocatorsIn(zlctx: *ZlstackContext, caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) usize {
    return drainRxRingDetailedIn(zlctx, caller_worker_id, rx_allocator, event_allocator).consumed;
}

pub fn drainRxRingForWorkerWithAllocators(caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) usize {
    return drainRxRingForWorkerWithAllocatorsIn(default_zlstack_context, caller_worker_id, rx_allocator, event_allocator);
}

pub const RxDrain = struct { consumed: usize = 0, control_retry: bool = false };

pub fn drainRxForWaitIn(zlctx: *ZlstackContext, worker_id: u16) RxDrain {
    return drainRxRingDetailedIn(zlctx, worker_id, std.heap.c_allocator, std.heap.c_allocator);
}

pub fn drainRxForWait(worker_id: u16) RxDrain {
    return drainRxForWaitIn(default_zlstack_context, worker_id);
}

fn drainRxRingDetailedIn(zlctx: *ZlstackContext, caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) RxDrain {
    if (@as(runtime.InitState, @enumFromInt(zlctx.runtime_ctx.init_state.load(.acquire))) != .ready) return .{};
    var consumer = RxConsumer{ .zlctx = zlctx, .caller_worker_id = caller_worker_id, .rx_allocator = rx_allocator, .event_allocator = event_allocator, .conn_ctx = zlctx.conn_ctx, .pending_rx_ctx = zlctx.pending_rx_ctx };
    var count: usize = 0;
    while (true) {
        const consumed = shm.poolRxConsumeForWorkerIn(zlctx.shm_ctx, caller_worker_id, &consumer, RxConsumer.consume);
        if (consumed == 0) break;
        _ = stats.ipc_rx_pop_count.fetchAdd(consumed, .monotonic);
        count += consumed;
        for (0..128) |bit| {
            if (consumer.wake_mask & (@as(u128, 1) << @intCast(bit)) != 0)
                wakeWorkerDirectIn(zlctx, @intCast(bit));
        }
        consumer.wake_mask = 0;
        consumer.recent_count = 0;
    }
    return .{ .consumed = count, .control_retry = consumer.control_retry };
}

pub fn drainRxRingDetailed(caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) RxDrain {
    return drainRxRingDetailedIn(default_zlstack_context, caller_worker_id, rx_allocator, event_allocator);
}

test "event_queue: RX queue OOM preserves prefix and rejects later descriptors" {
    const testing = std.testing;
    var c = conn.Connection{
        .conn_id = 12,
        .state = .connected,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .rx_descs = .empty,
        .mutex = .{},
    };
    defer c.rx_descs.deinit(testing.allocator);

    const prefix = ShmDescriptor{ .conn_id = 12, .buf_index = 4, .offset = 0, .len = 32, .flags = 0 };
    const single_capacity = try testing.allocator.alloc(ShmDescriptor, 1);
    single_capacity[0] = prefix;
    c.rx_descs = std.ArrayList(ShmDescriptor).fromOwnedSlice(single_capacity);
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    const incoming = ShmDescriptor{ .conn_id = 12, .buf_index = 5, .offset = 0, .len = 48, .flags = 0 };
    try testing.expect(!appendRxDescriptor(&c, incoming, failing.allocator()));
    try testing.expect(c.rx_failed);
    try testing.expectEqual(conn.ConnState.closed, c.getState());
    try testing.expectEqual(@as(usize, 1), c.rx_descs.items.len);
    try testing.expectEqual(prefix.buf_index, c.rx_descs.items[0].buf_index);
    var release_count: usize = 0;
    const spy = struct {
        fn release(ctx: ?*anyopaque, _: u32) void {
            const count: *usize = @ptrCast(@alignCast(ctx.?));
            count.* += 1;
        }
    };
    releaseRejectedRxDescriptor(incoming, @ptrCast(&release_count), spy.release);

    const later = ShmDescriptor{ .conn_id = 12, .buf_index = 6, .offset = 0, .len = 64, .flags = 0 };
    try testing.expect(!appendRxDescriptor(&c, later, testing.allocator));
    releaseRejectedRxDescriptor(later, @ptrCast(&release_count), spy.release);
    try testing.expectEqual(@as(usize, 1), c.rx_descs.items.len);
    try testing.expectEqual(@as(usize, 2), release_count);
    releaseRejectedRxDescriptor(.{ .conn_id = 12, .buf_index = 7, .offset = 0, .len = 0, .flags = 0 }, @ptrCast(&release_count), spy.release);
    try testing.expectEqual(@as(usize, 2), release_count);
}

test "event_queue: ERR allocation fallback has one slot per live connection without a fixed queue limit" {
    worker_epoll.initTestWorkers();
    var connections: [130]conn.Connection = undefined;
    var inserted: usize = 0;
    defer for (connections[0..inserted]) |*c| {
        _ = conn.removeConn(c.conn_id);
    };
    var failing = std.testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    for (&connections, 0..) |*c, index| {
        const id: u64 = 0x10000 + index;
        c.* = .{ .conn_id = id, .state = .closed, .rx_failed = true, .rx_eventfd = -1, .tx_eventfd = -1, .rx_descs = .empty, .mutex = .{} };
        try conn.putConn(id, c);
        inserted += 1;
        try std.testing.expectError(error.OutOfMemory, enqueueLocalEventNoWakeWithAllocator(0, .{ .typ = .err, .conn_id = id }, failing.allocator()));
        try std.testing.expect(conn.markPendingRxError(id, 0));
        try std.testing.expect(!conn.markPendingRxError(id, 0));
    }
    var seen = [_]bool{false} ** connections.len;
    for (0..connections.len) |_| {
        const event = dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
        try std.testing.expectEqual(EventType.err, event.typ);
        const index = event.conn_id.? - 0x10000;
        try std.testing.expect(index < seen.len);
        try std.testing.expect(!seen[index]);
        seen[index] = true;
    }
    try std.testing.expect(dequeueLocalEvent(0) == null);
    // Closing an undelivered failure clears its marker before pool reuse.
    try std.testing.expect(conn.markPendingRxError(connections[0].conn_id, 0));
    _ = conn.removeConn(connections[0].conn_id);
    try std.testing.expect(dequeueLocalEvent(0) == null);
}

test "event_queue: real SHM ring drain returns rejected OOM descriptors exactly once" {
    const testing = std.testing;
    const path = "/dev/shm/zlcore_rx_oom_ring_test";
    var pool = try zabi.shm_pool.ShmPool.createOrOpen(path, 8, 64, 16, true);
    defer {
        pool.unlink();
        pool.close();
    }
    const saved = .{ shm.default_context.pool_header, shm.default_context.rx_ring, shm.default_context.ref_counts, shm.default_context.free_stack };
    const saved_state = runtime.default_runtime.init_state.load(.acquire);
    defer {
        shm.default_context.pool_header = saved[0];
        shm.default_context.rx_ring = saved[1];
        shm.default_context.ref_counts = saved[2];
        shm.default_context.free_stack = saved[3];
        runtime.default_runtime.init_state.store(saved_state, .release);
    }
    shm.default_context.pool_header = pool.header;
    shm.default_context.rx_ring = pool.rx_ring.ptr;
    shm.default_context.ref_counts = pool.ref_counts.ptr;
    shm.default_context.free_stack = pool.free_stack.ptr;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    worker_epoll.initTestWorkers();
    const id: u64 = 0xAABB;
    var c = conn.Connection{ .conn_id = id, .state = .connected, .rx_eventfd = -1, .tx_eventfd = -1, .rx_descs = .empty, .mutex = .{} };
    const storage = try std.heap.c_allocator.alloc(ShmDescriptor, 1);
    storage[0] = .{ .conn_id = id, .buf_index = 1, .offset = 0, .len = 8, .flags = 0 };
    c.rx_descs = .fromOwnedSlice(storage);
    defer c.rx_descs.deinit(std.heap.c_allocator);
    try conn.putConnCached(id, &c);
    defer _ = conn.removeConnCached(id);
    // A second retained reference keeps returns out of the client's local
    // magazine, so the actual shared refcounts prove one release per record.
    for (1..4) |index| pool.ref_counts[index].store(2, .release);
    for (2..4) |index| try testing.expect(pool.rxPushShard(0, .{
        .conn_id = id,
        .buf_index = @intCast(index),
        .offset = 0,
        .len = 8,
        .flags = 0,
    }));
    var failing = testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    const before = g_rx_queue_oom_count.load(.monotonic);
    try testing.expectEqual(@as(usize, 2), drainRxRingForWorkerWithAllocators(0, failing.allocator(), failing.allocator()));
    try testing.expectEqual(before + 1, g_rx_queue_oom_count.load(.monotonic));
    try testing.expect(c.rx_failed);
    try testing.expectEqual(@as(usize, 1), c.rx_descs.items.len);
    try testing.expectEqual(@as(u32, 2), pool.ref_counts[1].load(.acquire));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[2].load(.acquire));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[3].load(.acquire));
    const event = dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
    try testing.expectEqual(EventType.err, event.typ);
    try testing.expectEqual(@as(?u64, id), event.conn_id);
    try testing.expect(dequeueLocalEvent(0) == null);
    try testing.expectEqual(@as(usize, 0), drainRxRingForWorkerWithAllocators(0, failing.allocator(), failing.allocator()));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[2].load(.acquire));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[3].load(.acquire));
    releaseShmBuffer(null, c.rx_descs.items[0].buf_index);
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[1].load(.acquire));
}

// ==== P1-4 盲区确定性单测（2026-10-27 第二轮评估）====

test "event_queue: local event queue round-trips FIFO and resets cursor after full drain" {
    const testing = std.testing;
    const w: u16 = 0;
    const actual = runtime.getActualWorkerIdIn(&runtime.default_runtime, w);
    const ws = &worker_epoll.g_worker_states[actual % worker_epoll.g_worker_states.len];

    // 清空残留（含上一轮可能留下的 pending ERR 标记，避免兜底路径污染首条断言）。
    _ = conn.takePendingRxError(actual);
    while (dequeueLocalEvent(w) != null) {}

    try enqueueLocalEventNoWake(w, .{ .typ = .recv_ready, .conn_id = 97001 });
    try enqueueLocalEventNoWake(w, .{ .typ = .send_ready, .conn_id = 97002 });

    const e1 = dequeueLocalEvent(w) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, e1.typ);
    try testing.expectEqual(@as(u64, 97001), e1.conn_id.?);
    const e2 = dequeueLocalEvent(w) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 97002), e2.conn_id.?);

    // 队列排空：head 追平 len → 触发 clearRetainingCapacity 压实并复位游标，
    // 随后走 takePendingRxError 兜底（未标记 → null）。
    try testing.expectEqual(@as(?SocketEvent, null), dequeueLocalEvent(w));
    try testing.expectEqual(@as(usize, 0), ws.event_head);
    try testing.expectEqual(@as(usize, 0), ws.event_queue.items.len);

    // 压实后仍可继续收放（游标复位没有破坏队列复用）。
    try enqueueLocalEventNoWake(w, .{ .typ = .closed, .conn_id = 97003 });
    const e3 = dequeueLocalEvent(w) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 97003), e3.conn_id.?);
    _ = conn.takePendingRxError(actual);
    while (dequeueLocalEvent(w) != null) {}
}

test "event_queue: SHM control edges retain the ring suffix and retry in order" {
    const testing = std.testing;
    var path_buffer: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buffer, "/dev/shm/zlcore_control_edge_retry_{d}", .{std.os.linux.getpid()});
    var pool = try zabi.shm_pool.ShmPool.createOrOpen(path, 8, 64, 16, true);
    defer {
        pool.unlink();
        pool.close();
    }
    const saved_header = shm.default_context.pool_header;
    const saved_ring = shm.default_context.rx_ring;
    const saved_state = runtime.default_runtime.init_state.load(.acquire);
    defer {
        shm.default_context.pool_header = saved_header;
        shm.default_context.rx_ring = saved_ring;
        runtime.default_runtime.init_state.store(saved_state, .release);
    }
    shm.default_context.pool_header = pool.header;
    shm.default_context.rx_ring = pool.rx_ring.ptr;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    worker_epoll.initTestWorkers();

    const id: u64 = 0xAABB;
    const worker = conn.eventQueueProjection(id);
    const actual = runtime.getActualWorkerIdIn(&runtime.default_runtime, worker);
    const ws = &worker_epoll.g_worker_states[actual % worker_epoll.g_worker_states.len];
    defer ws.event_queue.deinit(std.heap.c_allocator);
    for ([_]u32{ ShmDescriptor.FLAG_CONNECTED, ShmDescriptor.FLAG_SEND_READY }) |flag| {
        try testing.expect(pool.rxPushShard(0, .{ .conn_id = id, .buf_index = 0, .offset = 0, .len = 0, .flags = flag }));
    }
    var failing = testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    const blocked = drainRxRingDetailed(worker, std.heap.c_allocator, failing.allocator());
    try testing.expectEqual(@as(usize, 0), blocked.consumed);
    try testing.expect(blocked.control_retry);
    try testing.expect(shm.rxRingHasPending());
    try testing.expect(dequeueLocalEvent(worker) == null);
    const retried = drainRxForWait(worker);
    try testing.expectEqual(@as(usize, 2), retried.consumed);
    try testing.expect(!retried.control_retry);
    try testing.expectEqual(EventType.connected, (dequeueLocalEvent(worker) orelse return error.ExpectedConnected).typ);
    try testing.expectEqual(EventType.send_ready, (dequeueLocalEvent(worker) orelse return error.ExpectedSendReady).typ);
    try testing.expect(dequeueLocalEvent(worker) == null);
    try testing.expect(!shm.rxRingHasPending());
}
