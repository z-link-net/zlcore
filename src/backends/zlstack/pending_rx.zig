const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const event_queue = @import("event_queue.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const EventType = zabi.EventType;

var pending_rx_mutex = Mutex{};
const PendingRxQueue = struct {
    descs: std.ArrayList(ShmDescriptor) = .empty,
    created_at_ms: i64,
    failed: bool = false,
};
var pending_rx = std.AutoHashMap(u64, PendingRxQueue).init(std.heap.c_allocator);
var last_pending_rx_cleanup_ms = std.atomic.Value(i64).init(0);
pub var g_pending_rx_count = std.atomic.Value(usize).init(0);
pub var g_pending_rx_descriptor_count = std.atomic.Value(usize).init(0);
pub var g_pending_rx_backpressure_count = std.atomic.Value(u64).init(0);
pub var g_pending_rx_terminal_count = std.atomic.Value(u64).init(0);

fn nowMs() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), 1_000_000);
}

pub const AppendResult = enum { queued, registered, blocked };

/// queued transfers ownership, blocked leaves it in the RX ring. Recheck the
/// connection table under the pending lock to cover registration after lookup.
pub fn tryAppendPendingRx(conn_id: u64, desc: ShmDescriptor) AppendResult {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();
    if (conn.getConn(conn_id) != null) return .registered;
    if (pending_rx.getPtr(conn_id)) |queue| {
        if (queue.failed) {
            if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
            return .queued;
        }
    }
    const header = shm.g_pool_header orelse return .blocked;
    // Bound both tombstones and zero-length records using negotiated geometry.
    // At the bound the ring retains ownership until accept frees a queue slot.
    const entries_full = !pending_rx.contains(conn_id) and pending_rx.count() >= header.ring_capacity;
    const descriptor_limit = @as(usize, header.buffer_count) + header.ring_capacity;
    if (entries_full or g_pending_rx_descriptor_count.load(.monotonic) >= descriptor_limit) return blocked();
    const gop = pending_rx.getOrPut(conn_id) catch return blocked();
    if (!gop.found_existing) gop.value_ptr.* = .{ .created_at_ms = nowMs() };
    gop.value_ptr.descs.append(pending_rx.allocator, desc) catch {
        if (!gop.found_existing) _ = pending_rx.remove(conn_id);
        return blocked();
    };
    if (!gop.found_existing) _ = g_pending_rx_count.fetchAdd(1, .release);
    _ = g_pending_rx_descriptor_count.fetchAdd(1, .monotonic);
    return .queued;
}

fn blocked() AppendResult {
    _ = g_pending_rx_backpressure_count.fetchAdd(1, .monotonic);
    return .blocked;
}

pub fn hasPendingRx(conn_id: u64) bool {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();
    return pending_rx.contains(conn_id);
}

pub fn replayPendingRxForConn(conn_id: u64) void {
    replayPendingRxForConnWithAllocators(conn_id, std.heap.c_allocator, std.heap.c_allocator);
}

fn replayPendingRxForConnWithAllocators(conn_id: u64, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) void {
    if (g_pending_rx_count.load(.acquire) == 0) return;
    pending_rx_mutex.lock();
    const entry = pending_rx.fetchRemove(conn_id) orelse {
        pending_rx_mutex.unlock();
        return;
    };
    var val = entry.value;
    const allocator = pending_rx.allocator;
    const c = conn.getConn(conn_id) orelse {
        _ = g_pending_rx_count.fetchSub(1, .release);
        _ = g_pending_rx_descriptor_count.fetchSub(val.descs.items.len, .monotonic);
        pending_rx_mutex.unlock();
        releaseDescriptors(val.descs.items);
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
        _ = g_pending_rx_terminal_count.fetchAdd(1, .monotonic);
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
    // Keep the count nonzero and hold pending_mutex until transfer is complete:
    // a second reader must not append new data ahead of this prefix.
    _ = g_pending_rx_count.fetchSub(1, .release);
    _ = g_pending_rx_descriptor_count.fetchSub(val.descs.items.len, .monotonic);
    pending_rx_mutex.unlock();
    if (failed) releaseDescriptors(val.descs.items);
    val.descs.deinit(allocator);
    // A failed readiness allocation already schedules ERR. Do not also queue
    // a successful close event for the same replay after that terminal failure.
    if (has_data and !event_queue.publishRxEvent(worker, .{ .typ = .recv_ready, .conn_id = conn_id }, event_allocator)) return;
    if (close_evt) |evt| _ = event_queue.publishRxEvent(worker, .{ .typ = evt, .conn_id = conn_id }, event_allocator);
}

fn releaseDescriptors(descs: []const ShmDescriptor) void {
    for (descs) |desc| if (desc.len > 0) {
        shm.shmReleaseBuffer(desc.buf_index);
    };
}

pub fn cleanupPendingRx() void {
    cleanupPendingRxAt(nowMs());
}

fn cleanupPendingRxAt(now_ms: i64) void {
    if (g_pending_rx_count.load(.acquire) == 0) return;
    if (now_ms - last_pending_rx_cleanup_ms.load(.acquire) < 1000) return;
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();
    last_pending_rx_cleanup_ms.store(now_ms, .release);
    var it = pending_rx.valueIterator();
    while (it.next()) |queue| {
        if (queue.failed or now_ms - queue.created_at_ms <= 1000) continue;
        // Never forget a discarded TCP prefix: retain a bounded tombstone until
        // accept consumes it and reports ERR instead of a successful short stream.
        queue.failed = true;
        _ = g_pending_rx_descriptor_count.fetchSub(queue.descs.items.len, .monotonic);
        releaseDescriptors(queue.descs.items);
        queue.descs.deinit(pending_rx.allocator);
        queue.descs = .empty;
    }
}

const PendingRxTestFixture = struct {
    const runtime = @import("runtime.zig");
    pool: zabi.shm_pool.ShmPool,
    saved_map: @TypeOf(pending_rx),
    saved_header: @TypeOf(shm.g_pool_header),
    saved_ring: @TypeOf(shm.g_rx_ring),
    saved_refs: @TypeOf(shm.g_ref_counts),
    saved_free: @TypeOf(shm.g_free_stack),
    saved_buffers: @TypeOf(shm.g_buffers),
    saved_size: u32,
    saved_buffer_count: u32,
    saved_count: usize,
    saved_descriptors: usize,
    saved_cleanup: i64,
    saved_init: u8,

    fn init(allocator: std.mem.Allocator) !@This() {
        const self = @This(){
            .pool = try zabi.shm_pool.ShmPool.createOrOpen("/dev/shm/zlcore_pending_rx_test", 64, 64, 16, true),
            .saved_map = pending_rx,
            .saved_header = shm.g_pool_header,
            .saved_ring = shm.g_rx_ring,
            .saved_refs = shm.g_ref_counts,
            .saved_free = shm.g_free_stack,
            .saved_buffers = shm.g_buffers,
            .saved_size = shm.g_buffer_size,
            .saved_buffer_count = shm.g_buffer_count,
            .saved_count = g_pending_rx_count.load(.acquire),
            .saved_descriptors = g_pending_rx_descriptor_count.load(.monotonic),
            .saved_cleanup = last_pending_rx_cleanup_ms.load(.acquire),
            .saved_init = runtime.init_state.load(.acquire),
        };
        pending_rx = .init(allocator);
        g_pending_rx_count.store(0, .release);
        g_pending_rx_descriptor_count.store(0, .monotonic);
        last_pending_rx_cleanup_ms.store(0, .release);
        shm.g_pool_header = self.pool.header;
        shm.g_rx_ring = self.pool.rx_ring.ptr;
        shm.g_ref_counts = self.pool.ref_counts.ptr;
        shm.g_free_stack = self.pool.free_stack.ptr;
        shm.g_buffers = self.pool.buffers.ptr;
        shm.g_buffer_size = 64;
        shm.g_buffer_count = 64;
        runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
        @import("worker_epoll.zig").initTestWorkers();
        return self;
    }

    fn deinit(self: *@This()) void {
        var it = pending_rx.valueIterator();
        while (it.next()) |q| {
            releaseDescriptors(q.descs.items);
            q.descs.deinit(pending_rx.allocator);
        }
        pending_rx.deinit();
        pending_rx = self.saved_map;
        g_pending_rx_count.store(self.saved_count, .release);
        g_pending_rx_descriptor_count.store(self.saved_descriptors, .monotonic);
        last_pending_rx_cleanup_ms.store(self.saved_cleanup, .release);
        shm.g_pool_header = self.saved_header;
        shm.g_rx_ring = self.saved_ring;
        shm.g_ref_counts = self.saved_refs;
        shm.g_free_stack = self.saved_free;
        shm.g_buffers = self.saved_buffers;
        shm.g_buffer_size = self.saved_size;
        shm.g_buffer_count = self.saved_buffer_count;
        runtime.init_state.store(self.saved_init, .release);
        for (&@import("worker_epoll.zig").g_worker_states) |*ws| ws.event_queue.deinit(std.heap.c_allocator);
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
    if (c.partial_desc) |desc| releaseDescriptors(&.{desc});
    releaseDescriptors(c.rx_descs.items[c.rx_head..]);
    c.rx_descs.deinit(std.heap.c_allocator);
}

test "pending RX map and list OOM keep ring ownership and retry without a stream gap" {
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
        try testing.expectEqual(@as(u64, 0), fixture.pool.header.rx_sub_rings[0].read_index.load(.acquire));
        for (1..4) |i| try testing.expectEqual(@as(u32, 2), fixture.pool.ref_counts[i].load(.acquire));
        try testing.expect(!healthy.rx_failed);
        try testing.expectEqual(@as(usize, 1), healthy.rx_descs.items.len);
        try testing.expectEqual(@as(usize, 0), g_pending_rx_count.load(.acquire));
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        try testing.expectEqual(@as(usize, 2), event_queue.drainRxRingForWorker(0));
        try testing.expectEqual(@as(u64, 2), fixture.pool.header.rx_sub_rings[0].read_index.load(.acquire));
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
        try testing.expectEqual(@as(usize, 0), g_pending_rx_count.load(.acquire));
    }
}

test "pending RX replay OOM preserves existing prefix and delivers one allocation-free ERR" {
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

test "pending RX timeout retains terminal identity and bounds unknown connection metadata" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF320;
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
    const created = pending_rx.get(id).?.created_at_ms;
    cleanupPendingRxAt(created + 1001);
    try testing.expect(hasPendingRx(id));
    try testing.expect(pending_rx.get(id).?.failed);
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[1].load(.acquire));
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 2)));
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[2].load(.acquire));
    try testing.expectEqual(@as(usize, 0), g_pending_rx_descriptor_count.load(.monotonic));
    const terminal = ShmDescriptor{ .conn_id = 0, .buf_index = 0, .offset = 0, .len = 0, .flags = ShmDescriptor.FLAG_FIN };
    for (1..fixture.pool.header.ring_capacity) |i| {
        var desc = terminal;
        desc.conn_id = id + i;
        try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(desc.conn_id, desc));
    }
    const extra_id = id + fixture.pool.header.ring_capacity;
    try testing.expect(fixture.pool.rxPushShard(0, .{ .conn_id = extra_id, .buf_index = 0, .offset = 0, .len = 0, .flags = ShmDescriptor.FLAG_FIN }));
    try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(@as(u64, 0), fixture.pool.header.rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(fixture.pool.header.ring_capacity, pending_rx.count());
    var accepted = testConnection(id);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    replayPendingRxForConn(id);
    try testing.expect(accepted.rx_failed);
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(fixture.pool.header.ring_capacity, pending_rx.count());
    const event = event_queue.dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
    try testing.expectEqual(EventType.err, event.typ);
    try testing.expect(event_queue.dequeueLocalEvent(0) == null);
}

test "pending RX registration handoff replays older data before newly drained data" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF330;
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
    // Registration is visible before its explicit replay. A concurrent drainer
    // must finish that old prefix instead of appending newer ring data first.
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
    try testing.expectEqual(@as(usize, 0), g_pending_rx_count.load(.acquire));
    replayPendingRxForConn(id);
    try testing.expectEqual(@as(usize, 2), accepted.rx_descs.items.len);
}

test "pending RX readiness event OOM preserves prefix and overrides queued FIN in both receive APIs" {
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

test "pending RX descriptor budget also bounds repeated zero-length records" {
    const testing = std.testing;
    var fixture = try PendingRxTestFixture.init(testing.allocator);
    defer fixture.deinit();
    const id: u64 = 0xF350;
    const desc = ShmDescriptor{ .conn_id = id, .buf_index = 0, .offset = 0, .len = 0, .flags = ShmDescriptor.FLAG_FIN };
    const limit = @as(usize, fixture.pool.header.buffer_count) + fixture.pool.header.ring_capacity;
    for (0..limit) |_| try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, desc));
    try testing.expectEqual(AppendResult.blocked, tryAppendPendingRx(id, desc));
    try testing.expectEqual(limit, g_pending_rx_descriptor_count.load(.monotonic));
    try testing.expect(fixture.pool.rxPushShard(0, desc));
    try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
    var accepted = testConnection(id);
    try conn.putConnCached(id, &accepted);
    defer cleanTestConnection(&accepted);
    try testing.expectEqual(@as(usize, 1), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(limit, accepted.rx_descs.items.len);
    try testing.expectEqual(@as(usize, 0), g_pending_rx_descriptor_count.load(.monotonic));
}

test "pending RX ring transaction excludes a competing consumer until commit" {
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
    const read_before = fixture.pool.header.rx_sub_rings[0].read_index.load(.acquire);
    const competing = shm.poolRxConsumeForWorker(0, &probe, Probe.consume);
    probe.stage.store(2, .release);
    thread.join();
    try testing.expectEqual(@as(u64, 0), read_before);
    try testing.expectEqual(@as(usize, 0), competing);
    try testing.expectEqual(@as(usize, 1), probe.consumed);
    try testing.expectEqual(@as(usize, 1), probe.calls.load(.monotonic));
    try testing.expectEqual(@as(u64, 1), fixture.pool.header.rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(@as(u32, 1), fixture.pool.ref_counts[1].load(.acquire));
}

test "pending RX list growth OOM keeps its queued prefix and retries the ring suffix" {
    const testing = std.testing;
    var failing = testing.FailingAllocator.init(testing.allocator, .{});
    var fixture = try PendingRxTestFixture.init(failing.allocator());
    defer fixture.deinit();
    const id: u64 = 0xF370;
    try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, 1)));
    const capacity = pending_rx.get(id).?.descs.capacity;
    try testing.expect(capacity < fixture.pool.header.buffer_count - 1);
    for (2..capacity + 1) |i| try testing.expectEqual(AppendResult.queued, tryAppendPendingRx(id, fixture.descriptor(id, @intCast(i))));
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try testing.expect(fixture.pool.rxPushShard(0, fixture.descriptor(id, @intCast(capacity + 1))));
    try testing.expectEqual(@as(usize, 0), event_queue.drainRxRingForWorker(0));
    try testing.expectEqual(capacity, pending_rx.get(id).?.descs.items.len);
    try testing.expectEqual(capacity, g_pending_rx_descriptor_count.load(.monotonic));
    try testing.expectEqual(@as(u64, 0), fixture.pool.header.rx_sub_rings[0].read_index.load(.acquire));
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
