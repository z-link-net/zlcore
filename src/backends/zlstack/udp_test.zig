// udp_test.zig — 从 udp.zig 拆分出的单测套件。

const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const runtime = @import("runtime.zig");
const ipc = @import("ipc.zig");
const ipc_client = @import("ipc_client.zig");
const transfer = @import("transfer.zig");
const stats = @import("stats.zig");
const udp = @import("udp.zig");
const udp_lease = @import("udp_lease.zig");

// ==== P1-3 盲区确定性单测：UDP 热日志采样 / socket 引用计数生命周期 ====

test "udp: batch rejects oversized datagram before acquiring a buffer" {
    const testing = std.testing;
    const handle: udp.UdpHandle = 777002;
    const sock = try udp.UdpSocket.create(handle, 4444);
    {
        errdefer udp.releaseSock(sock);
        udp.default_udp_table.mutex.lock();
        defer udp.default_udp_table.mutex.unlock();
        try udp.default_udp_table.sockets.put(handle, sock);
    }
    defer {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(handle);
        udp.default_udp_table.mutex.unlock();
        const idx = udp.udpCacheIdx(handle);
        udp.default_udp_table.cache[idx].handle.store(0, .release);
        udp.default_udp_table.cache[idx].sock.store(0, .monotonic);
        udp.releaseSock(sock);
    }
    const old_buffers = shm.default_context.buffers;
    const old_size = shm.default_context.buffer_size;
    const old_count = shm.default_context.buffer_count;
    defer {
        shm.default_context.buffers = old_buffers;
        shm.default_context.buffer_size = old_size;
        shm.default_context.buffer_count = old_count;
    }
    var backing: [8]u8 = undefined;
    shm.default_context.buffers = &backing;
    shm.default_context.buffer_size = backing.len;
    shm.default_context.buffer_count = 1;
    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
    const Datagram = struct { data: []const u8, dst: Destination };
    const messages = [_]Datagram{.{ .data = "123456789", .dst = .{ .family = .ipv4, .ip = 1, .port = 80 } }};
    try testing.expectEqual(@as(usize, 0), udp.udpSendBatch(handle, &messages));
    try testing.expectError(error.MessageTooLong, udp.udpSendTo(handle, 1, 80, "123456789"));
}

test "udp: batch transfers only the pushed prefix and preserves caller buffers on full ring" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const handle: udp.UdpHandle = 777003;
    const sock = try udp.UdpSocket.create(handle, 4444);
    {
        errdefer udp.releaseSock(sock);
        udp.default_udp_table.mutex.lock();
        defer udp.default_udp_table.mutex.unlock();
        try udp.default_udp_table.sockets.put(handle, sock);
    }
    defer {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(handle);
        udp.default_udp_table.mutex.unlock();
        const idx = udp.udpCacheIdx(handle);
        udp.default_udp_table.cache[idx].handle.store(0, .release);
        udp.default_udp_table.cache[idx].sock.store(0, .monotonic);
        udp.releaseSock(sock);
    }

    const saved_shm = shm.default_context;
    const saved_tx_fd = ipc.default_ipc.app_tx_eventfd;
    const header = try allocator.create(shm.ShmPoolHeader);
    defer allocator.destroy(header);
    const free_stack = try allocator.alloc(u32, 64);
    defer allocator.free(free_stack);
    const refs = try allocator.alloc(std.atomic.Value(u32), 64);
    defer allocator.free(refs);
    const backing = try allocator.alloc(u8, 64 * 8);
    defer allocator.free(backing);
    var ring: [2]shm.ShmSlot = undefined;
    defer {
        _ = shm.shmDrainLocalMagazine();
        shm.default_context = saved_shm;
        ipc.default_ipc.app_tx_eventfd = saved_tx_fd;
    }
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 64;
    header.buffer_size = 8;
    header.ring_capacity = 2;
    header.ring_mask = 1;
    header.free_stack_top = 63;
    for (1..64) |i| free_stack[i - 1] = @intCast(i);
    for (refs) |*ref| ref.* = .init(0);
    for (&ring, 0..) |*slot, i| {
        slot.* = .{ .sequence = .init(i), .desc = undefined };
    }
    shm.default_context = .{
        .pool_header = header,
        .tx_ring = &ring,
        .ref_counts = refs.ptr,
        .free_stack = free_stack.ptr,
        .buffers = backing.ptr,
        .buffer_size = 8,
        .buffer_count = 64,
    };
    ipc.default_ipc.app_tx_eventfd = -1;

    // A sender may stop polling while another thread closes this socket. The
    // successful batch must publish its notification before the sender exits.
    const raw_eventfd = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw_eventfd));
    const eventfd: i32 = @intCast(raw_eventfd);
    defer _ = std.os.linux.close(eventfd);
    transfer.flushPendingTxNotify();
    sock.tx_eventfd.store(eventfd, .release);

    const borrowed = udp.udpAllocTxBuffer() orelse return error.TestUnexpectedResult;
    const borrowed_idx: u32 = @intCast((@intFromPtr(borrowed.ptr) - @intFromPtr(backing.ptr)) / 8);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 62), header.free_stack_top);
    udp.udpReleaseTxBuffer(borrowed[1..]);
    udp.udpReleaseTxBuffer(borrowed[0..4]);
    const borrowed_offset = @intFromPtr(borrowed.ptr) - @intFromPtr(backing.ptr);
    udp.udpReleaseTxBuffer(backing[borrowed_offset + 1 ..][0..8]);
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());

    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
    const Datagram = struct { data: []const u8, dst: Destination };
    const dst = Destination{ .family = .ipv4, .ip = 1, .port = 80 };
    const reserved = [_]Datagram{.{ .data = backing[0..3], .dst = dst }};
    try testing.expectEqual(@as(usize, 0), udp.udpSendBatch(handle, &reserved));
    try testing.expectEqual(@as(u64, 0), header.tx_write_index.load(.acquire));
    shm.default_context.buffer_size = 0;
    const empty = [_]Datagram{.{ .data = backing[0..0], .dst = dst }};
    try testing.expectEqual(@as(usize, 0), udp.udpSendBatch(handle, &empty));
    shm.default_context.buffer_size = 8;
    const msgs = [_]Datagram{
        .{ .data = borrowed[0..3], .dst = dst },
        .{ .data = "second", .dst = dst },
        .{ .data = "third", .dst = dst },
    };
    try testing.expectEqual(@as(usize, 2), udp.udpSendBatch(handle, &msgs));
    var notification: u64 = 0;
    const read_result = std.os.linux.read(eventfd, @ptrCast(&notification), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(read_result));
    try testing.expectEqual(@as(u64, 1), notification);
    try testing.expectEqual(@as(u64, 2), header.tx_write_index.load(.acquire));
    try testing.expectEqual(borrowed_idx, ring[0].desc.buf_index);
    try testing.expectEqualStrings("second", backing[ring[1].desc.buf_index * 8 ..][0..6]);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 61), header.free_stack_top);

    // The daemon owns the pushed prefix; only its completion releases it.
    shm.shmReleaseBuffer(ring[0].desc.buf_index);
    shm.shmReleaseBuffer(ring[1].desc.buf_index);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);

    header.tx_write_index.store(0, .release);
    header.tx_read_index.store(0, .release);
    for (&ring, 0..) |*slot, i| slot.sequence.store(i, .release);
    try testing.expectEqual(@as(usize, 1), try udp.udpSendTo(handle, 1, 80, "x"));
    notification = 0;
    const single_read = std.os.linux.read(eventfd, @ptrCast(&notification), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(single_read));
    try testing.expectEqual(@as(u64, 1), notification);
    shm.shmReleaseBuffer(ring[0].desc.buf_index);
    _ = shm.shmDrainLocalMagazine();
    header.tx_write_index.store(0, .release);
    header.tx_read_index.store(0, .release);
    for (&ring, 0..) |*slot, i| slot.sequence.store(i, .release);
    const once = udp.udpAllocTxBuffer() orelse return error.TestUnexpectedResult;
    _ = shm.shmDrainLocalMagazine();
    const repeated = [_]Datagram{
        .{ .data = once[0..2], .dst = dst },
        .{ .data = once[0..2], .dst = dst },
        .{ .data = "after", .dst = dst },
    };
    try testing.expectEqual(@as(usize, 1), udp.udpSendBatch(handle, &repeated));
    try testing.expectEqual(@as(u64, 1), header.tx_write_index.load(.acquire));
    shm.shmReleaseBuffer(ring[0].desc.buf_index);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);

    header.tx_write_index.store(2, .release);
    header.tx_read_index.store(0, .release);
    const pending = udp.udpAllocTxBuffer() orelse return error.TestUnexpectedResult;
    _ = shm.shmDrainLocalMagazine();
    const full_msgs = [_]Datagram{
        .{ .data = pending[0..2], .dst = dst },
        .{ .data = "copy", .dst = dst },
    };
    try testing.expectEqual(@as(usize, 0), udp.udpSendBatch(handle, &full_msgs));
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 62), header.free_stack_top);
    udp.udpReleaseTxBuffer(pending);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);
}

test "P1-3: udp.sampleHotLog emits first occurrence then every 1024th" {
    const testing = std.testing;
    var ctr = std.atomic.Value(u64).init(0);
    try testing.expect(udp.sampleHotLog(&ctr)); // n == 0
    var i: u64 = 1;
    while (i < 1024) : (i += 1) {
        try testing.expect(!udp.sampleHotLog(&ctr));
    }
    try testing.expect(udp.sampleHotLog(&ctr)); // n == 1024
}

test "P1-3: udp sock refcount lifecycle across cached acquire paths" {
    const testing = std.testing;
    const handle: udp.UdpHandle = 777001;

    // handle 0 一律不可得。
    try testing.expectEqual(@as(?*udp.UdpSocket, null), udp.acquireSock(0));

    const sock = try udp.UdpSocket.create(handle, 4444);
    {
        udp.default_udp_table.mutex.lock();
        defer udp.default_udp_table.mutex.unlock();
        try udp.default_udp_table.sockets.put(handle, sock);
    }

    // 慢路径回填无锁缓存（refs 2），再取走快路径（refs 3）。
    const a = udp.acquireSock(handle) orelse return error.TestUnexpectedResult;
    const b = udp.acquireSock(handle) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(a, b);
    try testing.expectEqual(@as(u32, 3), sock.refs.load(.acquire));
    udp.releaseSock(a);
    udp.releaseSock(b);
    try testing.expectEqual(@as(u32, 1), sock.refs.load(.acquire));

    // 从 map 摘除 + 置 closed：快路径被状态双检拦截，慢路径 map miss → 不可再获取。
    {
        udp.default_udp_table.mutex.lock();
        defer udp.default_udp_table.mutex.unlock();
        _ = udp.default_udp_table.sockets.remove(handle);
    }
    sock.state.store(@intFromEnum(conn.ConnState.closed), .release);
    try testing.expectEqual(@as(?*udp.UdpSocket, null), udp.acquireSock(handle));
    try testing.expectEqual(@as(u32, 1), sock.refs.load(.acquire));

    // 必须先失效缓存条目再释放最后一份引用，否则缓存悬挂已释放指针。
    const idx = udp.udpCacheIdx(handle);
    udp.default_udp_table.cache[idx].handle.store(0, .release);
    udp.default_udp_table.cache[idx].sock.store(0, .monotonic);
    udp.releaseSock(sock);
}

test "udp: duplicate daemon handle reuses the existing socket" {
    const handle: udp.UdpHandle = 0xf123456789;
    const sock = try udp.UdpSocket.create(handle, 44001);
    {
        udp.default_udp_table.mutex.lock();
        defer udp.default_udp_table.mutex.unlock();
        udp.default_udp_table.sockets.put(handle, sock) catch |err| {
            udp.releaseSock(sock);
            return err;
        };
    }
    defer {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(handle);
        udp.default_udp_table.mutex.unlock();
        udp.releaseSock(sock);
    }
    try std.testing.expect(try udp.alreadyOpen(handle, 44001));
    try std.testing.expectError(error.BadFd, udp.alreadyOpen(handle, 44002));
    try std.testing.expectEqual(@as(u32, 1), sock.refs.load(.acquire));
    sock.state.store(@intFromEnum(conn.ConnState.closed), .release);
    try std.testing.expectError(error.BadFd, udp.alreadyOpen(handle, 44001));
}

test "udp: pending close blocks the old handle only for its port" {
    runtime.lockControlMutex("testPendingUdpRebind");
    defer runtime.default_runtime.control_mutex.unlock();
    const port: u16 = 44003;
    const other_port: u16 = 44004;
    const saved = udp.default_udp_table.recently_closed[port];
    const other_saved = udp.default_udp_table.recently_closed[other_port];
    defer {
        udp.default_udp_table.recently_closed[port] = saved;
        udp.default_udp_table.recently_closed[other_port] = other_saved;
    }
    udp.default_udp_table.recently_closed[port] = 0x1234;
    udp.default_udp_table.recently_closed[other_port] = 0;
    try std.testing.expectError(error.WouldBlock, udp.rejectPendingRebind(port, 0x1234));
    try udp.rejectPendingRebind(port, 0x1235);
    try udp.rejectPendingRebind(other_port, 0x1234);
}

test "udp: close wakes the shared TX fd for another sender thread" {
    const testing = std.testing;
    const handle: udp.UdpHandle = 0xf123456791;
    const raw_fd = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw_fd));
    const eventfd: i32 = @intCast(raw_fd);
    defer _ = std.os.linux.close(eventfd);
    const saved_fd = ipc.default_ipc.app_tx_eventfd;
    ipc.default_ipc.app_tx_eventfd = eventfd;
    defer ipc.default_ipc.app_tx_eventfd = saved_fd;
    runtime.lockControlMutex("testSharedUdpWake");
    const saved_closed = udp.default_udp_table.recently_closed[44006];
    runtime.default_runtime.control_mutex.unlock();
    defer {
        runtime.lockControlMutex("testSharedUdpWakeCleanup");
        udp.default_udp_table.recently_closed[44006] = saved_closed;
        runtime.default_runtime.control_mutex.unlock();
    }

    const sock = try udp.UdpSocket.create(handle, 44006);
    udp.default_udp_table.mutex.lock();
    udp.default_udp_table.sockets.put(handle, sock) catch |err| {
        udp.default_udp_table.mutex.unlock();
        udp.releaseSock(sock);
        return err;
    };
    udp.default_udp_table.mutex.unlock();
    var closed = false;
    // Unit fixture has no daemon; retire the queued close before restoring
    // the shared fd even if a later assertion fails.
    defer if (closed) @import("close_queue.zig").flushPendingCloses();
    defer if (!closed) {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(handle);
        udp.default_udp_table.mutex.unlock();
        udp.releaseSock(sock);
    };
    const c = try conn.allocConn();
    c.conn_id = handle;
    conn.putConnCached(handle, c) catch |err| {
        conn.releaseConn(c);
        return err;
    };
    defer if (!closed) {
        if (conn.removeConnCached(handle)) |left| conn.releaseConn(left);
    };

    const Sender = struct {
        fn run(s: *udp.UdpSocket, fd: i32) void {
            s.mutex.lock();
            defer s.mutex.unlock();
            transfer.notifyTxFd(fd);
        }
    };
    const thread = try std.Thread.spawn(.{}, Sender.run, .{ sock, eventfd });
    thread.join();
    var count: u64 = 0;
    const before = std.os.linux.read(eventfd, @ptrCast(&count), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.AGAIN, std.os.linux.errno(before));
    try udp.udpClose(handle);
    closed = true;
    const after = std.os.linux.read(eventfd, @ptrCast(&count), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(after));
    try testing.expectEqual(@as(u64, 1), count);
}

test "udp: retained socket operations reject after close" {
    const handle: udp.UdpHandle = 0xf123456790;
    const sock = try udp.UdpSocket.create(handle, 44005);
    udp.default_udp_table.mutex.lock();
    udp.default_udp_table.sockets.put(handle, sock) catch |err| {
        udp.default_udp_table.mutex.unlock();
        udp.releaseSock(sock);
        return err;
    };
    udp.default_udp_table.mutex.unlock();
    defer {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(handle);
        udp.default_udp_table.mutex.unlock();
        udp.releaseSock(sock);
    }
    const Runner = struct {
        handle: udp.UdpHandle,
        mode: u8,
        rejected: bool = false,
        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            var batch: [1]@import("../../traits/socket.zig").UdpDatagramView = undefined;
            switch (self.mode) {
                0 => {
                    _ = udp.udpRecv(self.handle, &buf) catch |err| {
                        self.rejected = err == error.ConnectionClosed;
                        return;
                    };
                },
                1 => {
                    _ = udp.recvZc(self.handle) catch |err| {
                        self.rejected = err == error.ConnectionClosed;
                        return;
                    };
                },
                2 => {
                    _ = udp.recvUdpZc(self.handle) catch |err| {
                        self.rejected = err == error.ConnectionClosed;
                        return;
                    };
                },
                3 => self.rejected = udp.recvUdpBatchZc(self.handle, &batch) == 0,
                else => {
                    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
                    const Datagram = struct { data: []const u8, dst: Destination };
                    const messages = [_]Datagram{.{ .data = "x", .dst = .{ .family = .ipv4, .ip = 1, .port = 53 } }};
                    self.rejected = udp.udpSendBatch(self.handle, &messages) == 0;
                },
            }
        }
    };
    for (0..5) |mode| {
        sock.state.store(@intFromEnum(conn.ConnState.bound), .release);
        sock.mutex.lock();
        var runner: Runner = .{ .handle = handle, .mode = @intCast(mode) };
        const thread = std.Thread.spawn(.{}, Runner.run, .{&runner}) catch |err| {
            sock.mutex.unlock();
            return err;
        };
        var spins: usize = 0;
        while (sock.refs.load(.acquire) != 2 and spins < 10_000_000) : (spins += 1) std.atomic.spinLoopHint();
        if (sock.refs.load(.acquire) != 2) {
            sock.mutex.unlock();
            thread.join();
            return error.TestUnexpectedResult;
        }
        sock.state.store(@intFromEnum(conn.ConnState.closed), .release);
        sock.mutex.unlock();
        thread.join();
        try std.testing.expect(runner.rejected);
    }
}

test "udp: socket receives isolate interleaved ports and transfer leases exactly once" {
    const testing = std.testing;
    const first_handle: udp.UdpHandle = 778101;
    const second_handle: udp.UdpHandle = 778102;
    const first = try udp.UdpSocket.create(first_handle, 41001);
    const second = try udp.UdpSocket.create(second_handle, 41002);
    udp.default_udp_table.mutex.lock();
    defer udp.default_udp_table.mutex.unlock();
    try udp.default_udp_table.sockets.put(first_handle, first);
    try udp.default_udp_table.sockets.put(second_handle, second);
    // udp.acquireSock takes udp.default_udp_table.mutex, so release it during the exercise.
    udp.default_udp_table.mutex.unlock();
    defer {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(first_handle);
        _ = udp.default_udp_table.sockets.remove(second_handle);
        for ([_]udp.UdpHandle{ first_handle, second_handle }) |handle| {
            udp.default_udp_table.cache[udp.udpCacheIdx(handle)].handle.store(0, .release);
            udp.default_udp_table.cache[udp.udpCacheIdx(handle)].sock.store(0, .monotonic);
        }
        udp.releaseSock(first);
        udp.releaseSock(second);
    }
    const header = try testing.allocator.create(shm.ShmPoolHeader);
    defer testing.allocator.destroy(header);
    const saved = shm.default_context;
    const old_worker = shm.tl_worker_id;
    defer {
        _ = shm.shmDrainLocalMagazine();
        shm.default_context = saved;
        shm.tl_worker_id = old_worker;
    }
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 5;
    header.buffer_size = 8;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    var refs: [5]std.atomic.Value(u32) = undefined;
    for (&refs) |*ref| ref.* = .init(1);
    var free_stack: [5]u32 = undefined;
    var backing: [40]u8 = @splat(0);
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    for (0..4) |i| {
        ring[i] = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
        ring[i].slot_id = @intCast(i + 1);
        ring[i].dst_port = if (i % 2 == 0) 41001 else 41002;
        ring[i].src_port = @intCast(500 + i);
        ring[i].data_len = 1;
        backing[(i + 1) * 8] = @intCast('a' + i);
    }
    header.udp_rx_sub_rings[0].write_index.store(4, .release);
    shm.default_context = .{
        .pool_header = header,
        .udp_rx_ring = &ring,
        .buffers = &backing,
        .ref_counts = &refs,
        .free_stack = &free_stack,
        .buffer_size = 8,
        .buffer_count = 5,
    };
    shm.tl_worker_id = null;
    try testing.expect(udp.udpHasPending(first_handle));
    try testing.expect(udp.udpHasPending(second_handle));
    const lease = try udp.recvUdpZc(second_handle);
    try testing.expectEqualStrings("b", lease.data);
    try testing.expectEqual(@as(u16, 41002), lease.local_port);
    try testing.expectEqual(@as(u16, 501), lease.remote_port);
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    try testing.expectEqual(@as(u32, 1), refs[2].load(.acquire));
    var output: [8]u8 = undefined;
    const copied = try udp.udpRecv(first_handle, &output);
    try testing.expectEqualStrings("a", output[0..copied.n]);
    try testing.expectEqual(@as(u32, 1), header.free_stack_top);
    const copied_second = try udp.udpRecv(first_handle, &output);
    try testing.expectEqualStrings("c", output[0..copied_second.n]);
    try testing.expect(!udp.udpHasPending(first_handle));
    try testing.expectError(error.WouldBlock, udp.udpRecv(first_handle, &output));
    try testing.expect(udp.udpHasPending(second_handle));
    const last = try udp.recvUdpZc(second_handle);
    try testing.expectEqualStrings("d", last.data);
    try testing.expect(!udp.udpHasPending(second_handle));
    // The two copy receives returned their buffers; ZC leases remain owned by
    // the caller until their encoded slot handles are explicitly released.
    try testing.expectEqual(@as(u32, 2), header.free_stack_top);
    transfer.releaseZcBuffer(lease.lease_handle.?);
    transfer.releaseZcBuffer(last.lease_handle.?);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
    for (refs[1..]) |ref| try testing.expectEqual(@as(u32, 0), ref.load(.acquire));

    // A corrupt range must remain owned by the ring; it must not expose the
    // adjacent buffer, nor be silently released as if its ownership were valid.
    const corrupt_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    var corrupt = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    corrupt.slot_id = corrupt_slot;
    corrupt.dst_port = 41001;
    corrupt.data_offset = 7;
    corrupt.data_len = 2;
    const read_before = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[read_before & 3] = corrupt;
    header.udp_rx_sub_rings[0].write_index.store(read_before + 1, .release);
    try testing.expectError(error.InvalidUdpDescriptor, udp.udpRecv(first_handle, &output));
    try testing.expectError(error.InvalidUdpDescriptor, udp.recvZc(first_handle));
    try testing.expectError(error.InvalidUdpDescriptor, udp.recvUdpZc(first_handle));
    try testing.expectError(error.InvalidUdpDescriptor, shm.poolUdpRxClearPort(41001));
    var views: [1]@import("../../traits/socket.zig").UdpDatagramView = undefined;
    try testing.expectEqual(@as(usize, 0), udp.recvUdpBatchZc(first_handle, &views));
    try testing.expectEqual(read_before, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(@as(u32, 1), refs[corrupt_slot].load(.acquire));
    ring[read_before & 3].slot_id = 0;
    try testing.expectError(error.InvalidUdpDescriptor, udp.udpRecv(first_handle, &output));
    ring[read_before & 3].slot_id = header.buffer_count;
    try testing.expectError(error.InvalidUdpDescriptor, udp.udpRecv(first_handle, &output));
    try testing.expectEqual(read_before, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    ring[read_before & 3].slot_id = corrupt_slot;
    ring[read_before & 3].data_offset = 0;
    ring[read_before & 3].data_len = 1;
    _ = try udp.udpRecv(first_handle, &output);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // A batch returns its valid prefix without consuming the corrupt suffix.
    const prefix_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const suffix_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const batch_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    var item = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    item.dst_port = 41001;
    item.slot_id = prefix_slot;
    item.data_len = 1;
    ring[batch_read & 3] = item;
    item.slot_id = suffix_slot;
    item.data_offset = 7;
    item.data_len = 2;
    ring[(batch_read + 1) & 3] = item;
    header.udp_rx_sub_rings[0].write_index.store(batch_read + 2, .release);
    var pair: [2]@import("../../traits/socket.zig").UdpDatagramView = undefined;
    try testing.expectEqual(@as(usize, 1), udp.recvUdpBatchZc(first_handle, &pair));
    try testing.expectEqual(batch_read + 1, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectError(error.InvalidUdpDescriptor, udp.udpRecv(first_handle, &output));
    transfer.releaseZcBuffer(pair[0].lease_handle.?);
    ring[(batch_read + 1) & 3].data_offset = 0;
    ring[(batch_read + 1) & 3].data_len = 1;
    _ = try udp.udpRecv(first_handle, &output);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // Copyable zero-copy views must not return the same pool slot twice.
    const leased_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const lease_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    var lease_desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    lease_desc.slot_id = leased_slot;
    lease_desc.dst_port = 41001;
    lease_desc.data_len = 1;
    ring[lease_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(lease_read + 1, .release);
    const duplicate = try udp.recvUdpZc(first_handle);
    _ = shm.shmDrainLocalMagazine();
    transfer.releaseZcBuffer(duplicate.lease_handle.?);
    const after_first_release = header.free_stack_top;
    transfer.releaseZcBuffer(duplicate.lease_handle.?);
    try testing.expectEqual(after_first_release, header.free_stack_top);

    // A copied old handle must not release the same slot after it is reused.
    const saved_refill = shm.g_magazine_batch_refill;
    shm.g_magazine_batch_refill = 1;
    const reused_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    shm.g_magazine_batch_refill = saved_refill;
    try testing.expectEqual(leased_slot, reused_slot);
    const reused_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[reused_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(reused_read + 1, .release);
    const current = try udp.recvUdpZc(first_handle);
    // A duplicate descriptor cannot be consumed while its slot is leased.
    const busy_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[busy_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(busy_read + 1, .release);
    try testing.expectError(error.UdpLeaseBusy, udp.recvUdpZc(first_handle));
    try testing.expectError(error.UdpLeaseBusy, udp.udpRecv(first_handle, &output));
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41001));
    try testing.expectEqual(busy_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    const before_stale_release = shm.localMagazineCount();
    transfer.releaseZcBuffer(duplicate.lease_handle.?);
    try testing.expectEqual(before_stale_release, shm.localMagazineCount());
    transfer.releaseZcBuffer(current.lease_handle.?);
    try testing.expectError(error.UdpLeaseBusy, udp.recvUdpZc(first_handle));
    try testing.expectError(error.UdpLeaseBusy, udp.udpRecv(first_handle, &output));
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41001));
    try testing.expectEqual(busy_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(before_stale_release, shm.localMagazineCount());
    // The test fixture can prove the duplicate is synthetic and recover it.
    header.udp_rx_sub_rings[0].read_index.store(busy_read + 1, .release);
    @import("udp_lease.zig").testOnlyUnquarantine(reused_slot);
    shm.shmReleaseBuffer(reused_slot);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // A copy/cleanup reservation also blocks a zero-copy claim until returned.
    const reserved_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    lease_desc.slot_id = reserved_slot;
    const reserved_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[reserved_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(reserved_read + 1, .release);
    try @import("udp_lease.zig").reserve(reserved_slot);
    try testing.expectError(error.UdpLeaseBusy, udp.recvUdpZc(first_handle));
    try testing.expectEqual(@as(usize, 0), udp.recvUdpBatchZc(first_handle, &pair));
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41001));
    try testing.expectEqual(reserved_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectError(error.UdpLeaseBusy, @import("udp_lease.zig").releaseReserved(reserved_slot));
    try testing.expectError(error.UdpLeaseBusy, udp.recvUdpZc(first_handle));
    header.udp_rx_sub_rings[0].read_index.store(reserved_read + 1, .release);
    @import("udp_lease.zig").testOnlyUnquarantine(reserved_slot);
    shm.shmReleaseBuffer(reserved_slot);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // Exactly one of two concurrent releases returns the slot to the pool.
    const concurrent_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    lease_desc.slot_id = concurrent_slot;
    const concurrent_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[concurrent_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(concurrent_read + 1, .release);
    const concurrent = try udp.recvUdpZc(first_handle);
    _ = shm.shmDrainLocalMagazine();
    const Release = struct {
        fn run(token: *anyopaque) void {
            transfer.releaseZcBuffer(token);
            _ = shm.shmDrainLocalMagazine();
        }
    };
    const release_thread_a = try std.Thread.spawn(.{}, Release.run, .{concurrent.lease_handle.?});
    const release_thread_b = try std.Thread.spawn(.{}, Release.run, .{concurrent.lease_handle.?});
    release_thread_a.join();
    release_thread_b.join();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // Reproduce the remaining ABI gap: a descriptor first observed after the
    // slot has been returned and reallocated is indistinguishable from a new
    // packet, and releasing it can expose the live owner's slot again.
    shm.g_magazine_batch_refill = 1;
    defer shm.g_magazine_batch_refill = saved_refill;
    const old_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    lease_desc.slot_id = old_slot;
    const old_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[old_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(old_read + 1, .release);
    const old_view = try udp.recvUdpZc(first_handle);
    transfer.releaseZcBuffer(old_view.lease_handle.?);
    const live_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(old_slot, live_slot);
    const late_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[late_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(late_read + 1, .release);
    const stale_view = try udp.recvUdpZc(first_handle);
    transfer.releaseZcBuffer(stale_view.lease_handle.?);
    const alias_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(live_slot, alias_slot);
    // Both simulated owners alias one slot: return it exactly once.
    shm.shmReleaseBuffer(alias_slot);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
}

test "udp ownership: generation protection prevents stale descriptor from aliasing reused slot" {
    if (comptime @bitSizeOf(usize) < 64) return;
    const testing = std.testing;

    const mapping_bytes = try zabi.udp_ownership.Table.requiredBytes(8);
    const mmap_mem = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(mmap_mem);
    const region = mmap_mem[0..mapping_bytes];
    const incarnation = [_]u8{0x55} ** 16;
    const ownership_table = try zabi.udp_ownership.Table.initialize(region, 8, incarnation);

    const old_table = shm.default_context.udp_ownership_table;
    defer shm.setUdpOwnershipTable(old_table);
    shm.setUdpOwnershipTable(ownership_table);

    const first_handle: udp.UdpHandle = 99881;
    const first = try udp.UdpSocket.create(first_handle, 41005);
    udp.default_udp_table.mutex.lock();
    try udp.default_udp_table.sockets.put(first_handle, first);
    udp.default_udp_table.mutex.unlock();
    defer {
        udp.default_udp_table.mutex.lock();
        _ = udp.default_udp_table.sockets.remove(first_handle);
        udp.default_udp_table.cache[udp.udpCacheIdx(first_handle)].handle.store(0, .release);
        udp.default_udp_table.cache[udp.udpCacheIdx(first_handle)].sock.store(0, .monotonic);
        udp.releaseSock(first);
        udp.default_udp_table.mutex.unlock();
    }

    const header = try testing.allocator.create(shm.ShmPoolHeader);
    defer testing.allocator.destroy(header);
    const saved = shm.default_context;
    const old_worker = shm.tl_worker_id;
    defer {
        _ = shm.shmDrainLocalMagazine();
        shm.default_context = saved;
        shm.tl_worker_id = old_worker;
    }

    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 8;
    header.buffer_size = 8;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    var refs: [8]std.atomic.Value(u32) = undefined;
    for (&refs) |*ref| ref.* = .init(1);
    var free_stack: [8]u32 = undefined;
    var backing: [64]u8 = @splat(0);
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    for (0..4) |i| {
        ring[i] = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    }

    shm.default_context = .{
        .pool_header = header,
        .udp_rx_ring = &ring,
        .buffers = &backing,
        .ref_counts = &refs,
        .free_stack = &free_stack,
        .buffer_size = 8,
        .buffer_count = 8,
        .udp_ownership_table = ownership_table,
    };
    shm.tl_worker_id = 0;
    for (1..5) |i| shm.shmReleaseBuffer(@intCast(i));
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // 1. Allocate a slot and simulate daemon publishing it with generation 1
    const old_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const cell1 = try ownership_table.cell(old_slot);
    const gen1 = try cell1.begin();
    try cell1.publish(gen1);

    var lease_desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    lease_desc.slot_id = old_slot;
    lease_desc.dst_port = 41005;
    lease_desc.data_len = 1;
    try zabi.udp_ownership.setDescriptorGeneration(&lease_desc, gen1);

    const old_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[old_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(old_read + 1, .release);

    // A process-local conflict happens after the sidecar claim while the
    // descriptor is still protected by the ring's drain lock. Both receive
    // and port cleanup must leave that descriptor queued on failure.
    shm.setUdpOwnershipTable(null);
    _ = try udp_lease.claim(old_slot);
    shm.setUdpOwnershipTable(ownership_table);
    try testing.expectError(error.UdpLeaseBusy, udp.recvUdpZc(first_handle));
    try testing.expectEqual(old_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expect(!header.udp_rx_sub_rings[0].drain_lock.load(.acquire));
    try cell1.claim(gen1);
    try cell1.unclaim(gen1);
    udp_lease.testOnlyReset(old_slot);
    shm.setUdpOwnershipTable(null);
    _ = try udp_lease.claim(old_slot);
    shm.setUdpOwnershipTable(ownership_table);
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41005));
    try testing.expectEqual(old_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expect(!header.udp_rx_sub_rings[0].drain_lock.load(.acquire));
    try cell1.claim(gen1);
    try cell1.unclaim(gen1);
    udp_lease.testOnlyReset(old_slot);

    // 2. Client receives and claims generation 1, then releases it
    const old_view = try udp.recvUdpZc(first_handle);
    transfer.releaseZcBuffer(old_view.lease_handle.?);
    _ = shm.shmDrainLocalMagazine();

    // 3. Slot is reallocated by a live owner; daemon begins generation 2
    const live_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(old_slot, live_slot);
    const gen2 = try cell1.begin();
    try cell1.publish(gen2);

    // 4. Stale descriptor arrives with generation 1 (old generation)
    const late_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[late_read & 3] = lease_desc; // still has gen1!
    header.udp_rx_sub_rings[0].write_index.store(late_read + 1, .release);

    // 5. Attempting to receive the stale descriptor FAILS because gen1 cannot claim cell in gen2
    try testing.expectError(error.UdpLeaseBusy, udp.recvUdpZc(first_handle));
    try testing.expectEqual(late_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));

    // The live slot remains exclusively held by live owner — NO double-free, NO aliasing!
    // Now simulate live owner publishing and consuming gen2
    try zabi.udp_ownership.setDescriptorGeneration(&ring[late_read & 3], gen2);
    const live_view = try udp.recvUdpZc(first_handle);
    transfer.releaseZcBuffer(live_view.lease_handle.?);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
}

test "udp: independent UdpTableContext instances isolate state" {
    const alloc = std.testing.allocator;
    const ctx_a = try alloc.create(udp.UdpTableContext);
    defer alloc.destroy(ctx_a);
    ctx_a.* = .{};

    const ctx_b = try alloc.create(udp.UdpTableContext);
    defer alloc.destroy(ctx_b);
    ctx_b.* = .{};

    _ = ctx_a.not_found_logs.fetchAdd(1, .monotonic);
    ctx_a.recently_closed[42] = 0xDEAD_BEEF;

    try std.testing.expectEqual(@as(u64, 0), ctx_b.not_found_logs.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 0), ctx_b.recently_closed[42]);
    try std.testing.expectEqual(@as(u64, 0), udp.default_udp_table.recently_closed[42]);
}
