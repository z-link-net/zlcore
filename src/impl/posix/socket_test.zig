const std = @import("std");
const posix_socket = @import("socket.zig");
const socket_traits = @import("../../traits/socket.zig");
const testing = std.testing;

fn sleepMs(ms: u64) void {
    const ts = std.os.linux.timespec{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    _ = std.os.linux.nanosleep(&ts, null);
}

test "POSIX socket conforms to isSocketApi" {
    try testing.expect(socket_traits.isSocketApi(posix_socket));
}

test "POSIX worker lifecycle and topology" {
    posix_socket.initRuntime();
    try testing.expect(posix_socket.getQueueCount(testing.allocator) == 1);

    const worker_id = try posix_socket.registerWorker(.{
        .worker_id = 0,
        .numa_node = 0,
        .cpu_id = 0,
    });
    try testing.expectEqual(@as(u32, 0), worker_id);
    try testing.expect(posix_socket.getWorkersCount(testing.allocator) >= 1);

    posix_socket.unregisterWorker(worker_id);
}

test "POSIX UDP loopback send and recv" {
    posix_socket.initRuntime();
    const server_port: u16 = 39822;
    const s_handle = try posix_socket.udpOpen(server_port);
    defer posix_socket.udpClose(s_handle) catch {};

    const client_handle = try posix_socket.udpOpen(0);
    defer posix_socket.udpClose(client_handle) catch {};

    // 127.0.0.1 in network byte order = 0x0100007f
    const loopback_ip: u32 = 0x0100007f;
    const msg = "ping-posix-udp";
    const sent = try posix_socket.udpSendTo(client_handle, loopback_ip, server_port, msg);
    try testing.expectEqual(msg.len, sent);

    // Give kernel a moment
    var buf: [64]u8 = undefined;
    var received = false;
    var attempts: usize = 0;
    while (attempts < 50) : (attempts += 1) {
        if (posix_socket.udpRecv(s_handle, &buf)) |res| {
            try testing.expectEqual(msg.len, res.n);
            try testing.expectEqualStrings(msg, buf[0..res.n]);
            received = true;
            break;
        } else |err| switch (err) {
            error.WouldBlock => sleepMs(1),
            else => return err,
        }
    }
    try testing.expect(received);

    // Test zero-copy receive abstraction
    const msg2 = "ping-zc";
    _ = try posix_socket.udpSendTo(client_handle, loopback_ip, server_port, msg2);

    var zc_received = false;
    attempts = 0;
    while (attempts < 50) : (attempts += 1) {
        if (posix_socket.recvZc(s_handle)) |zc| {
            try testing.expectEqualStrings(msg2, zc.data);
            posix_socket.releaseZcBuffer(zc.lease_handle orelse @ptrFromInt(0x1));
            zc_received = true;
            break;
        } else |err| switch (err) {
            error.WouldBlock => sleepMs(1),
            else => return err,
        }
    }
    try testing.expect(zc_received);
}

test "POSIX TCP loopback sendBatchMulti" {
    posix_socket.initRuntime();
    const port: u16 = 39823;
    const l_handle = try posix_socket.listen(port);
    defer posix_socket.close(l_handle) catch {};

    const c_handle = try posix_socket.connect("127.0.0.1", port);
    defer posix_socket.close(c_handle) catch {};

    const a_handle = try posix_socket.accept(l_handle);
    defer posix_socket.close(a_handle) catch {};

    try testing.expectEqual(posix_socket.ConnState.connected, posix_socket.getStateById(a_handle));

    const reqs = [_]socket_traits.SendRequest{
        .{ .conn_id = c_handle, .buf = "chunk1" },
    };
    const sent = try posix_socket.sendBatchMulti(&reqs);
    try testing.expectEqual(@as(usize, 1), sent);

    var recv_buf: [64]u8 = undefined;
    var total_recv: usize = 0;
    var attempts: usize = 0;
    while (attempts < 50 and total_recv < 6) : (attempts += 1) {
        if (posix_socket.recv(a_handle, recv_buf[total_recv..])) |n| {
            total_recv += n;
        } else |err| switch (err) {
            error.WouldBlock => sleepMs(1),
            else => return err,
        }
    }
    try testing.expectEqualStrings("chunk1", recv_buf[0..total_recv]);
}

test "POSIX dual-stack TCP listen accepts both IPv4 and IPv6" {
    posix_socket.initRuntime();
    const port: u16 = 39824;
    const l_handle = try posix_socket.listen(port);
    defer posix_socket.close(l_handle) catch {};

    // 1. IPv4 客户端连接测试
    const c_v4 = try posix_socket.connect("127.0.0.1", port);
    defer posix_socket.close(c_v4) catch {};

    const a_v4 = try posix_socket.accept(l_handle);
    defer posix_socket.close(a_v4) catch {};

    try testing.expectEqual(posix_socket.ConnState.connected, posix_socket.getStateById(a_v4));

    const req_v4 = [_]socket_traits.SendRequest{
        .{ .conn_id = c_v4, .buf = "ipv4-data" },
    };
    const sent_v4 = try posix_socket.sendBatchMulti(&req_v4);
    try testing.expectEqual(@as(usize, 1), sent_v4);

    var recv_buf: [64]u8 = undefined;
    var total_recv: usize = 0;
    var attempts: usize = 0;
    while (attempts < 50 and total_recv < 9) : (attempts += 1) {
        if (posix_socket.recv(a_v4, recv_buf[total_recv..])) |n| {
            total_recv += n;
        } else |err| switch (err) {
            error.WouldBlock => sleepMs(1),
            else => return err,
        }
    }
    try testing.expectEqualStrings("ipv4-data", recv_buf[0..total_recv]);

    // 2. IPv6 (::1) 客户端连接测试
    if (posix_socket.connect("::1", port)) |c_v6| {
        defer posix_socket.close(c_v6) catch {};

        const a_v6 = try posix_socket.accept(l_handle);
        defer posix_socket.close(a_v6) catch {};

        try testing.expectEqual(posix_socket.ConnState.connected, posix_socket.getStateById(a_v6));

        const req_v6 = [_]socket_traits.SendRequest{
            .{ .conn_id = c_v6, .buf = "ipv6-data" },
        };
        const sent_v6 = try posix_socket.sendBatchMulti(&req_v6);
        try testing.expectEqual(@as(usize, 1), sent_v6);

        total_recv = 0;
        attempts = 0;
        while (attempts < 50 and total_recv < 9) : (attempts += 1) {
            if (posix_socket.recv(a_v6, recv_buf[total_recv..])) |n| {
                total_recv += n;
            } else |err| switch (err) {
                error.WouldBlock => sleepMs(1),
                else => return err,
            }
        }
        try testing.expectEqualStrings("ipv6-data", recv_buf[0..total_recv]);
    } else |err| {
        // 环境不支持 IPv6 时允许跳过 IPv6 客户端连接
        std.log.warn("IPv6 connect skipped due to environment: {any}", .{err});
    }
}
