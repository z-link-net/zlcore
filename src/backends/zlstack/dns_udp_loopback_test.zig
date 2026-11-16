//! DNS state machine over real kernel UDP sockets for protocol integration only.
//! This test does not exercise the zlstack shared-memory or AF_XDP datapath.
const std = @import("std");
const dns = @import("dns_query.zig");
const linux = std.os.linux;

fn checked(result: usize) !usize {
    if (linux.errno(result) != .SUCCESS) return error.SocketFailure;
    return result;
}

fn newSocket() !i32 {
    return @intCast(try checked(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.NONBLOCK, 0)));
}

fn bindLoopback(fd: i32) !linux.sockaddr.in {
    var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    _ = try checked(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)));
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = try checked(linux.getsockname(fd, @ptrCast(&addr), &len));
    return addr;
}

const SocketTransport = struct {
    fd: i32,

    fn send(raw: *anyopaque, server: dns.Server, bytes: []const u8) !void {
        const self: *SocketTransport = @ptrCast(@alignCast(raw));
        const addr: linux.sockaddr.in = .{
            .port = std.mem.nativeToBig(u16, server.port),
            .addr = std.mem.nativeToBig(u32, server.ip),
        };
        const n = try checked(linux.sendto(self.fd, bytes.ptr, bytes.len, 0, @ptrCast(&addr), @sizeOf(linux.sockaddr.in)));
        if (n != bytes.len) return error.ShortDatagram;
    }

    fn recv(raw: *anyopaque, bytes: []u8) !dns.Datagram {
        const self: *SocketTransport = @ptrCast(@alignCast(raw));
        var addr: linux.sockaddr.in = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const result = linux.recvfrom(self.fd, bytes.ptr, bytes.len, 0, @ptrCast(&addr), &len);
        if (linux.errno(result) == .AGAIN) return error.WouldBlock;
        const n = try checked(result);
        if (len != @sizeOf(linux.sockaddr.in) or addr.family != linux.AF.INET) return error.InvalidAddress;
        return .{ .len = n, .source_ip = std.mem.bigToNative(u32, addr.addr), .source_port = std.mem.bigToNative(u16, addr.port) };
    }

    fn transport(self: *SocketTransport) dns.Transport {
        return .{ .context = self, .send_fn = send, .recv_fn = recv };
    }
};

test "dns UDP loopback: real datagrams validate source and resolve A" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const client = try newSocket();
    defer _ = linux.close(client);
    const server = try newSocket();
    defer _ = linux.close(server);
    const rogue = try newSocket();
    defer _ = linux.close(rogue);
    const client_addr = try bindLoopback(client);
    const server_addr = try bindLoopback(server);
    _ = try bindLoopback(rogue);
    const upstreams = [_]dns.Server{.{ .ip = 0x7f000001, .port = std.mem.bigToNative(u16, server_addr.port) }};
    var query = try dns.Query.init("loopback.test", .{ .servers = &upstreams, .timeout_ms = 100, .deadline_ms = 1000 });
    var udp = SocketTransport{ .fd = client };
    try std.testing.expectEqual(dns.Progress.pending, try query.poll(udp.transport(), 1));

    var request: [512]u8 = undefined;
    var received: ?usize = null;
    for (0..10000) |_| {
        const n = linux.recvfrom(server, &request, request.len, 0, null, null);
        if (linux.errno(n) == .AGAIN) continue;
        received = try checked(n);
        break;
    }
    const n = received orelse return error.RequestNotReceived;
    try std.testing.expect(n >= 17);
    try std.testing.expectEqualSlices(u8, query.request[0..query.request_len], request[0..n]);
    request[2] = 0x81;
    request[3] = 0x80;
    request[7] = 1;
    const answer = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 37 };
    @memcpy(request[n..][0..answer.len], &answer);
    const len = n + answer.len;
    @memcpy(request[len - 4 ..][0..4], &[_]u8{ 198, 51, 100, 99 });
    _ = try checked(linux.sendto(rogue, &request, len, 0, @ptrCast(&client_addr), @sizeOf(linux.sockaddr.in)));
    try std.testing.expectEqual(dns.Progress.pending, try query.poll(udp.transport(), 2));
    try std.testing.expectEqual(dns.State.active, query.state);
    @memcpy(request[len - 4 ..][0..4], &[_]u8{ 192, 0, 2, 37 });
    _ = try checked(linux.sendto(server, &request, len, 0, @ptrCast(&client_addr), @sizeOf(linux.sockaddr.in)));
    var completed = false;
    for (0..10000) |_| {
        if (try query.poll(udp.transport(), 3) == .complete) {
            completed = true;
            break;
        }
    }
    try std.testing.expect(completed);
    try std.testing.expectEqual(dns.State.succeeded, query.state);
    try std.testing.expectEqual(@as(usize, 1), query.result.count);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 37 }, &query.result.addresses[0]);
}
