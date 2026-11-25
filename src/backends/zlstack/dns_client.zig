//! Nonblocking DNS query adapter over the zlstack UDP path.
//! The caller owns and serializes each Resolver until close.
const std = @import("std");
const ipc_client = @import("ipc_client.zig");
const socket = @import("socket.zig");
const udp = @import("udp.zig");
const transfer = @import("transfer.zig");
const dns = @import("dns_query.zig");
const swallowed = @import("../../utils/swallowed.zig");

pub const Resolver = struct {
    query: dns.Query,
    socket: udp.UdpHandle,
    local_port: u16,
    tcp_conn_id: ?u64 = null,
    closed: bool = false,

    /// Starts a query after obtaining daemon configuration and an exclusive
    /// ephemeral UDP socket. This control-plane setup may perform UDS I/O.
    pub fn start(name: []const u8, timeout_ms: u32) !Resolver {
        if (timeout_ms == 0 or timeout_ms > 60000) return error.InvalidArgument;
        const config = try ipc_client.getDnsConfig();
        if (config.server_count == 0) return error.DnsNotConfigured;
        var servers: [dns.max_upstreams]dns.Server = undefined;
        for (config.servers[0..config.server_count], 0..) |server, index| {
            servers[index] = .{ .ip = std.mem.readInt(u32, &server.ipv4, .big), .port = server.port };
        }
        const now = try monotonicMillis();
        const query = try dns.Query.init(name, .{
            .servers = servers[0..config.server_count],
            .timeout_ms = config.timeout_ms,
            .attempts_per_server = @intCast(config.attempts),
            .deadline_ms = now +| timeout_ms,
        });
        const sock_res = try udp.udpOpenAuto();
        return .{ .query = query, .socket = sock_res.handle, .local_port = sock_res.port };
    }

    /// Starts an AAAA query after obtaining daemon configuration and an exclusive
    /// ephemeral UDP socket. This control-plane setup may perform UDS I/O.
    pub fn startAaaa(name: []const u8, timeout_ms: u32) !Resolver {
        if (timeout_ms == 0 or timeout_ms > 60000) return error.InvalidArgument;
        const config = try ipc_client.getDnsConfig();
        if (config.server_count == 0) return error.DnsNotConfigured;
        var servers: [dns.max_upstreams]dns.Server = undefined;
        for (config.servers[0..config.server_count], 0..) |server, index| {
            servers[index] = .{ .ip = std.mem.readInt(u32, &server.ipv4, .big), .port = server.port };
        }
        const now = try monotonicMillis();
        const query = try dns.Query.initAaaa(name, .{
            .servers = servers[0..config.server_count],
            .timeout_ms = config.timeout_ms,
            .attempts_per_server = @intCast(config.attempts),
            .deadline_ms = now +| timeout_ms,
        });
        const sock_res = try udp.udpOpenAuto();
        return .{ .query = query, .socket = sock_res.handle, .local_port = sock_res.port };
    }

    /// Advances at most one send or receive; never waits for network data.
    pub fn poll(self: *Resolver) !dns.Progress {
        if (self.closed) return error.BadFd;
        const transport = dns.Transport{
            .context = self,
            .send_fn = send,
            .recv_fn = recv,
            .tcp_connect_fn = tcpConnect,
            .tcp_send_fn = tcpSend,
            .tcp_recv_fn = tcpRecv,
            .tcp_close_fn = tcpClose,
        };
        return self.query.poll(transport, try monotonicMillis());
    }

    pub fn cancel(self: *Resolver) void {
        if (!self.closed) {
            self.query.cancel();
            if (self.tcp_conn_id) |cid| {
                socket.close(cid) catch {
                    swallowed.note(.ipc_best_effort);
                };
                self.tcp_conn_id = null;
            }
        }
    }

    /// Releases the UDP handle; it does not release caller-owned DNS results.
    pub fn close(self: *Resolver) !void {
        if (self.closed) return;
        self.closed = true;
        if (self.tcp_conn_id) |cid| {
            socket.close(cid) catch {
                swallowed.note(.ipc_best_effort);
            };
            self.tcp_conn_id = null;
        }
        try udp.udpClose(self.socket);
    }

    fn send(raw: *anyopaque, server: dns.Server, packet: []const u8) !void {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        const sent = try udp.udpSendTo(self.socket, server.ip, server.port, packet);
        if (sent != packet.len) return error.ShortDatagram;
        transfer.flushPendingTxNotify();
    }

    fn recv(raw: *anyopaque, packet: []u8) !dns.Datagram {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        const received = try udp.udpRecv(self.socket, packet);
        return .{ .len = received.n, .source_ip = received.remote_ip, .source_port = received.remote_port };
    }

    fn tcpConnect(raw: *anyopaque, server: dns.Server) !void {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        if (self.tcp_conn_id != null) return;
        const cid = try socket.connectIp(server.ip, server.port);
        std.log.info("dns_client tcpConnect cid={}", .{cid});
        self.tcp_conn_id = cid;
    }

    fn tcpSend(raw: *anyopaque, packet: []const u8) !usize {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        const cid = self.tcp_conn_id orelse return error.BadFd;
        const n = try socket.send(cid, packet);
        std.log.info("dns_client tcpSend cid={} packet_len={} sent={}", .{ cid, packet.len, n });
        transfer.flushPendingTxNotify();
        return n;
    }

    fn tcpRecv(raw: *anyopaque, packet: []u8) !usize {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        const cid = self.tcp_conn_id orelse return error.BadFd;
        const n = try socket.recv(cid, packet);
        std.log.info("dns_client tcpRecv cid={} n={}", .{ cid, n });
        return n;
    }

    fn tcpClose(raw: *anyopaque) void {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        if (self.tcp_conn_id) |cid| {
            std.log.info("dns_client tcpClose cid={}", .{cid});
            socket.close(cid) catch {
                swallowed.note(.ipc_best_effort);
            };
            self.tcp_conn_id = null;
        }
    }
};

fn monotonicMillis() !u64 {
    var ts: std.os.linux.timespec = undefined;
    const rc = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    if (std.os.linux.errno(rc) != .SUCCESS or ts.sec < 0 or ts.nsec < 0) return error.ClockUnavailable;
    return @as(u64, @intCast(ts.sec)) *| 1000 +| @as(u64, @intCast(@divTrunc(ts.nsec, std.time.ns_per_ms)));
}

test "dns_client: zero and excessive deadlines fail before runtime initialization" {
    try std.testing.expectError(error.InvalidArgument, Resolver.start("example.com", 0));
    try std.testing.expectError(error.InvalidArgument, Resolver.start("example.com", 60001));
    try std.testing.expectError(error.InvalidArgument, Resolver.startAaaa("example.com", 0));
    try std.testing.expectError(error.InvalidArgument, Resolver.startAaaa("example.com", 60001));
}
