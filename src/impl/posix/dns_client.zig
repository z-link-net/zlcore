//! DNS transport using nonblocking Linux UDP and TCP sockets.
const std = @import("std");
const dns = @import("../../backends/zlstack/dns_query.zig");
const linux = std.os.linux;

pub const Resolver = struct {
    query: dns.Query,
    io: std.Io,
    udp_fd: i32,
    udp_ipv6: bool,
    tcp_fd: i32 = -1,

    pub fn start(name: []const u8, qtype: dns.QueryType, config: dns.Config, io: std.Io) !Resolver {
        const query = try dns.Query.initWithType(name, config, qtype);
        const ipv6 = for (config.servers) |server| {
            if (server.ip6 != null) break true;
        } else false;
        const fd = try openSocket(linux.SOCK.DGRAM, ipv6);
        errdefer _ = linux.close(fd);
        if (ipv6) {
            const ipv6_only: c_int = 0;
            _ = try socketResult(linux.setsockopt(fd, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, @ptrCast(&ipv6_only), @sizeOf(c_int)));
        }
        return .{ .query = query, .io = io, .udp_fd = fd, .udp_ipv6 = ipv6 };
    }

    pub fn poll(self: *Resolver) !dns.Progress {
        if (self.udp_fd < 0) return error.BadFd;
        return self.query.poll(.{
            .context = self,
            .send_fn = send,
            .recv_fn = recv,
            .tcp_connect_fn = tcpConnect,
            .tcp_send_fn = tcpSend,
            .tcp_recv_fn = tcpRecv,
            .tcp_close_fn = tcpClose,
        }, monotonicMillis(self.io));
    }

    pub fn cancel(self: *Resolver) void {
        self.query.cancel();
        tcpClose(self);
    }

    pub fn close(self: *Resolver) void {
        tcpClose(self);
        if (self.udp_fd >= 0) _ = linux.close(self.udp_fd);
        self.udp_fd = -1;
    }

    fn send(raw: *anyopaque, server: dns.Server, bytes: []const u8) !void {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        const addr = SocketAddress.init(server, self.udp_ipv6);
        const count = try socketResult(linux.sendto(self.udp_fd, bytes.ptr, bytes.len, 0, addr.ptr(), addr.len()));
        if (count != bytes.len) return error.ShortDatagram;
    }

    fn recv(raw: *anyopaque, bytes: []u8) !dns.Datagram {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        if (self.udp_ipv6) {
            var addr: linux.sockaddr.in6 = undefined;
            var len: linux.socklen_t = @sizeOf(linux.sockaddr.in6);
            const count = try socketResult(linux.recvfrom(self.udp_fd, bytes.ptr, bytes.len, 0, @ptrCast(&addr), &len));
            if (len != @sizeOf(linux.sockaddr.in6) or addr.family != linux.AF.INET6) return error.InvalidAddress;
            const port = std.mem.bigToNative(u16, addr.port);
            if (std.Io.net.Ip4Address.fromIp6(.{ .bytes = addr.addr, .port = port })) |mapped| {
                return .{ .len = count, .source_ip = std.mem.readInt(u32, &mapped.bytes, .big), .source_port = port };
            }
            return .{ .len = count, .source_ip6 = addr.addr, .source_port = port };
        }
        var addr: linux.sockaddr.in = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const count = try socketResult(linux.recvfrom(self.udp_fd, bytes.ptr, bytes.len, 0, @ptrCast(&addr), &len));
        if (len != @sizeOf(linux.sockaddr.in) or addr.family != linux.AF.INET) return error.InvalidAddress;
        return .{
            .len = count,
            .source_ip = std.mem.bigToNative(u32, addr.addr),
            .source_port = std.mem.bigToNative(u16, addr.port),
        };
    }

    fn tcpConnect(raw: *anyopaque, server: dns.Server) !void {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        if (self.tcp_fd < 0) {
            const ipv6 = server.ip6 != null;
            self.tcp_fd = try openSocket(linux.SOCK.STREAM, ipv6);
            const addr = SocketAddress.init(server, ipv6);
            switch (linux.errno(linux.connect(self.tcp_fd, addr.ptr(), addr.len()))) {
                .SUCCESS => return,
                .INPROGRESS, .INTR => return error.WouldBlock,
                else => return error.SocketConnectFailed,
            }
        }

        var fd: linux.pollfd = .{ .fd = self.tcp_fd, .events = linux.POLL.OUT, .revents = 0 };
        if (try socketResult(linux.poll((&fd)[0..1], 1, 0)) == 0) return error.WouldBlock;
        var status: c_int = 0;
        var len: linux.socklen_t = @sizeOf(c_int);
        _ = try socketResult(linux.getsockopt(self.tcp_fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&status), &len));
        if (status != 0) return error.SocketConnectFailed;
    }

    fn tcpSend(raw: *anyopaque, bytes: []const u8) !usize {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        return socketResult(linux.sendto(self.tcp_fd, bytes.ptr, bytes.len, linux.MSG.NOSIGNAL, null, 0));
    }

    fn tcpRecv(raw: *anyopaque, bytes: []u8) !usize {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        return socketResult(linux.read(self.tcp_fd, bytes.ptr, bytes.len));
    }

    fn tcpClose(raw: *anyopaque) void {
        const self: *Resolver = @ptrCast(@alignCast(raw));
        if (self.tcp_fd >= 0) _ = linux.close(self.tcp_fd);
        self.tcp_fd = -1;
    }
};

pub fn monotonicMillis(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).toMilliseconds());
}

fn openSocket(kind: u32, ipv6: bool) !i32 {
    const family: u32 = if (ipv6) linux.AF.INET6 else linux.AF.INET;
    return @intCast(try socketResult(linux.socket(family, kind | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0)));
}

const SocketAddress = union(enum) {
    ipv4: linux.sockaddr.in,
    ipv6: linux.sockaddr.in6,

    fn init(server: dns.Server, ipv6: bool) SocketAddress {
        const port = std.mem.nativeToBig(u16, server.port);
        if (!ipv6) return .{ .ipv4 = .{ .port = port, .addr = std.mem.nativeToBig(u32, server.ip) } };
        var mapped: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0 };
        std.mem.writeInt(u32, mapped[12..16], server.ip, .big);
        return .{ .ipv6 = .{ .port = port, .addr = server.ip6 orelse mapped, .flowinfo = 0, .scope_id = 0 } };
    }

    fn ptr(self: *const SocketAddress) *const linux.sockaddr {
        return switch (self.*) {
            .ipv4 => |*addr| @ptrCast(addr),
            .ipv6 => |*addr| @ptrCast(addr),
        };
    }

    fn len(self: SocketAddress) linux.socklen_t {
        return switch (self) {
            .ipv4 => @sizeOf(linux.sockaddr.in),
            .ipv6 => @sizeOf(linux.sockaddr.in6),
        };
    }
};

fn socketResult(result: usize) !usize {
    return switch (linux.errno(result)) {
        .SUCCESS => result,
        .AGAIN, .INTR => error.WouldBlock,
        else => error.SocketFailure,
    };
}
