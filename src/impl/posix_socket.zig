const std = @import("std");
const socket = @import("../traits/socket.zig");
const SocketEvent = socket.SocketEvent;
const SocketEventType = socket.SocketEventType;
const WorkerConfig = socket.WorkerConfig;

// Thread-local epoll 状态
threadlocal var tl_epoll_fd: std.posix.fd_t = -1;
threadlocal var tl_events: [256]std.posix.epoll_event = undefined;
threadlocal var tl_ev_count: usize = 0;
threadlocal var tl_ev_idx: usize = 0;

// 全局注册表，用于同步 listener fd
const Registry = struct {
    mutex: std.Thread.Mutex = .{},
    worker_epfds: std.ArrayList(std.posix.fd_t),
    listeners: std.ArrayList(std.posix.fd_t),

    fn init(allocator: std.mem.Allocator) Registry {
        return .{
            .worker_epfds = std.ArrayList(std.posix.fd_t).init(allocator),
            .listeners = std.ArrayList(std.posix.fd_t).init(allocator),
        };
    }
};

var global_registry: ?Registry = null;
var global_registry_once = std.once(initGlobalRegistry);

fn initGlobalRegistry() void {
    global_registry = Registry.init(std.heap.page_allocator);
}

fn getRegistry() *Registry {
    global_registry_once.call();
    return &global_registry.?;
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    const epfd = try std.posix.epoll_create1(std.posix.EPOLL.CLOEXEC);
    tl_epoll_fd = epfd;
    tl_ev_count = 0;
    tl_ev_idx = 0;

    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    try reg.worker_epfds.append(epfd);

    // 将当前已有的 listener fd 全部注册到这个新的 epoll 实例中
    for (reg.listeners.items) |l_fd| {
        var ev = std.posix.epoll_event{
            .events = std.posix.EPOLL.IN | std.posix.EPOLL.PRI,
            .data = .{ .fd = l_fd },
        };
        try std.posix.epoll_ctl(epfd, std.posix.EPOLL_CTL_ADD, l_fd, &ev);
    }

    return @intCast(config.worker_id);
}

pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
    if (tl_epoll_fd != -1) {
        const epfd = tl_epoll_fd;
        tl_epoll_fd = -1;
        std.posix.close(epfd);

        const reg = getRegistry();
        reg.mutex.lock();
        defer reg.mutex.unlock();
        for (reg.worker_epfds.items, 0..) |w_epfd, idx| {
            if (w_epfd == epfd) {
                _ = reg.worker_epfds.swapRemove(idx);
                break;
            }
        }
    }
}

pub fn listen(port: u16) !u64 {
    const fd = try std.posix.socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
    errdefer std.posix.close(fd);

    try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));

    var addr = std.net.Address.initIp4(.{ 0, 0, 0, 0 }, port);
    try std.posix.bind(fd, &addr.any, addr.getOsSockLen());
    try std.posix.listen(fd, 1024);

    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    try reg.listeners.append(fd);

    for (reg.worker_epfds.items) |epfd| {
        var ev = std.posix.epoll_event{
            .events = std.posix.EPOLL.IN | std.posix.EPOLL.PRI,
            .data = .{ .fd = fd },
        };
        std.posix.epoll_ctl(epfd, std.posix.EPOLL_CTL_ADD, fd, &ev) catch |err| {
            std.log.warn("Failed to add listener fd {} to epoll {}: {any}", .{ fd, epfd, err });
        };
    }

    return @intCast(fd);
}

pub fn accept(listener_id: u64) !u64 {
    const l_fd: std.posix.socket_t = @intCast(listener_id);
    var addr: std.posix.sockaddr = undefined;
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr);
    const conn_fd = try std.posix.accept(l_fd, &addr, &addr_len, std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC);
    errdefer std.posix.close(conn_fd);

    if (tl_epoll_fd != -1) {
        var ev = std.posix.epoll_event{
            .events = std.posix.EPOLL.IN | std.posix.EPOLL.OUT | std.posix.EPOLL.RDHUP | std.posix.EPOLL.ET,
            .data = .{ .fd = conn_fd },
        };
        try std.posix.epoll_ctl(tl_epoll_fd, std.posix.EPOLL_CTL_ADD, conn_fd, &ev);
    }

    return @intCast(conn_fd);
}

fn resolveAddress(host: []const u8, port: u16) !std.net.Address {
    if (std.net.Address.parseIp(host, port)) |addr| {
        return addr;
    } else |_| {
        if (std.mem.eql(u8, host, "localhost") or std.mem.eql(u8, host, "127.0.0.1")) {
            return std.net.Address.parseIp("127.0.0.1", port) catch unreachable;
        }
        var list = std.net.getAddressList(std.heap.page_allocator, host, port) catch |err| {
            std.log.err("DNS resolve failed for {s}: {any}", .{ host, err });
            return err;
        };
        defer list.deinit();
        if (list.addrs.len > 0) {
            return list.addrs[0];
        }
        return error.UnknownHost;
    }
}

pub fn connect(host: []const u8, port: u16) !u64 {
    const addr = try resolveAddress(host, port);
    const fd = try std.posix.socket(addr.any.family, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
    errdefer std.posix.close(fd);

    std.posix.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| switch (err) {
        error.WouldBlock => {
            var fds = [1]std.posix.pollfd{.{
                .fd = fd,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};
            const n = try std.posix.poll(&fds, 2000);
            if (n == 0) return error.Timeout;
            if (fds[0].revents & std.posix.POLL.ERR != 0 or fds[0].revents & std.posix.POLL.HUP != 0) {
                return error.ConnectionRefused;
            }
            var socket_err: c_int = 0;
            var len: std.posix.socklen_t = @sizeOf(c_int);
            try std.posix.getsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.ERROR, std.mem.asBytes(&socket_err), &len);
            if (socket_err != 0) {
                return error.ConnectionRefused;
            }
        },
        else => return err,
    };

    if (tl_epoll_fd != -1) {
        var ev = std.posix.epoll_event{
            .events = std.posix.EPOLL.IN | std.posix.EPOLL.OUT | std.posix.EPOLL.RDHUP | std.posix.EPOLL.ET,
            .data = .{ .fd = fd },
        };
        try std.posix.epoll_ctl(tl_epoll_fd, std.posix.EPOLL_CTL_ADD, fd, &ev);
    }

    return @intCast(fd);
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    const fd: std.posix.socket_t = @intCast(conn_id);
    return std.posix.send(fd, buf, 0);
}

pub fn recv(conn_id: u64, out: []u8) !usize {
    const fd: std.posix.socket_t = @intCast(conn_id);
    return std.posix.recv(fd, out, 0);
}

pub fn close(conn_id: u64) !void {
    const fd: std.posix.socket_t = @intCast(conn_id);
    std.posix.close(fd);
}

pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    _ = worker_id;
    if (tl_epoll_fd == -1) return 0;
    tl_ev_idx = 0;
    const n = std.posix.epoll_wait(tl_epoll_fd, &tl_events, timeout_ms);
    tl_ev_count = n;
    return n;
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    _ = worker_id;
    if (tl_epoll_fd == -1) return null;
    if (tl_ev_idx >= tl_ev_count) return null;

    const ev = tl_events[tl_ev_idx];
    tl_ev_idx += 1;

    const fd = ev.data.fd;

    const is_listener = blk: {
        const reg = getRegistry();
        reg.mutex.lock();
        defer reg.mutex.unlock();
        var found = false;
        for (reg.listeners.items) |l_fd| {
            if (l_fd == fd) {
                found = true;
                break;
            }
        }
        break :blk found;
    };

    if (is_listener) {
        return SocketEvent{
            .typ = .accept_ready,
            .listener_id = @intCast(fd),
        };
    }

    const typ: SocketEventType = blk: {
        if (ev.events & std.posix.EPOLL.ERR != 0 or ev.events & std.posix.EPOLL.HUP != 0) {
            break :blk .err;
        }
        if (ev.events & std.posix.EPOLL.RDHUP != 0) {
            break :blk .closed;
        }
        if (ev.events & std.posix.EPOLL.IN != 0) {
            break :blk .recv_ready;
        }
        if (ev.events & std.posix.EPOLL.OUT != 0) {
            break :blk .send_ready;
        }
        break :blk .err;
    };

    return SocketEvent{
        .typ = typ,
        .conn_id = @intCast(fd),
    };
}
