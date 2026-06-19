// POSIX socket 实现：基于 epoll 多路复用的非阻塞 TCP socket 操作
const std = @import("std");
const socket = @import("../traits/socket.zig");
const zabi = @import("zlstack_abi");
const SocketEvent = socket.SocketEvent;
const WorkerConfig = socket.WorkerConfig;

// 线程局部存储：每个线程的 epoll 文件描述符和事件缓冲区
threadlocal var tl_epoll_fd: std.posix.fd_t = -1;
threadlocal var tl_events: [256]std.os.linux.epoll_event = undefined;
threadlocal var tl_ev_count: usize = 0;
threadlocal var tl_ev_idx: usize = 0;

// System wrapper helpers for Zig 0.16.0 compatibility
const system = std.posix.system;
const errno = std.posix.errno;
const unexpectedErrno = std.posix.unexpectedErrno;

fn sys_close(fd: std.posix.socket_t) void {
    _ = system.close(fd);
}

// 封装 socket 系统调用，创建网络套接字
fn sys_socket(domain: u32, socket_type: u32, protocol: u32) !std.posix.socket_t {
    const rc = system.socket(@intCast(domain), @intCast(socket_type), @intCast(protocol));
    const err = errno(rc);
    if (err == .SUCCESS) return @intCast(rc);
    return switch (err) {
        .ACCES => error.PermissionDenied,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .INVAL => error.InvalidValue,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOBUFS => error.SystemResources,
        .NOMEM => error.SystemResources,
        .PROTONOSUPPORT => error.ProtocolNotSupported,
        .PROTOTYPE => error.ProtocolTypeMismatch,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 bind 系统调用，绑定 socket 到地址
fn sys_bind(fd: std.posix.socket_t, addr: *const std.posix.sockaddr, len: std.posix.socklen_t) !void {
    const rc = system.bind(@intCast(fd), addr, len);
    const err = errno(rc);
    if (err == .SUCCESS) return;
    return switch (err) {
        .ACCES => error.PermissionDenied,
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .BADF => error.BadFd,
        .INVAL => error.InvalidValue,
        .NOTSOCK => error.NotASocket,
        .OPNOTSUPP => error.OperationNotSupported,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 listen 系统调用，开始监听连接
fn sys_listen(fd: std.posix.socket_t, backlog: u32) !void {
    const rc = system.listen(@intCast(fd), backlog);
    const err = errno(rc);
    if (err == .SUCCESS) return;
    return switch (err) {
        .ADDRINUSE => error.AddressInUse,
        .BADF => error.BadFd,
        .NOTSOCK => error.NotASocket,
        .OPNOTSUPP => error.OperationNotSupported,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 accept4 系统调用（支持 SOCK_NONBLOCK 和 SOCK_CLOEXEC）
fn sys_accept(fd: std.posix.socket_t, addr: *std.posix.sockaddr, len: *std.posix.socklen_t, flags: u32) !std.posix.socket_t {
    const rc = system.accept4(@intCast(fd), addr, len, @intCast(flags));
    const err = errno(rc);
    if (err == .SUCCESS) return @intCast(rc);
    return switch (err) {
        .AGAIN => error.WouldBlock,
        .BADF => error.BadFd,
        .CONNABORTED => error.ConnectionAborted,
        .FAULT => error.Fault,
        .INTR => error.Interrupted,
        .INVAL => error.InvalidValue,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOBUFS => error.SystemResources,
        .NOMEM => error.SystemResources,
        .NOTSOCK => error.NotASocket,
        .OPNOTSUPP => error.OperationNotSupported,
        .PERM => error.PermissionDenied,
        .PROTO => error.ProtocolError,
        else => |e| unexpectedErrno(e),
    };
}

fn sys_connect(fd: std.posix.socket_t, addr: *const std.posix.sockaddr, len: std.posix.socklen_t) !void {
    const rc = system.connect(@intCast(fd), addr, len);
    const err = errno(rc);
    if (err == .SUCCESS) return;
    return switch (err) {
        .ACCES => error.PermissionDenied,
        .ADDRINUSE => error.AddressInUse,
        .ADDRNOTAVAIL => error.AddressNotAvailable,
        .AFNOSUPPORT => error.AddressFamilyNotSupported,
        .ALREADY => error.ConnectionAlreadyInProgress,
        .BADF => error.BadFd,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionReset,
        .FAULT => error.Fault,
        .INPROGRESS => error.WouldBlock,
        .INTR => error.Interrupted,
        .ISCONN => error.AlreadyConnected,
        .NETUNREACH => error.NetworkUnreachable,
        .NOTSOCK => error.NotASocket,
        .PROTIMEDOUT => error.Timeout,
        .TIMEDOUT => error.Timeout,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 send 系统调用，发送数据
fn sys_send(fd: std.posix.socket_t, buf: []const u8, flags: u32) !usize {
    const rc = system.send(@intCast(fd), buf.ptr, buf.len, @intCast(flags));
    const err = errno(rc);
    if (err == .SUCCESS) return @intCast(rc);
    return switch (err) {
        .AGAIN => error.WouldBlock,
        .BADF => error.BadFd,
        .CONNRESET => error.ConnectionResetByPeer,
        .DESTADDRREQ => error.DestinationAddressRequired,
        .FAULT => error.Fault,
        .INTR => error.Interrupted,
        .ISCONN => error.AlreadyConnected,
        .MSGSIZE => error.MessageTooBig,
        .NOBUFS => error.SystemResources,
        .NOMEM => error.SystemResources,
        .NOTCONN => error.SocketNotConnected,
        .NOTSOCK => error.NotASocket,
        .OPNOTSUPP => error.OperationNotSupported,
        .PIPE => error.BrokenPipe,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 recv 系统调用，接收数据
fn sys_recv(fd: std.posix.socket_t, buf: []u8, flags: u32) !usize {
    const rc = system.recv(@intCast(fd), buf.ptr, buf.len, @intCast(flags));
    const err = errno(rc);
    if (err == .SUCCESS) return @intCast(rc);
    return switch (err) {
        .AGAIN => error.WouldBlock,
        .BADF => error.BadFd,
        .CONNREFUSED => error.ConnectionRefused,
        .CONNRESET => error.ConnectionResetByPeer,
        .FAULT => error.Fault,
        .INTR => error.Interrupted,
        .INVAL => error.InvalidValue,
        .NOMEM => error.SystemResources,
        .NOTCONN => error.SocketNotConnected,
        .NOTSOCK => error.NotASocket,
        .TIMEDOUT => error.Timeout,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 getsockopt 系统调用，获取 socket 选项
fn sys_getsockopt(fd: std.posix.socket_t, level: u32, optname: u32, optval: []u8, optlen: *std.posix.socklen_t) !void {
    const rc = system.getsockopt(@intCast(fd), @intCast(level), @intCast(optname), optval.ptr, optlen);
    const err = errno(rc);
    if (err == .SUCCESS) return;
    return switch (err) {
        .BADF => error.BadFd,
        .FAULT => error.Fault,
        .INVAL => error.InvalidValue,
        .NOPROTOOPT => error.ProtocolOptionNotAvailable,
        .NOTSOCK => error.NotASocket,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 epoll_create1 系统调用
fn sys_epoll_create1(flags: u32) !std.posix.fd_t {
    const rc = std.os.linux.epoll_create1(flags);
    const err = errno(rc);
    if (err == .SUCCESS) return @intCast(rc);
    return switch (err) {
        .INVAL => error.InvalidValue,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM => error.SystemResources,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 epoll_ctl 系统调用，控制 epoll 事件注册
fn sys_epoll_ctl(epfd: std.posix.fd_t, op: u32, fd: std.posix.fd_t, event: ?*std.os.linux.epoll_event) !void {
    const rc = std.os.linux.epoll_ctl(epfd, op, fd, event);
    const err = errno(rc);
    if (err == .SUCCESS) return;
    return switch (err) {
        .BADF => error.BadFd,
        .EXIST => error.FileDescriptorAlreadyRegistered,
        .INVAL => error.InvalidValue,
        .LOOP => error.LoopDetected,
        .NOENT => error.FileDescriptorNotRegistered,
        .NOMEM => error.SystemResources,
        .NOSPC => error.SystemResources,
        .PERM => error.OperationNotSupported,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 epoll_wait 系统调用，等待 I/O 事件
fn sys_epoll_wait(epfd: std.posix.fd_t, events: [*]std.os.linux.epoll_event, maxevents: u32, timeout: i32) !usize {
    const rc = std.os.linux.epoll_wait(epfd, events, maxevents, timeout);
    const err = errno(rc);
    if (err == .SUCCESS) return rc;
    return switch (err) {
        .BADF => error.BadFd,
        .FAULT => error.Fault,
        .INTR => error.Interrupted,
        .INVAL => error.InvalidValue,
        else => |e| unexpectedErrno(e),
    };
}

const Mutex = @import("../utils/mutex.zig").Mutex;

// 全局注册表，用于在 Worker 之间同步 listener 文件描述符
const Registry = struct {
    mutex: Mutex = .{},
    worker_epfds: std.array_list.Managed(std.posix.fd_t),
    listeners: std.array_list.Managed(std.posix.fd_t),

    fn init(allocator: std.mem.Allocator) Registry {
        return .{
            .worker_epfds = std.array_list.Managed(std.posix.fd_t).init(allocator),
            .listeners = std.array_list.Managed(std.posix.fd_t).init(allocator),
        };
    }
};

// 全局注册表单例
var global_registry: ?Registry = null;
// 全局注册表状态（三重状态：未初始化/初始化中/已初始化）
var global_registry_state = std.atomic.Value(enum(u8) { uninitialized, initializing, initialized }).init(.uninitialized);
// 已注册 Worker 计数，用于主线程等待所有 Worker 完成注册后再创建 listener
var registered_worker_count = std.atomic.Value(u32).init(0);

// 获取或初始化全局注册表（线程安全）
fn getRegistry() *Registry {
    if (global_registry_state.load(.acquire) == .initialized) {
        return &global_registry.?;
    }

    while (true) {
        if (global_registry_state.cmpxchgStrong(.uninitialized, .initializing, .acquire, .monotonic)) |old_val| {
            switch (old_val) {
                .initialized => return &global_registry.?,
                .initializing => {
                    std.Thread.yield() catch {};
                },
                else => unreachable,
            }
        } else {
            global_registry = Registry.init(std.heap.page_allocator);
            global_registry_state.store(.initialized, .release);
            return &global_registry.?;
        }
    }
}

// 注册 Worker：创建 epoll 实例，并将所有已有 listener 注册到该实例
pub fn registerWorker(config: WorkerConfig) !u32 {
    const epfd = try sys_epoll_create1(std.os.linux.EPOLL.CLOEXEC);
    tl_epoll_fd = epfd;
    tl_ev_count = 0;
    tl_ev_idx = 0;

    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    try reg.worker_epfds.append(epfd);

    // 将当前已有的 listener fd 全部注册到这个新的 epoll 实例中
    for (reg.listeners.items) |l_fd| {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = .{ .fd = @intCast(l_fd) },
        };
        try sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, l_fd, &ev);
    }

    const new_count = registered_worker_count.fetchAdd(1, .acq_rel) + 1;
    _ = std.os.linux.futex(
        @ptrCast(&registered_worker_count),
        .{ .cmd = .WAKE, .private = true },
        1,
        .{ .val2 = 0 },
        null,
        0,
    );
    std.log.info("posix_socket: worker {} registered (total={})", .{ config.worker_id, new_count });

    return @intCast(config.worker_id);
}

// 等待指定数量的 Worker 完成注册
pub fn waitForWorkerCount(n: usize) void {
    const target: u32 = @intCast(n);
    while (registered_worker_count.load(.acquire) < target) {
        const current = registered_worker_count.load(.acquire);
        if (current >= target) break;
        _ = std.os.linux.futex(
            @ptrCast(&registered_worker_count),
            .{ .cmd = .WAIT, .private = true },
            current,
            .{ .timeout = null },
            null,
            0,
        );
    }
}

// 注销 Worker：关闭 epoll 实例并从注册表中移除
pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
    if (tl_epoll_fd != -1) {
        const epfd = tl_epoll_fd;
        tl_epoll_fd = -1;
        sys_close(epfd);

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

// 创建并绑定监听 socket，注册到所有 Worker 的 epoll 实例
pub fn listen(port: u16) !u64 {
    const fd = try sys_socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
    errdefer sys_close(fd);

    try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));

    var addr = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = 0,
        .zero = [_]u8{0} ** 8,
    };
    try sys_bind(fd, @ptrCast(&addr), @sizeOf(std.posix.sockaddr.in));
    try sys_listen(fd, 65535);

    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    try reg.listeners.append(fd);

    for (reg.worker_epfds.items) |epfd| {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = .{ .fd = @intCast(fd) },
        };
        sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, fd, &ev) catch |err| {
            std.log.warn("Failed to add listener fd {} to epoll {}: {any}", .{ fd, epfd, err });
        };
    }

    return @intCast(fd);
}

// 为每个已注册 Worker 创建独立的 SO_REUSEPORT 监听 socket，
// 由内核按连接四元组哈希分发到不同 Worker，避免单 Worker 抢收所有连接。
pub fn listenOnAllShards(port: u16) !void {
    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    if (reg.worker_epfds.items.len == 0) {
        std.log.warn("listenOnAllShards: no worker registered yet, falling back to single listener", .{});
        _ = try listen(port);
        return;
    }

    for (reg.worker_epfds.items) |epfd| {
        const fd = try sys_socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
        errdefer sys_close(fd);

        try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
        try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1)));

        var addr = std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = std.mem.nativeToBig(u16, port),
            .addr = 0,
            .zero = [_]u8{0} ** 8,
        };
        try sys_bind(fd, @ptrCast(&addr), @sizeOf(std.posix.sockaddr.in));
        try sys_listen(fd, 65535);

        try reg.listeners.append(fd);

        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = .{ .fd = @intCast(fd) },
        };
        sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, fd, &ev) catch |err| {
            std.log.warn("Failed to add listener fd {} to epoll {}: {any}", .{ fd, epfd, err });
        };
    }

    std.log.info("posix_socket: created {} SO_REUSEPORT listeners on port {}", .{ reg.worker_epfds.items.len, port });
}

// 接受新连接，并将连接注册到当前线程的 epoll 实例
pub fn accept(listener_id: u64) !u64 {
    const l_fd: std.posix.socket_t = @intCast(listener_id);
    var addr: std.posix.sockaddr = undefined;
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr);
    const conn_fd = try sys_accept(l_fd, &addr, &addr_len, std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC);
    errdefer sys_close(conn_fd);

    if (tl_epoll_fd != -1) {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.OUT | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.ET,
            .data = .{ .fd = @intCast(conn_fd) },
        };
        try sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, conn_fd, &ev);
    }

    return @intCast(conn_fd);
}

// 解析主机地址为 sockaddr_in 结构
fn resolveAddress(host: []const u8, port: u16) !std.posix.sockaddr.in {
    if (std.mem.eql(u8, host, "localhost")) {
        const ip = try std.Io.net.Ip4Address.parse("127.0.0.1", port);
        return std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = std.mem.nativeToBig(u16, ip.port),
            .addr = std.mem.readInt(u32, &ip.bytes, .big),
            .zero = [_]u8{0} ** 8,
        };
    }
    if (std.Io.net.Ip4Address.parse(host, port)) |ip| {
        return std.posix.sockaddr.in{
            .family = std.posix.AF.INET,
            .port = std.mem.nativeToBig(u16, ip.port),
            .addr = std.mem.readInt(u32, &ip.bytes, .big),
            .zero = [_]u8{0} ** 8,
        };
    } else |_| {
        return error.UnknownHost;
    }
}

// 建立非阻塞连接，等待连接完成并检查错误
pub fn connect(host: []const u8, port: u16) !u64 {
    const addr = try resolveAddress(host, port);
    const fd = try sys_socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
    errdefer sys_close(fd);

    sys_connect(fd, @ptrCast(&addr), @sizeOf(std.posix.sockaddr.in)) catch |err| switch (err) {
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
            try sys_getsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.ERROR, std.mem.asBytes(&socket_err), &len);
            if (socket_err != 0) {
                return error.ConnectionRefused;
            }
        },
        else => return err,
    };

    if (tl_epoll_fd != -1) {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.OUT | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.ET,
            .data = .{ .fd = @intCast(fd) },
        };
        try sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, fd, &ev);
    }

    return @intCast(fd);
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    const fd: std.posix.socket_t = @intCast(conn_id);
    return sys_send(fd, buf, 0);
}

// 从指定连接接收数据
pub fn recv(conn_id: u64, out: []u8) !usize {
    const fd: std.posix.socket_t = @intCast(conn_id);
    return sys_recv(fd, out, 0);
}

pub fn close(conn_id: u64) !void {
    const fd: std.posix.socket_t = @intCast(conn_id);
    sys_close(fd);
}

// 在指定 Worker 上等待 I/O 事件
pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    _ = worker_id;
    if (tl_epoll_fd == -1) return 0;
    tl_ev_idx = 0;
    const n = try sys_epoll_wait(tl_epoll_fd, &tl_events, tl_events.len, timeout_ms);
    tl_ev_count = n;
    return n;
}

// 轻量驱动：posix_socket 模式下无专用引擎，直接回退到 waitOn(0)
pub fn driveOnce() !usize {
    return try waitOn(0, 0);
}

// 轻量驱动 + 发布事件：posix_socket 模式下与 driveOnce 相同
pub fn driveAndPublish() !usize {
    return try waitOn(0, 0);
}

// 在指定 Worker 上逐个取出就绪事件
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
            // 监听器事件不携带数据载荷
            .data = null,
            .data_len = 0,
        };
    }

    const typ: zabi.EventType = blk: {
        if (ev.events & std.os.linux.EPOLL.ERR != 0 or ev.events & std.os.linux.EPOLL.HUP != 0) {
            break :blk .err;
        }
        if (ev.events & std.os.linux.EPOLL.RDHUP != 0) {
            break :blk .closed;
        }
        if (ev.events & std.os.linux.EPOLL.IN != 0) {
            // TODO: 当前 posix 后端没有按 fd 类型区分 TCP/UDP
            // 若 fd 是 UDP socket 应返回 .udp_recv_ready
            // 暂以 .recv_ready 兼容（与原行为一致）
            break :blk .recv_ready;
        }
        if (ev.events & std.os.linux.EPOLL.OUT != 0) {
            break :blk .send_ready;
        }
        break :blk .err;
    };

    return SocketEvent{
        .typ = typ,
        .conn_id = @intCast(fd),
        // posix 后端：数据通过 sys_recv() 同步取出，本函数不承载载荷
        .data = null,
        .data_len = 0,
    };
}

// 批量发送多个请求
pub fn sendBatchMulti(reqs: []const socket.SendRequest) !usize {
    var sent: usize = 0;
    for (reqs) |req| {
        _ = sys_send(@intCast(req.conn_id), req.buf, 0) catch |err| {
            if (sent > 0) return sent;
            return err;
        };
        sent += 1;
    }
    return sent;
}

pub fn getXdpDebugInfo() ?anyopaque {
    return null;
}
