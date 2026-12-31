//! POSIX socket 实现：基于 epoll 多路复用的非阻塞 TCP socket 操作。
const std = @import("std");
const socket_traits = @import("../../traits/socket.zig");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const swallowed = @import("../../utils/swallowed.zig");
const udp_gro = @import("udp_gro.zig");
const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;
const SendRequest = socket_traits.SendRequest;
const HandleCodec = socket_traits.HandleCodec;
pub const BufferView = socket_traits.BufferView;
pub const ZcBuffer = BufferView;
pub const UdpHandle = u64;
pub const UdpRecv = struct {
    n: usize,
    conn_id: UdpHandle,
    remote_ip: u32 = 0,
    remote_port: u16 = 0,
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    is_ipv6: bool = false,
    /// UDP GRO：非 0 表示 out 中是 gso_size 对齐的多个数据报。
    gso_size: u16 = 0,
};
pub const ConnState = enum {
    init,
    bound,
    listening,
    connecting,
    connected,
    closing,
    closed,
    fallback,
};

// 线程本地 epoll 状态
threadlocal var tl_epoll_fd: i32 = -1;
threadlocal var tl_fd_count: usize = 0;
threadlocal var tl_ev_count: usize = 0;
threadlocal var tl_ev_idx: usize = 0;
threadlocal var tl_events: [128]std.os.linux.epoll_event = undefined;

const sysmod = @import("socket_sys.zig");
const sys_epoll_create1 = sysmod.sys_epoll_create1;
const sys_socket = sysmod.sys_socket;
const sys_bind = sysmod.sys_bind;
const sys_listen = sysmod.sys_listen;
const sys_accept = sysmod.sys_accept;
const sys_close = sysmod.sys_close;
const sys_send = sysmod.sys_send;
const sys_recv = sysmod.sys_recv;
const sys_connect = sysmod.sys_connect;
const sys_epoll_ctl = sysmod.sys_epoll_ctl;
const sys_epoll_wait = sysmod.sys_epoll_wait;
const sys_getsockopt = sysmod.sys_getsockopt;

// P2-9: epoll data 自描述标记
// epoll_event.data 是 64 位联合体。把"该 fd 是否为 listener"编码进最高位、
// 低 32 位存 fd，reapOn 便不再需要持全局 Registry 锁线性扫描 listener 表
// （原实现每个就绪事件一次全局锁，多 Worker 下是明确的锁热点）。
// 所有注册点必须走 listenerEventData()/connEventData() 写入完整 64 位：
// 只写 .fd 字段时高 32 位是未定义残留，可能被误判为 listener。
const EPOLL_FD_MASK: u64 = 0xffff_ffff;
const EPOLL_LISTENER_TAG: u64 = 1 << 63;

inline fn listenerEventData(fd: std.posix.fd_t) std.os.linux.epoll_data {
    return .{ .u64 = EPOLL_LISTENER_TAG | (@as(u64, @as(u32, @intCast(fd))) & EPOLL_FD_MASK) };
}

inline fn connEventData(fd: std.posix.fd_t) std.os.linux.epoll_data {
    return .{ .u64 = @as(u64, @as(u32, @intCast(fd))) & EPOLL_FD_MASK };
}

inline fn eventFd(ev: *const std.os.linux.epoll_event) std.posix.fd_t {
    return @intCast(ev.data.u64 & EPOLL_FD_MASK);
}

inline fn eventIsListener(ev: *const std.os.linux.epoll_event) bool {
    return (ev.data.u64 & EPOLL_LISTENER_TAG) != 0;
}

// 全局注册表，用于在 Worker 之间同步 listener 文件描述符
const Registry = struct {
    mutex: Mutex = .{},
    allocator: std.mem.Allocator,
    // 0.16 起 std.ArrayList 为 unmanaged，显式保存 allocator，不再使用已废弃的 Managed 包装。
    worker_epfds: std.ArrayList(std.posix.fd_t) = .empty,
    listeners: std.ArrayList(std.posix.fd_t) = .empty,

    fn init(allocator: std.mem.Allocator) Registry {
        return .{ .allocator = allocator };
    }
};

// 全局注册表单例
var global_registry: ?Registry = null;
// 全局注册表状态（三重状态：未初始化/初始化中/已初始化）
var global_registry_state = std.atomic.Value(enum(u8) { uninitialized, initializing, initialized }).init(.uninitialized);
// 已注册 Worker 计数，用于主线程等待所有 Worker 完成注册后再创建 listener
var registered_worker_count = std.atomic.Value(u32).init(0);
// 全局监听器计数，用于无锁快速判定是否有任何监听套接字已安装
pub var global_listener_count = std.atomic.Value(usize).init(0);

pub fn hasActiveSockets() bool {
    return tl_fd_count > 0 or global_listener_count.load(.acquire) > 0;
}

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
                    std.Thread.yield() catch {
                        swallowed.note(.thread_yield);
                    };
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

/// 运行时生命周期初始化（幂等）
pub fn initRuntime() void {
    _ = getRegistry();
}

/// 获取已注册 Worker 数量（用于拓扑对齐）
pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    const count = registered_worker_count.load(.acquire);
    return if (count > 0) count else 1;
}

pub fn setWorkersCount(count: usize) void {
    _ = count;
}

/// 获取队列数量（POSIX 单后端固定为 1）
pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    return 1;
}

/// 查询连接状态（通过 fcntl 检测描述符是否仍有效）
pub fn getStateById(conn_id: u64) ConnState {
    const fd = HandleCodec.decodePosixFd(conn_id) orelse return .closed;
    const rc = std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return .closed;
    return .connected;
}

/// 设置连接归属 Worker（POSIX 内核栈无需应用层绑定，为空操作）
pub fn setConnWorker(conn_id: u64, worker_id: u16) void {
    _ = conn_id;
    _ = worker_id;
}

/// 确保当前线程的 epoll 实例已初始化（用于 AF_XDP 混合模式下 Worker 挂载 POSIX 上游事件）
pub fn ensureThreadEpoll() !i32 {
    if (tl_epoll_fd != -1) return tl_epoll_fd;
    const epfd = try sys_epoll_create1(std.os.linux.EPOLL.CLOEXEC);
    tl_epoll_fd = epfd;
    tl_ev_count = 0;
    tl_ev_idx = 0;
    return epfd;
}

pub fn getThreadEpoll() i32 {
    return tl_epoll_fd;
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

    try reg.worker_epfds.append(reg.allocator, epfd);

    // 将当前已有的 listener fd 全部注册到这个新的 epoll 实例中
    for (reg.listeners.items) |l_fd| {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = listenerEventData(l_fd),
        };
        try sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, l_fd, &ev);
        tl_fd_count += 1;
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
/// Zig 0.16 移除了 std.time 的 milli 系列时钟 API，本地单调毫秒时钟走
/// clock_gettime（与 zlcore 其余模块同款口径；MONOTONIC 免疫墙钟跳变，适合做 deadline）。
fn nowMsMonotonic() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), 1_000_000);
}

pub fn waitForWorkerCount(n: usize) void {
    const target: u32 = @intCast(n);
    // P0-fix: 有界等待。worker 注册失败时计数永不到达 n，原实现无超时 futex
    // 会让调用线程永久休眠。每次 futex WAIT 带 100ms 超时，整体 10s 预算，
    // 超时打 err 日志后返回，由调用方决定后续动作。
    const deadline = nowMsMonotonic() + 10_000;
    while (registered_worker_count.load(.acquire) < target) {
        const current = registered_worker_count.load(.acquire);
        if (current >= target) break;
        const ts = std.os.linux.timespec{ .sec = 0, .nsec = 100_000_000 };
        _ = std.os.linux.futex(
            @ptrCast(&registered_worker_count),
            .{ .cmd = .WAIT, .private = true },
            current,
            .{ .timeout = &ts },
            null,
            0,
        );
        if (nowMsMonotonic() > deadline) {
            std.log.err("posix waitForWorkerCount: timed out after 10s (target={d} current={d})", .{ target, current });
            return;
        }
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
                // P3-13: 使用 orderedRemove 保持 worker_epfds 顺序（可诊断性优先）。
                // swapRemove 虽 O(1) 但打乱顺序，导致日志中 worker 编号跳跃。
                // worker_epfds 列表通常很短（< CPU 核数），O(n) 开销可忽略。
                _ = reg.worker_epfds.orderedRemove(idx);
                break;
            }
        }
    }
}

// 辅助函数：创建监听 socket，优先 IPv6 双栈 (IPV6_V6ONLY = 0)，失败则回退至 IPv4
fn createListenerSocket(port: u16, reuseport: bool) !std.posix.fd_t {
    // 优先尝试 IPv6 双栈 socket (IPV6_V6ONLY = 0)，可同时监听 IPv4 与 IPv6
    if (sys_socket(std.posix.AF.INET6, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0)) |fd| {
        errdefer sys_close(fd);
        _ = std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1))) catch {
            swallowed.note(.sockopt);
        };
        if (reuseport) {
            _ = std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1))) catch {
                swallowed.note(.sockopt);
            };
        }
        // 关闭 IPV6_V6ONLY，允许同时接收 IPv4-mapped 流量
        _ = std.posix.setsockopt(fd, std.posix.IPPROTO.IPV6, std.posix.IPV6.V6ONLY, &std.mem.toBytes(@as(c_int, 0))) catch {
            swallowed.note(.sockopt);
        };

        var sin6 = std.posix.sockaddr.in6{
            .family = std.posix.AF.INET6,
            .port = std.mem.nativeToBig(u16, port),
            .flowinfo = 0,
            .addr = [_]u8{0} ** 16,
            .scope_id = 0,
        };
        if (sys_bind(fd, @ptrCast(&sin6), @sizeOf(std.posix.sockaddr.in6))) |_| {
            try sys_listen(fd, 65535);
            return fd;
        } else |_| {
            sys_close(fd);
        }
    } else |_| {}

    // IPv6 创建或绑定失败时，回退到标准 IPv4
    const fd = try sys_socket(std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
    errdefer sys_close(fd);

    try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
    if (reuseport) {
        try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1)));
    }

    var addr = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = 0,
        .zero = [_]u8{0} ** 8,
    };
    try sys_bind(fd, @ptrCast(&addr), @sizeOf(std.posix.sockaddr.in));
    try sys_listen(fd, 65535);

    return fd;
}

// 创建并绑定监听 socket，注册到所有 Worker 的 epoll 实例
pub fn listen(port: u16) !u64 {
    const fd = try createListenerSocket(port, false);
    errdefer sys_close(fd);

    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    try reg.listeners.append(reg.allocator, fd);
    _ = global_listener_count.fetchAdd(1, .release);

    for (reg.worker_epfds.items) |epfd| {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = listenerEventData(fd),
        };
        sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, fd, &ev) catch |err| {
            std.log.warn("Failed to add listener fd {} to epoll {}: {any}", .{ fd, epfd, err });
        };
    }

    return HandleCodec.encodePosixFd(fd);
}

// 为每个已注册 Worker 创建独立的 SO_REUSEPORT 监听 socket，
// 由内核按连接四元组哈希分发到不同 Worker，避免单 Worker 抢收所有连接。
pub fn listenOnAllShards(port: u16) !u64 {
    const reg = getRegistry();
    reg.mutex.lock();
    defer reg.mutex.unlock();

    if (reg.worker_epfds.items.len == 0) {
        std.log.warn("listenOnAllShards: no worker registered yet, falling back to single listener", .{});
        return try listen(port);
    }

    var first_fd: ?std.posix.socket_t = null;
    for (reg.worker_epfds.items) |epfd| {
        const fd = try createListenerSocket(port, true);
        errdefer sys_close(fd);

        try reg.listeners.append(reg.allocator, fd);
        _ = global_listener_count.fetchAdd(1, .release);
        if (first_fd == null) first_fd = fd;

        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = listenerEventData(fd),
        };
        sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, fd, &ev) catch |err| {
            std.log.warn("Failed to add listener fd {} to epoll {}: {any}", .{ fd, epfd, err });
        };
    }

    std.log.info("posix_socket: created {} SO_REUSEPORT listeners on port {}", .{ reg.worker_epfds.items.len, port });
    return HandleCodec.encodePosixFd(first_fd.?);
}

// 接受新连接，并将连接注册到当前线程的 epoll 实例
pub fn accept(listener_id: u64) !u64 {
    const l_fd: std.posix.socket_t = HandleCodec.decodePosixFd(listener_id) orelse return error.BadFd;
    var addr: std.posix.sockaddr.storage = undefined;
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);
    const conn_fd = try sys_accept(l_fd, &addr, &addr_len, std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC);
    errdefer sys_close(conn_fd);

    // 尽力而为关闭 Nagle：posix 路径与用户态栈的时延口径保持一致（keep-alive
    // 小响应场景避免 40ms 级停顿）；失败仅计入 sockopt 吞错计数，不阻塞 accept。
    std.posix.setsockopt(conn_fd, std.os.linux.IPPROTO.TCP, std.os.linux.TCP.NODELAY, &std.mem.toBytes(@as(c_int, 1))) catch {
        swallowed.note(.sockopt);
    };

    if (tl_epoll_fd != -1) {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.OUT | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.ET,
            .data = connEventData(conn_fd),
        };
        try sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, conn_fd, &ev);
        tl_fd_count += 1;
    }

    return HandleCodec.encodePosixFd(conn_fd);
}

/// WAF：返回 TCP 连接对端 IPv4/IPv6。AF_INET 填 ip4；AF_INET6 中 IPv4-mapped
/// 归一为 IPv4，原生 IPv6 填 ip6 并标记 family=AF_INET6。未知/非 fd → null。
/// 每连接至多在 accept 后调用一次（非数据面热路径）：惰性 getpeername，无缓存/无生命周期负担。
pub fn peerAddr(conn_id: u64) ?socket_traits.PeerAddr {
    const fd: std.posix.socket_t = HandleCodec.decodePosixFd(conn_id) orelse return null;
    // 监听 socket 为 IPv6 双栈（IPV6_V6ONLY=0），IPv4 客户端以 ::ffff:a.b.c.d 形式出现；
    // 必须用 storage 尺寸接收地址，否则 IPv6 sockaddr 会被截断。
    var raw: [@sizeOf(std.posix.sockaddr.storage)]u8 align(@alignOf(std.posix.sockaddr.storage)) = undefined;
    var len: std.posix.socklen_t = @intCast(raw.len);
    std.posix.getpeername(fd, @ptrCast(&raw), &len) catch return null;
    const family = std.mem.readInt(u16, raw[0..2], @import("builtin").cpu.arch.endian());
    if (family == std.posix.AF.INET) {
        var in: std.posix.sockaddr.in = undefined;
        @memcpy(std.mem.asBytes(&in), raw[0..@sizeOf(std.posix.sockaddr.in)]);
        return .{ .ip4 = in.addr, .port = in.port, .family = family, .generation = 0 };
    }
    if (family == std.posix.AF.INET6) {
        var in6: std.posix.sockaddr.in6 = undefined;
        @memcpy(std.mem.asBytes(&in6), raw[0..@sizeOf(std.posix.sockaddr.in6)]);
        // IPv4-mapped（::ffff:a.b.c.d）归一为 IPv4；原生 IPv6 保留 16 字节地址。
        const is_mapped = std.mem.allEqual(u8, in6.addr[0..10], 0) and in6.addr[10] == 0xff and in6.addr[11] == 0xff;
        if (is_mapped) {
            const ip_bytes: [4]u8 = in6.addr[12..16].*;
            const ip4 = std.mem.readInt(u32, &ip_bytes, @import("builtin").cpu.arch.endian());
            return .{ .ip4 = ip4, .port = in6.port, .family = std.posix.AF.INET, .generation = 0 };
        }
        return .{ .ip6 = in6.addr, .port = in6.port, .family = std.posix.AF.INET6, .generation = 0 };
    }
    return null;
}

pub fn acceptOn(listener_id: u64, worker_id: u16) !u64 {
    _ = worker_id;
    return accept(listener_id);
}

pub fn acceptBatch(listener_id: u64, max_conns: usize, out_conns: []u64) !usize {
    var count: usize = 0;
    while (count < max_conns and count < out_conns.len) {
        const conn_id = accept(listener_id) catch |err| switch (err) {
            error.WouldBlock => break,
            else => return err,
        };
        out_conns[count] = conn_id;
        count += 1;
    }
    return count;
}

const PosixAddress = union(enum) {
    ipv4: std.posix.sockaddr.in,
    ipv6: std.posix.sockaddr.in6,
    unix: std.posix.sockaddr.un,

    pub fn family(self: PosixAddress) u32 {
        return switch (self) {
            .ipv4 => std.posix.AF.INET,
            .ipv6 => std.posix.AF.INET6,
            .unix => std.posix.AF.UNIX,
        };
    }

    pub fn ptr(self: *const PosixAddress) *const anyopaque {
        return switch (self.*) {
            .ipv4 => |*s| @ptrCast(s),
            .ipv6 => |*s| @ptrCast(s),
            .unix => |*s| @ptrCast(s),
        };
    }

    pub fn len(self: PosixAddress) u32 {
        return switch (self) {
            .ipv4 => @sizeOf(std.posix.sockaddr.in),
            .ipv6 => @sizeOf(std.posix.sockaddr.in6),
            .unix => @sizeOf(std.posix.sockaddr.un),
        };
    }
};

fn parseIpv4Opt(text: []const u8) ?u32 {
    var parts_it = std.mem.splitScalar(u8, text, '.');
    var parts: [4]u8 = undefined;
    var count: usize = 0;
    while (parts_it.next()) |part| {
        if (count >= parts.len) return null;
        parts[count] = std.fmt.parseUnsigned(u8, part, 10) catch return null;
        count += 1;
    }
    if (count != parts.len) return null;
    return (@as(u32, parts[0]) << 24) |
        (@as(u32, parts[1]) << 16) |
        (@as(u32, parts[2]) << 8) |
        @as(u32, parts[3]);
}

fn parseIpv6Opt(text: []const u8) ?[16]u8 {
    var result: [16]u8 = [_]u8{0} ** 16;
    const double_colon = std.mem.indexOf(u8, text, "::");
    if (double_colon) |idx| {
        const left = text[0..idx];
        const right = text[idx + 2 ..];

        var left_groups: usize = 0;
        if (left.len > 0) {
            var left_it = std.mem.splitScalar(u8, left, ':');
            while (left_it.next()) |part| {
                if (part.len == 0) return null;
                if (left_groups >= 8) return null;
                const group = std.fmt.parseUnsigned(u16, part, 16) catch return null;
                result[left_groups * 2] = @intCast(group >> 8);
                result[left_groups * 2 + 1] = @intCast(group & 0xFF);
                left_groups += 1;
            }
        }

        var right_groups: usize = 0;
        var right_buf: [8]u16 = undefined;
        if (right.len > 0) {
            var right_it = std.mem.splitScalar(u8, right, ':');
            while (right_it.next()) |part| {
                if (part.len == 0) return null;
                if (right_groups >= 8) return null;
                right_buf[right_groups] = std.fmt.parseUnsigned(u16, part, 16) catch return null;
                right_groups += 1;
            }
        }

        if (left_groups + right_groups > 7) return null;
        var i: usize = 0;
        while (i < right_groups) : (i += 1) {
            const pos = 8 - right_groups + i;
            result[pos * 2] = @intCast(right_buf[i] >> 8);
            result[pos * 2 + 1] = @intCast(right_buf[i] & 0xFF);
        }
        return result;
    }

    var groups: usize = 0;
    var it = std.mem.splitScalar(u8, text, ':');
    while (it.next()) |part| {
        if (part.len == 0) return null;
        if (groups >= 8) return null;
        const group = std.fmt.parseUnsigned(u16, part, 16) catch return null;
        result[groups * 2] = @intCast(group >> 8);
        result[groups * 2 + 1] = @intCast(group & 0xFF);
        groups += 1;
    }
    if (groups != 8) return null;
    return result;
}

// 域名/主机名 DNS 解析（读取系统 /etc/hosts 与 /etc/resolv.conf，纯 Zig 零 libc 依赖）
fn resolveDnsIpv4(host: []const u8, port: u16) ?u32 {
    if (std.mem.eql(u8, host, "localhost")) return 0x7F000001;
    if (parseIpv4Opt(host)) |ip| return ip;
    if (host.len == 0 or std.mem.indexOfScalar(u8, host, '.') == null) return null;
    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hn = std.Io.net.HostName.init(host) catch return null;
    var res_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var queue = std.Io.Queue(std.Io.net.HostName.LookupResult).init(&res_buf);
    hn.lookup(io, &queue, .{ .port = port }) catch return null;
    while (queue.getOne(io)) |res| {
        switch (res) {
            .address => |addr| switch (addr) {
                .ip4 => |ip4| return std.mem.readInt(u32, &ip4.bytes, .big),
                .ip6 => {},
            },
            .canonical_name => {},
        }
    } else |_| {}
    return null;
}

// 域名/主机名 IPv6 DNS 解析（读取系统 /etc/hosts 与 /etc/resolv.conf，提取 AAAA 记录）
fn resolveDnsIpv6(host: []const u8, port: u16) ?[16]u8 {
    if (parseIpv6Opt(host)) |ip| return ip;
    if (host.len == 0 or std.mem.indexOfScalar(u8, host, '.') == null) return null;
    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hn = std.Io.net.HostName.init(host) catch return null;
    var res_buf: [16]std.Io.net.HostName.LookupResult = undefined;
    var queue = std.Io.Queue(std.Io.net.HostName.LookupResult).init(&res_buf);
    hn.lookup(io, &queue, .{ .port = port }) catch return null;
    while (queue.getOne(io)) |res| {
        switch (res) {
            .address => |addr| switch (addr) {
                .ip4 => {},
                .ip6 => |ip6| return ip6.bytes,
            },
            .canonical_name => {},
        }
    } else |_| {}
    return null;
}

// 解析主机地址为 PosixAddress 结构 (支持 IPv4、IPv6、UDS 及原生 DNS 解析)
fn resolveAddress(host: []const u8, port: u16) !PosixAddress {
    var path = host;
    var is_unix = false;
    if (std.mem.startsWith(u8, path, "unix-dgram:")) {
        path = path["unix-dgram:".len..];
        is_unix = true;
    } else if (std.mem.startsWith(u8, path, "unix:")) {
        path = path["unix:".len..];
        is_unix = true;
    } else if (std.mem.startsWith(u8, path, "/") or std.mem.startsWith(u8, path, "./")) {
        is_unix = true;
    }
    if (is_unix) {
        var un = std.posix.sockaddr.un{
            .family = std.posix.AF.UNIX,
            .path = [_]u8{0} ** 108,
        };
        const n = @min(path.len, un.path.len - 1);
        @memcpy(un.path[0..n], path[0..n]);
        return PosixAddress{ .unix = un };
    }

    var clean_host = host;
    if (std.mem.startsWith(u8, clean_host, "udp://")) {
        clean_host = clean_host["udp://".len..];
    } else if (std.mem.startsWith(u8, clean_host, "tcp://")) {
        clean_host = clean_host["tcp://".len..];
    }

    if (std.mem.eql(u8, clean_host, "localhost") or std.mem.eql(u8, clean_host, "127.0.0.1")) { // allow-hardcoded: 回环主机名/地址特判
        return PosixAddress{
            .ipv4 = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, 0x7F000001),
                .zero = [_]u8{0} ** 8,
            },
        };
    }
    if (std.mem.indexOfScalar(u8, clean_host, ':') != null) {
        if (parseIpv6Opt(clean_host)) |addr6| {
            return PosixAddress{
                .ipv6 = .{
                    .family = std.posix.AF.INET6,
                    .port = std.mem.nativeToBig(u16, port),
                    .flowinfo = 0,
                    .addr = addr6,
                    .scope_id = 0,
                },
            };
        }
        return error.UnknownHost;
    }
    if (parseIpv4Opt(clean_host)) |addr4| {
        return PosixAddress{
            .ipv4 = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, addr4),
                .zero = [_]u8{0} ** 8,
            },
        };
    }
    // DNS 域名解析回退（读取 /etc/hosts 与 /etc/resolv.conf，支持 IPv4 A 与 IPv6 AAAA）
    if (resolveDnsIpv4(clean_host, port)) |addr4| {
        return PosixAddress{
            .ipv4 = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, addr4),
                .zero = [_]u8{0} ** 8,
            },
        };
    }
    if (resolveDnsIpv6(clean_host, port)) |addr6| {
        return PosixAddress{
            .ipv6 = .{
                .family = std.posix.AF.INET6,
                .port = std.mem.nativeToBig(u16, port),
                .flowinfo = 0,
                .addr = addr6,
                .scope_id = 0,
            },
        };
    }
    return error.UnknownHost;
}

// 建立非阻塞连接，等待连接完成并检查错误 (支持 IPv4/IPv6/UDS/UDP)
//
// P1-6 警告：此函数在 EINPROGRESS 后使用 poll(2000ms) 同步阻塞等待连接完成，
// 会卡住调用线程最多 2 秒。**禁止在 Worker 事件循环线程中调用**——
// Worker 线程应使用 connectAsync/serviceConnects 异步建联。
// 此函数仅供初始化阶段或独立线程使用。
pub fn connectWithProtoAndIp(proto: u8, host: []const u8, port: u16, resolved_ip: u32) !u64 {
    const is_dgram = (proto == 1 or proto == 3 or
        std.mem.startsWith(u8, host, "udp://") or
        std.mem.startsWith(u8, host, "unix-dgram:"));
    const addr = if (resolved_ip != 0)
        PosixAddress{
            .ipv4 = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, port),
                .addr = std.mem.nativeToBig(u32, resolved_ip),
                .zero = [_]u8{0} ** 8,
            },
        }
    else
        try resolveAddress(host, port);

    const sock_type: u32 = if (is_dgram)
        std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC
    else
        std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC;
    const fd = try sys_socket(addr.family(), sock_type, 0);
    errdefer sys_close(fd);

    sys_connect(fd, addr.ptr(), addr.len()) catch |err| switch (err) {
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
            .data = connEventData(fd),
        };
        try sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, fd, &ev);
        tl_fd_count += 1;
    }

    return HandleCodec.encodePosixFd(fd);
}

pub fn connectWithProto(proto: u8, host: []const u8, port: u16) !u64 {
    return connectWithProtoAndIp(proto, host, port, 0);
}

pub fn connect(host: []const u8, port: u16) !u64 {
    const proto: u8 = if (std.mem.startsWith(u8, host, "udp://"))
        1
    else if (std.mem.startsWith(u8, host, "unix-dgram:"))
        3
    else if (std.mem.startsWith(u8, host, "unix:"))
        2
    else
        0;
    return connectWithProtoAndIp(proto, host, port, 0);
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    const fd: std.posix.socket_t = HandleCodec.decodePosixFd(conn_id) orelse return error.BadFd;
    return sys_send(fd, buf, 0);
}

// 从指定连接接收数据
pub fn recv(conn_id: u64, out: []u8) !usize {
    const fd: std.posix.socket_t = HandleCodec.decodePosixFd(conn_id) orelse return error.BadFd;
    return sys_recv(fd, out, 0);
}

pub fn close(conn_id: u64) !void {
    const fd: std.posix.socket_t = HandleCodec.decodePosixFd(conn_id) orelse return error.BadFd;
    if (tl_epoll_fd != -1) {
        _ = std.os.linux.epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_DEL, fd, null);
        tl_fd_count -|= 1;
    }
    sys_close(fd);
}

// P4 异步外联（docs/08 §3.1/§7-P4）
// connectAsync/adoptOutgoingConn/serviceConnects 为反向代理建桥的 Net 契约：
// zlstack 路径由 DecoupledSocketAdapter 以 shard 出站队列 + drain 实现；posix 后端
// 用线程本地 pending 表 + worker 每轮 serviceConnects 轮询提供等价语义（纯事件
// 驱动：无后台线程、无 sleep 自旋，worker 事件循环零阻塞）。
// req 采用 anytype 鸭子类型匹配 zlwebserver ConnectRequest 的字段契约
// （host/port/result_id/result_err/done/cancelled）—— zlcore 不得反向 import 应用类型。

const AsyncConnectReq = struct {
    host: []const u8,
    port: u16,
    proto: u8 = 0,
    resolved_ip: u32 = 0,
    result_id: ?u64 = null,
    result_err: ?anyerror = null,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    cancelled: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

const AsyncConnectSlot = struct {
    fd: i32,
    req: *AsyncConnectReq,
};

// 必须 threadlocal：每个 worker 线程维护自己的 pending 表（与 tl_epoll_fd 同归属）。
// 若做成全局，多 worker 并发 serviceConnects 会互相消除/覆盖对方的 pending 项：
// 轻则请求卡在 ProxyConnecting 无响应，重则 tl_async_count 在 0 处下溢（Debug panic /
// ReleaseFast 内存破坏）。loopback 瞬时完成会掩盖，真实 RTT 下必现。
threadlocal var tl_async_conns: [1024]AsyncConnectSlot = undefined;
threadlocal var tl_async_count: usize = 0;

const WaitOnZeroPolicy = struct {
    enabled: bool = true,
    only_on_ready: bool = true,
};
threadlocal var tl_wait_on_zero_policy: ?WaitOnZeroPolicy = null;

fn parseEnvBool(raw: []const u8, fallback: bool) bool {
    if (std.ascii.eqlIgnoreCase(raw, "1") or std.ascii.eqlIgnoreCase(raw, "true") or std.ascii.eqlIgnoreCase(raw, "yes")) return true;
    if (std.ascii.eqlIgnoreCase(raw, "0") or std.ascii.eqlIgnoreCase(raw, "false") or std.ascii.eqlIgnoreCase(raw, "no")) return false;
    return fallback;
}

fn waitOnZeroPolicy() WaitOnZeroPolicy {
    if (tl_wait_on_zero_policy) |policy| return policy;
    const policy = WaitOnZeroPolicy{
        .enabled = if (std.c.getenv("ZLSTACK_POSIX_WAIT_ON_ZERO")) |raw|
            parseEnvBool(std.mem.span(raw), true)
        else
            true,
        .only_on_ready = if (std.c.getenv("ZLSTACK_POSIX_WAIT_ON_ZERO_ONLY_READY")) |raw|
            parseEnvBool(std.mem.span(raw), true)
        else
            true,
    };
    tl_wait_on_zero_policy = policy;
    return policy;
}

/// 是否允许 zlcore poll 在没有嵌套 POSIX readiness 事件时调用零超时 epoll。
/// 默认只在外层 worker epoll 返回 EPOLL_POSIX_TAG 后调用，避免每轮重复 epoll_wait(0)。
pub fn shouldWaitOnZero(saw_posix_ready: bool) bool {
    const policy = waitOnZeroPolicy();
    if (!policy.enabled) return false;
    return !policy.only_on_ready or saw_posix_ready;
}

/// 完成判定并收敛一个 pending 外联：cancelled 优先（回收孤儿 fd）；用
/// poll(POLLOUT, timeout=0) 非阻塞探测就绪——**未就绪直接返回、不写 done**。
/// 关键：EINPROGRESS 期间 SO_ERROR 恒为 0，若据此即判"已连接"，会在真实 RTT
/// 上游上握手未完成就转发（loopback 因瞬时完成而掩盖此缺陷）。就绪后再读
/// SO_ERROR 定成败；成功 fd 于此刻入拥有者线程 epoll（完成已确认，后续为新边沿）。
fn resolveAsyncConnectSlot(sc: *AsyncConnectSlot) void {
    const req = sc.req;
    if (req.cancelled.load(.acquire)) {
        // pending 阶段的 fd 尚未入 epoll（仅成功收敛时注册），直接关闭即可。
        sys_close(sc.fd);
        req.result_err = error.BridgePeerGone;
        req.done.store(true, .release);
        return;
    }
    // 非阻塞就绪探测（timeout=0，绝不阻塞事件循环）
    var fds = [1]std.posix.pollfd{.{ .fd = sc.fd, .events = std.posix.POLL.OUT, .revents = 0 }};
    const nready = std.posix.poll(&fds, 0) catch {
        sys_close(sc.fd);
        req.result_err = error.ConnectionRefused;
        req.done.store(true, .release);
        return;
    };
    if (nready == 0) return; // connect 仍在进行，等下一轮 serviceConnects
    var sockerr: c_int = 0;
    var length: std.posix.socklen_t = @sizeOf(c_int);
    if (sys_getsockopt(sc.fd, std.posix.SOL.SOCKET, std.posix.SO.ERROR, std.mem.asBytes(&sockerr), &length)) |_| {} else |_| {
        sockerr = 1;
    }
    if (sockerr != 0) {
        sys_close(sc.fd);
        req.result_err = error.ConnectionRefused;
        req.done.store(true, .release);
        return;
    }
    if (tl_epoll_fd != -1) {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.OUT | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.ET,
            .data = connEventData(sc.fd),
        };
        if (sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, sc.fd, &ev)) |_| {
            tl_fd_count += 1;
            req.result_id = HandleCodec.encodePosixFd(sc.fd);
            req.done.store(true, .release);
        } else |err| {
            std.log.warn("posix connectAsync: epoll add failed: {}", .{err});
            sys_close(sc.fd);
            req.result_err = err;
            req.done.store(true, .release);
        }
    } else {
        // 无事件循环归属（非 worker 线程调用）：不注册，由 close() 兜底回收
        req.result_id = HandleCodec.encodePosixFd(sc.fd);
        req.done.store(true, .release);
    }
}

/// 非阻塞外联：发起 connect 后立即返回；done 由本线程后续 serviceConnects 写回。
/// 调用方（worker 槽池）保证 req 内存存活至 done，提前放弃以 cancelled 宣告。
pub fn connectAsync(req_any: anytype) !void {
    // 鸭子类型契约适配：布局镜像 + 双步 cast（字段序与 ConnectRequest 严格一致）
    const base: *anyopaque = @ptrCast(req_any);
    const unaligned: *align(1) AsyncConnectReq = @ptrCast(base);
    const req: *AsyncConnectReq = @alignCast(unaligned);
    if (tl_async_count >= tl_async_conns.len) return error.OutOfMemory;
    const addr = if (req.resolved_ip != 0)
        PosixAddress{
            .ipv4 = .{
                .family = std.posix.AF.INET,
                .port = std.mem.nativeToBig(u16, req.port),
                .addr = std.mem.nativeToBig(u32, req.resolved_ip),
                .zero = [_]u8{0} ** 8,
            },
        }
    else
        resolveAddress(req.host, req.port) catch {
            req.result_err = error.UnknownHost;
            req.done.store(true, .release);
            return;
        };
    const is_dgram = (req.proto == 1 or req.proto == 3 or
        std.mem.startsWith(u8, req.host, "udp://") or
        std.mem.startsWith(u8, req.host, "unix-dgram:"));
    const sock_type: u32 = if (is_dgram)
        std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC
    else
        std.posix.SOCK.STREAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC;
    const fd = sys_socket(addr.family(), sock_type, 0) catch |err| {
        req.result_err = err;
        req.done.store(true, .release);
        return;
    };
    sys_connect(fd, addr.ptr(), addr.len()) catch |err| switch (err) {
        error.WouldBlock => {
            // EINPROGRESS：先不入 epoll（ET 完成边沿会丢），serviceConnects 收敛时注册
            tl_async_conns[tl_async_count] = .{ .fd = fd, .req = req };
            tl_async_count += 1;
            return;
        },
        else => {
            sys_close(fd);
            req.result_err = err;
            req.done.store(true, .release);
            return;
        },
    };
    // 同机/回测下 connect 直接成功：走同一收敛路径保持语义一致
    tl_async_conns[tl_async_count] = .{ .fd = fd, .req = req };
    tl_async_count += 1;
    resolveAsyncConnectSlot(&tl_async_conns[tl_async_count - 1]);
    if (tl_async_conns[tl_async_count - 1].req.done.load(.acquire)) tl_async_count -= 1;
}

/// 每轮主循环由拥有者 worker 调用：轮询 pending 外联完成度并写回 done。
pub fn serviceConnects() void {
    var i: usize = 0;
    while (i < tl_async_count) {
        resolveAsyncConnectSlot(&tl_async_conns[i]);
        if (tl_async_conns[i].req.done.load(.acquire)) {
            tl_async_conns[i] = tl_async_conns[tl_async_count - 1];
            tl_async_count -= 1;
        } else {
            i += 1;
        }
    }
}

/// 外联 conn 收编：posix 后端 fd 在 serviceConnects 完成时已注册进拥有者线程
/// epoll（事件投递由 fd-epoll 归属天然决定），此钩子保持契约对称、无需动作。
pub fn adoptOutgoingConn(conn_id: u64, owner_worker: u16) void {
    _ = conn_id;
    _ = owner_worker;
}

// 在指定 Worker 上等待 I/O 事件
//
// ET 语义关键：epoll_wait 返回的事件在内核侧已被"消费"（同一边沿不会二次上报），
// 因此线程本地缓冲中尚未被 reapOn 取走的事件**绝不能丢弃**。旧实现在每次调用时
// 无条件重置 tl_ev_idx/tl_ev_count 并覆盖 tl_events，导致 `driveOnce()` 与忙时
// `wait(0)` 之间缓存的事件被静默吞掉：fd 数据仍在内核接收队列（未被 recv），
// 但边沿已消费、此后不会再有 IN 触发 → 连接永久静默停滞（并发代理桥接必现）。
// 修复：缓冲仍有未消费事件时直接返回剩余条数，由调用方先 reap 完再进入下一次 poll。
pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    _ = worker_id;
    // 监听器可能由另一线程注册，且未计入
    // tl_fd_count；在首个连接前仍必须轮询它们。
    if (tl_epoll_fd == -1) return 0;
    if (tl_ev_idx < tl_ev_count) return tl_ev_count - tl_ev_idx;
    if (tl_fd_count == 0 and global_listener_count.load(.acquire) == 0) return 0;
    tl_ev_idx = 0;
    tl_ev_count = 0;
    const n = try sys_epoll_wait(tl_epoll_fd, tl_events[0..], timeout_ms);
    tl_ev_count = n;
    return n;
}

/// 重新武装某个连接 fd 的 ET 边沿：EPOLL_CTL_MOD 会重新检查当前就绪状态，
/// 若仍有未读数据则重新投递事件。用于"事件已被消费但数据尚未读走"的兜底恢复
/// （连接处于 ProxyConnecting 期间到达的数据、或排空预算耗尽）。
pub fn rearm(conn_id: u64) void {
    const fd: std.posix.socket_t = HandleCodec.decodePosixFd(conn_id) orelse return;
    if (tl_epoll_fd == -1) return;
    var ev = std.os.linux.epoll_event{
        .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.OUT | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.ET,
        .data = connEventData(fd),
    };
    sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_MOD, fd, &ev) catch {
        swallowed.note(.epoll_update);
    };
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

    const fd = eventFd(&ev);

    // P2-9: listener 身份由 epoll data 最高位携带，避免每事件持全局注册表锁扫描。
    if (eventIsListener(&ev)) {
        return SocketEvent{
            .typ = .accept_ready,
            .listener_id = HandleCodec.encodePosixFd(fd),
            // 监听器事件不携带数据载荷
            .data = null,
            .data_len = 0,
        };
    }

    const typ: zabi.EventType = blk: {
        // 可读优先于 HUP/ERR：AF_UNIX 对端发送数据后立即关闭时内核会同时置
        // EPOLLIN|EPOLLHUP，若先判 HUP 会丢弃已到达缓冲区的响应（随后再按 EOF 收敛）。
        if (ev.events & std.os.linux.EPOLL.IN != 0) {
            break :blk .recv_ready;
        }
        if (ev.events & std.os.linux.EPOLL.ERR != 0 or ev.events & std.os.linux.EPOLL.HUP != 0) {
            break :blk .err;
        }
        if (ev.events & std.os.linux.EPOLL.RDHUP != 0) {
            break :blk .closed;
        }
        if (ev.events & std.os.linux.EPOLL.OUT != 0) {
            break :blk .send_ready;
        }
        break :blk .err;
    };

    return SocketEvent{
        .typ = typ,
        .conn_id = HandleCodec.encodePosixFd(fd),
        // posix 后端：数据通过 sys_recv() 同步取出，本函数不承载载荷
        .data = null,
        .data_len = 0,
    };
}

/// 批量取出就绪事件
pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    if (tl_epoll_fd == -1) return 0;
    var count: usize = 0;
    while (count < out.len and tl_ev_idx < tl_ev_count) {
        if (reapOn(worker_id)) |ev| {
            out[count] = ev;
            count += 1;
        } else {
            break;
        }
    }
    return count;
}

/// POSIX 后端没有单次发送硬上限：内核在 sndbuf 满时返回部分写，
/// 调用方按返回值续发即可。
pub inline fn maxSendPayload() usize {
    return std.math.maxInt(usize);
}

const send_batch = @import("send_batch.zig");

/// 批量发送多个请求（io_uring 跨 fd 合批；不可用时回退逐 fd）。
/// 薄转发而非重导出：保持 SocketApi 契约要求的 sendBatchMulti 声明。
pub fn sendBatchMulti(reqs: []const SendRequest) !usize {
    return send_batch.sendBatchMulti(reqs);
}

/// 明文 TCP 零拷贝发送文件体：从已验证的 file_fd 直接 sendfile 到连接 fd。
pub fn sendFile(conn_id: u64, file_fd: i32, offset: *u64, count: usize) !usize {
    const fd: std.posix.socket_t = HandleCodec.decodePosixFd(conn_id) orelse return error.BadFd;
    var off: i64 = @intCast(offset.*);
    const rc = std.os.linux.sendfile(fd, file_fd, &off, count);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return switch (err) {
        .AGAIN => error.WouldBlock,
        else => error.SystemResources,
    };
    offset.* = @intCast(off);
    return rc;
}

pub fn udpOpen(local_port: u16) !UdpHandle {
    // 优先尝试 IPv6 双栈 socket (IPV6_V6ONLY = 0)，可同时监听并收发 IPv4 与 IPv6 UDP
    if (sys_socket(std.posix.AF.INET6, std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0)) |fd| {
        errdefer sys_close(fd);
        _ = std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1))) catch {
            swallowed.note(.sockopt);
        };
        _ = std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1))) catch {
            swallowed.note(.sockopt);
        };
        udp_gro.enable(fd);
        _ = std.posix.setsockopt(fd, std.posix.IPPROTO.IPV6, std.posix.IPV6.V6ONLY, &std.mem.toBytes(@as(c_int, 0))) catch {
            swallowed.note(.sockopt);
        };
        var sin6 = std.posix.sockaddr.in6{
            .family = std.posix.AF.INET6,
            .port = std.mem.nativeToBig(u16, local_port),
            .flowinfo = 0,
            .addr = [_]u8{0} ** 16,
            .scope_id = 0,
        };
        if (sys_bind(fd, @ptrCast(&sin6), @sizeOf(std.posix.sockaddr.in6))) |_| {
            if (tl_epoll_fd != -1) {
                var ev = std.os.linux.epoll_event{
                    .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
                    .data = connEventData(fd),
                };
                sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, fd, &ev) catch {
                    swallowed.note(.epoll_register);
                };
                tl_fd_count += 1;
            }
            return HandleCodec.encodePosixFd(fd);
        } else |_| {
            sys_close(fd);
        }
    } else |_| {}

    const fd = try sys_socket(std.posix.AF.INET, std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC, 0);
    errdefer sys_close(fd);

    try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
    try std.posix.setsockopt(fd, std.posix.SOL.SOCKET, std.posix.SO.REUSEPORT, &std.mem.toBytes(@as(c_int, 1)));
    udp_gro.enable(fd);

    var addr = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, local_port),
        .addr = 0,
        .zero = [_]u8{0} ** 8,
    };
    try sys_bind(fd, @ptrCast(&addr), @sizeOf(std.posix.sockaddr.in));

    if (tl_epoll_fd != -1) {
        var ev = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.PRI,
            .data = connEventData(fd),
        };
        // UDP fd 注册进本 worker epoll 失败会使其事件永久不可达，必须留痕。
        sys_epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_ADD, fd, &ev) catch {
            swallowed.note(.epoll_register);
        };
        tl_fd_count += 1;
    }

    return HandleCodec.encodePosixFd(fd);
}

pub fn udpClose(handle: UdpHandle) !void {
    const fd = HandleCodec.decodePosixFd(handle) orelse return error.BadFd;
    if (tl_epoll_fd != -1) {
        _ = std.os.linux.epoll_ctl(tl_epoll_fd, std.os.linux.EPOLL.CTL_DEL, fd, null);
        tl_fd_count -|= 1;
    }
    sys_close(fd);
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const fd = HandleCodec.decodePosixFd(handle) orelse return error.BadFd;
    var addr = std.posix.sockaddr.in{
        .family = std.posix.AF.INET,
        .port = std.mem.nativeToBig(u16, dst_port),
        .addr = dst_ip,
        .zero = [_]u8{0} ** 8,
    };
    var rc = std.os.linux.sendto(fd, buf.ptr, buf.len, std.os.linux.MSG.NOSIGNAL, @ptrCast(&addr), @sizeOf(std.posix.sockaddr.in));
    var err = std.os.linux.errno(rc);
    if (err == .INVAL or err == .AFNOSUPPORT) {
        var addr6 = std.posix.sockaddr.in6{
            .family = std.posix.AF.INET6,
            .port = std.mem.nativeToBig(u16, dst_port),
            .flowinfo = 0,
            .addr = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, @truncate(dst_ip), @truncate(dst_ip >> 8), @truncate(dst_ip >> 16), @truncate(dst_ip >> 24) },
            .scope_id = 0,
        };
        rc = std.os.linux.sendto(fd, buf.ptr, buf.len, std.os.linux.MSG.NOSIGNAL, @ptrCast(&addr6), @sizeOf(std.posix.sockaddr.in6));
        err = std.os.linux.errno(rc);
    }
    if (err != .SUCCESS) return switch (err) {
        .AGAIN => error.WouldBlock,
        else => error.SystemResources,
    };
    return rc;
}

/// 返回已提交的数据报前缀。未接受的后缀归调用方所有。
pub fn sendTransmitBatch(handle: UdpHandle, dgrams: anytype) usize {
    if (dgrams.len == 1 and dgrams[0].dst_addr.family == .ipv4) {
        const dgram = dgrams[0];
        if (dgram.len > dgram.data.len) return 0;
        const dst = dgram.dst_addr;
        const n = udpSendTo(handle, std.mem.nativeToBig(u32, dst.ip), dst.port, dgram.data[0..dgram.len]) catch return 0;
        return @intFromBool(n == dgram.len);
    }
    const linux = std.os.linux;
    const fd = HandleCodec.decodePosixFd(handle) orelse return 0;
    if (@import("udp_gso.zig").trySend(fd, dgrams)) |n| return n;
    const capacity = 64;
    const Address = extern union { v4: std.posix.sockaddr.in, v6: std.posix.sockaddr.in6 };
    var addresses: [capacity]Address = undefined;
    var iovs: [capacity]std.posix.iovec = undefined;
    var messages: [capacity]linux.mmsghdr = undefined;
    var sent: usize = 0;
    while (sent < dgrams.len) {
        const batch = dgrams[sent..][0..@min(capacity, dgrams.len - sent)];
        var prepared: usize = 0;
        for (batch, 0..) |dgram, i| {
            if (dgram.len > dgram.data.len) break;
            const dst = dgram.dst_addr;
            const namelen: std.posix.socklen_t = if (dst.family == .ipv4) blk: {
                addresses[i] = .{ .v4 = .{
                    .family = std.posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, dst.port),
                    .addr = std.mem.nativeToBig(u32, dst.ip),
                    .zero = @splat(0),
                } };
                break :blk @sizeOf(std.posix.sockaddr.in);
            } else blk: {
                if (!@hasField(@TypeOf(dst), "ip6")) break;
                if (dst.family != .ipv6) break;
                addresses[i] = .{ .v6 = .{
                    .family = std.posix.AF.INET6,
                    .port = std.mem.nativeToBig(u16, dst.port),
                    .flowinfo = 0,
                    .addr = dst.ip6,
                    .scope_id = 0,
                } };
                break :blk @sizeOf(std.posix.sockaddr.in6);
            };
            iovs[i] = .{ .base = @constCast(dgram.data.ptr), .len = dgram.len };
            messages[i] = .{
                .hdr = .{
                    .name = @ptrCast(&addresses[i]),
                    .namelen = namelen,
                    .iov = @ptrCast(&iovs[i]),
                    .iovlen = 1,
                    .control = null,
                    .controllen = 0,
                    .flags = 0,
                },
                .len = 0,
            };
            prepared += 1;
        }
        if (prepared == 0) break;
        const result = linux.sendmmsg(fd, &messages, @intCast(prepared), linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
        if (linux.errno(result) != .SUCCESS) break;
        sent += result;
        if (result < batch.len) break;
    }
    return sent;
}

pub fn udpSendTo6(handle: UdpHandle, dst_ip6: [16]u8, dst_port: u16, buf: []const u8) !usize {
    const fd = HandleCodec.decodePosixFd(handle) orelse return error.BadFd;
    var addr6 = std.posix.sockaddr.in6{
        .family = std.posix.AF.INET6,
        .port = std.mem.nativeToBig(u16, dst_port),
        .flowinfo = 0,
        .addr = dst_ip6,
        .scope_id = 0,
    };
    const rc = std.os.linux.sendto(fd, buf.ptr, buf.len, std.os.linux.MSG.NOSIGNAL, @ptrCast(&addr6), @sizeOf(std.posix.sockaddr.in6));
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return switch (err) {
        .AGAIN => error.WouldBlock,
        else => error.SystemResources,
    };
    return rc;
}

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    const fd = HandleCodec.decodePosixFd(handle) orelse return error.BadFd;
    var from_storage: std.posix.sockaddr.storage = undefined;
    const res = try udp_gro.recvmsg(fd, out, &from_storage);
    const rc = res.n;
    const gso_size = res.gso_size;
    if (from_storage.family == std.posix.AF.INET6) {
        const from_in6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(&from_storage));
        const is_v4_mapped = std.mem.eql(u8, from_in6.addr[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff });
        if (is_v4_mapped) {
            const v4_ip = std.mem.readInt(u32, from_in6.addr[12..16], .native);
            return UdpRecv{
                .n = rc,
                .conn_id = handle,
                .remote_ip = v4_ip,
                .remote_port = std.mem.bigToNative(u16, from_in6.port),
                .remote_ip6 = from_in6.addr,
                .is_ipv6 = false,
                .gso_size = gso_size,
            };
        } else {
            return UdpRecv{
                .n = rc,
                .conn_id = handle,
                .remote_ip = 0,
                .remote_port = std.mem.bigToNative(u16, from_in6.port),
                .remote_ip6 = from_in6.addr,
                .is_ipv6 = true,
                .gso_size = gso_size,
            };
        }
    } else {
        const from_in: *const std.posix.sockaddr.in = @ptrCast(@alignCast(&from_storage));
        var ip6: [16]u8 = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0 };
        @memcpy(ip6[12..16], std.mem.asBytes(&from_in.addr));
        return UdpRecv{
            .n = rc,
            .conn_id = handle,
            .remote_ip = from_in.addr,
            .remote_port = std.mem.bigToNative(u16, from_in.port),
            .remote_ip6 = ip6,
            .is_ipv6 = false,
            .gso_size = gso_size,
        };
    }
}

pub fn udpRecv6(handle: UdpHandle, out: []u8) !UdpRecv {
    return udpRecv(handle, out);
}

// P2-10: 零拷贝接收缓冲的生命周期契约（threadlocal，单线程复用）。
// - recvZc()/recvUdpZc() 返回的切片指向本线程唯一缓冲，不复制；
// - 有效期到"本线程下一次 recvZc/recvUdpZc"为止，跨调用持有即悬垂；
// - releaseZcBuffer() 是空操作（缓冲不归调用方所有），仅为对齐 trait 接口；
// - 需要跨调用或跨线程保留数据，必须显式拷贝。
threadlocal var tl_udp_zc_buf: [65536]u8 = undefined;

pub fn recvZc(handle: UdpHandle) !ZcBuffer {
    const res = try udpRecv(handle, &tl_udp_zc_buf);
    return ZcBuffer{
        .data = tl_udp_zc_buf[0..res.n],
        .lease_handle = null,
    };
}

pub fn recvUdpZc(handle: UdpHandle) !socket_traits.UdpDatagramView {
    const res = try udpRecv(handle, &tl_udp_zc_buf);
    return socket_traits.UdpDatagramView{
        .data = tl_udp_zc_buf[0..res.n],
        .remote_ip = res.remote_ip,
        .remote_port = res.remote_port,
        .local_port = 0,
        .lease_handle = null,
        .gso_size = res.gso_size,
    };
}

// 内核 UDP 批量接收（recvmmsg + UDP_GRO cmsg）。
// 批量视图各自指向线程本地池内的独立 64KiB 缓冲，生命周期到下一次
// recvUdpBatchZc 调用为止（与 recvUdpZc 的线程本地缓冲契约一致）。
// 单批上限 32：把每包一次 recvmsg 摊薄为 1/32 次 syscall，同时控制每线程
// 池内存为 2MiB（8 worker ≈ 16MiB）。
const UDP_BATCH_CAP = 32;
const UDP_BATCH_BUF_SIZE = 65536;
const UDP_GRO_OPT: i32 = 104;
const IPPROTO_UDP_OPT: i32 = 17;

const UdpBatchPool = struct {
    const State = struct {
        bufs: [UDP_BATCH_CAP][]u8 = undefined,
        ready: bool = false,
    };
    threadlocal var state: State = .{};
};

fn ensureUdpBatchPool() bool {
    if (UdpBatchPool.state.ready) return true;
    var filled: usize = 0;
    while (filled < UDP_BATCH_CAP) : (filled += 1) {
        UdpBatchPool.state.bufs[filled] = std.heap.page_allocator.alloc(u8, UDP_BATCH_BUF_SIZE) catch {
            for (0..filled) |i| std.heap.page_allocator.free(UdpBatchPool.state.bufs[i]);
            return false;
        };
    }
    UdpBatchPool.state.ready = true;
    return true;
}

pub fn recvUdpBatchZc(handle: UdpHandle, out: []socket_traits.UdpDatagramView) usize {
    if (out.len == 0) return 0;
    const fd = HandleCodec.decodePosixFd(handle) orelse return 0;
    if (!ensureUdpBatchPool()) return 0;
    const cap = @min(out.len, UDP_BATCH_CAP);

    var mmsgs: [UDP_BATCH_CAP]std.os.linux.mmsghdr = undefined;
    var iovecs: [UDP_BATCH_CAP]std.posix.iovec = undefined;
    var sa_storage: [UDP_BATCH_CAP]std.posix.sockaddr.storage = undefined;
    var control: [UDP_BATCH_CAP][64]u8 align(8) = undefined;

    for (0..cap) |i| {
        const buf = UdpBatchPool.state.bufs[i];
        iovecs[i] = .{ .base = buf.ptr, .len = buf.len };
        control[i] = [_]u8{0} ** 64;
        mmsgs[i] = .{
            .hdr = .{
                .name = @ptrCast(&sa_storage[i]),
                .namelen = @sizeOf(std.posix.sockaddr.storage),
                .iov = @ptrCast(&iovecs[i]),
                .iovlen = 1,
                .control = @ptrCast(&control[i]),
                .controllen = control[i].len,
                .flags = 0,
            },
            .len = 0,
        };
    }

    // socket 以 SOCK_NONBLOCK 打开：批量取走当前队列中已就绪的数据报，
    // 空队列返回 EAGAIN，按“本轮收完”返回 0。
    const rc = std.os.linux.recvmmsg(fd, &mmsgs, @intCast(cap), 0, null);
    if (std.os.linux.errno(rc) != .SUCCESS) return 0;
    const received: usize = @intCast(rc);
    if (received == 0) return 0;

    var produced: usize = 0;
    for (0..received) |i| {
        const clipped = @min(@as(usize, mmsgs[i].len), @as(usize, UDP_BATCH_BUF_SIZE));
        var gso_size: u16 = 0;
        if (mmsgs[i].hdr.controllen >= @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16)) {
            const c: *const std.os.linux.cmsghdr = @ptrCast(@alignCast(&control[i][0]));
            if (c.level == IPPROTO_UDP_OPT and c.type == UDP_GRO_OPT and c.len >= @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16)) {
                const seg: *const u16 = @ptrCast(@alignCast(@as([*]const u8, @ptrCast(c)) + @sizeOf(std.os.linux.cmsghdr)));
                gso_size = seg.*;
            }
        }
        const data = UdpBatchPool.state.bufs[i][0..clipped];
        if (sa_storage[i].family == std.posix.AF.INET6) {
            const from_in6: *const std.posix.sockaddr.in6 = @ptrCast(@alignCast(&sa_storage[i]));
            const is_v4_mapped = std.mem.eql(u8, from_in6.addr[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff });
            const ip: u32 = if (is_v4_mapped) std.mem.readInt(u32, from_in6.addr[12..16], .native) else 0;
            out[produced] = .{
                .data = data,
                .remote_ip = ip,
                .remote_port = std.mem.bigToNative(u16, from_in6.port),
                .local_port = 0,
                .gso_size = gso_size,
            };
        } else {
            const from_in: *const std.posix.sockaddr.in = @ptrCast(@alignCast(&sa_storage[i]));
            out[produced] = .{
                .data = data,
                .remote_ip = from_in.addr,
                .remote_port = std.mem.bigToNative(u16, from_in.port),
                .local_port = 0,
                .gso_size = gso_size,
            };
        }
        produced += 1;
    }
    return produced;
}

pub fn releaseZcBuffer(zc_handle: *anyopaque) void {
    _ = zc_handle;
}

pub const StageStats = struct {
    rx_pkts: u64 = 0,
    tx_pkts: u64 = 0,
    rx_bytes: u64 = 0,
    tx_bytes: u64 = 0,
    rx_drops: u64 = 0,
    tx_drops: u64 = 0,
    app_pipeline_steps: std.atomic.Value(u64) = .init(0),
    app_recv_calls: std.atomic.Value(u64) = .init(0),
    app_recv_ns: std.atomic.Value(u64) = .init(0),
    app_parse_calls: std.atomic.Value(u64) = .init(0),
    app_parse_ok: std.atomic.Value(u64) = .init(0),
    app_parse_ns: std.atomic.Value(u64) = .init(0),
    app_handler_calls: std.atomic.Value(u64) = .init(0),
    app_handler_begin: std.atomic.Value(u64) = .init(0),
    app_handler_end: std.atomic.Value(u64) = .init(0),
    app_handler_ns: std.atomic.Value(u64) = .init(0),
    app_send_attempts: std.atomic.Value(u64) = .init(0),
    app_send_wouldblock: std.atomic.Value(u64) = .init(0),
    app_send_calls: std.atomic.Value(u64) = .init(0),
    app_send_ns: std.atomic.Value(u64) = .init(0),
    completion_send_ready_calls: std.atomic.Value(u64) = .init(0),
};

var posix_stage_stats = StageStats{};

pub fn globalStageStats() *StageStats {
    return &posix_stage_stats;
}

pub fn getXdpDebugInfo() ?anyopaque {
    return null;
}

comptime {
    if (!socket_traits.isSocketApi(@This())) {
        @compileError("impl/posix/socket.zig violates isSocketApi contract");
    }
}

test {
    _ = @import("socket_test.zig");
}

test "socket: epoll data tag round-trips fd and listener identity" {
    const l_ev = std.os.linux.epoll_event{ .events = 0, .data = listenerEventData(42) };
    try std.testing.expect(eventIsListener(&l_ev));
    try std.testing.expectEqual(@as(std.posix.fd_t, 42), eventFd(&l_ev));

    const c_ev = std.os.linux.epoll_event{ .events = 0, .data = connEventData(43) };
    try std.testing.expect(!eventIsListener(&c_ev));
    try std.testing.expectEqual(@as(std.posix.fd_t, 43), eventFd(&c_ev));

    // 低 32 位全 1 也不能与 tag 位混淆
    const hi = std.os.linux.epoll_event{ .events = 0, .data = connEventData(0x7fffffff) };
    try std.testing.expect(!eventIsListener(&hi));
    try std.testing.expectEqual(@as(std.posix.fd_t, 0x7fffffff), eventFd(&hi));
}

test "socket: waitOn polls registered listener with no accepted connections and honors timeout" {
    const t = std.testing;
    const epfd = try sys_epoll_create1(std.os.linux.EPOLL.CLOEXEC);
    defer sys_close(epfd);
    const raw = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
    try t.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw));
    const fd: i32 = @intCast(raw);
    defer sys_close(fd);
    var ev = std.os.linux.epoll_event{ .events = std.os.linux.EPOLL.IN, .data = listenerEventData(fd) };
    try sys_epoll_ctl(epfd, std.os.linux.EPOLL.CTL_ADD, fd, &ev);
    const prev_epfd = tl_epoll_fd;
    const prev_count = tl_fd_count;
    const prev_ev_count = tl_ev_count;
    const prev_ev_idx = tl_ev_idx;
    defer {
        tl_epoll_fd = prev_epfd;
        tl_fd_count = prev_count;
        tl_ev_count = prev_ev_count;
        tl_ev_idx = prev_ev_idx;
    }
    tl_epoll_fd = epfd;
    tl_fd_count = 0;
    tl_ev_count = 0;
    tl_ev_idx = 0;
    global_listener_count.store(1, .release);
    defer global_listener_count.store(0, .release);
    var before: std.os.linux.timespec = undefined;
    var after: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &before);
    try t.expectEqual(@as(usize, 0), try waitOn(0, 20));
    _ = std.os.linux.clock_gettime(.MONOTONIC, &after);
    const elapsed_ns = (@as(i128, after.sec) - before.sec) * std.time.ns_per_s + after.nsec - before.nsec;
    try t.expect(elapsed_ns >= 10 * std.time.ns_per_ms);
    const one: u64 = 1;
    try t.expectEqual(@as(usize, 8), std.os.linux.write(fd, std.mem.asBytes(&one).ptr, 8));
    try t.expectEqual(@as(usize, 1), try waitOn(0, 100));
    const event = reapOn(0).?;
    try t.expectEqual(.accept_ready, event.typ);
}
