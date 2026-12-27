//! zlstack 控制面 IPC 连接与 UDS 通信原语。
const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const builtin = @import("builtin");
const swallowed = @import("../../utils/swallowed.zig");

// P0-PERF 2026-09-01: 批量 accept 一次返回 2*ACCEPT_BATCH_MAX 个 eventfd。
// SCM_RIGHTS 单条 cmsg 可承载，control buffer 相应放大。
pub const max_record_fds = 2 * zabi.ipc.ACCEPT_BATCH_MAX;
pub const ipc_header_len = @sizeOf(zabi.ipc.IpcHeader);
pub const max_ipc_payload_len = zabi.ipc.MAX_IPC_RECORD_BYTES - ipc_header_len;
pub const ipc_control_len = std.mem.alignForward(
    usize,
    @sizeOf(std.os.linux.cmsghdr) + max_record_fds * @sizeOf(i32),
    @alignOf(std.os.linux.cmsghdr),
);

pub const IpcRecord = struct {
    header: zabi.ipc.IpcHeader,
    payload: [max_ipc_payload_len]u8 = undefined,
    payload_len: usize,
    fds: [max_record_fds]i32 = [_]i32{-1} ** max_record_fds,
    fd_count: u8 = 0,

    pub fn payloadSlice(self: *const IpcRecord) []const u8 {
        return self.payload[0..self.payload_len];
    }

    pub fn closeFds(self: *IpcRecord) void {
        for (self.fds[0..self.fd_count]) |fd| {
            if (fd >= 0) _ = std.os.linux.close(fd);
        }
        self.fds = [_]i32{-1} ** max_record_fds;
        self.fd_count = 0;
    }
};

pub const MAX_IPC_CONNECTIONS = 4;

pub const IpcConnection = struct {
    uds_fd: i32 = -1,
    ipc_connected: bool = false,
    backend_epoll_fd: i32 = -1,
    queue_eventfd: i32 = -1,
    /// 每连接互斥锁，用于并行 accept_conn IPC（P0-PERF）。
    /// 每个 IpcConnection 拥有独立互斥锁，使不同 UDS 连接上的
    /// 并发 accept() 调用不会在单一全局锁上串行化。
    /// 按 64 字节对齐，避免连接间伪共享。
    mutex: Mutex align(64) = .{},
};

/// 显式 IPC 控制面上下文（支持多实例隔离与可重入测试）。
pub const IpcContext = struct {
    uds_fd: i32 = -1,
    ipc_connected: bool = false,
    backend_epoll_fd: i32 = -1,
    queue_eventfd: i32 = -1,
    /// App 级共享通知通道（替代逐连接 eventfd）。
    app_rx_eventfd: i32 = -1,
    app_tx_eventfd: i32 = -1,
    /// Stage3-①: daemon 下发的 per-worker RX 唤醒 eventfd（register_app 响应
    /// fd[2..]，仅当 NEG_CAP_WORKER_RX_EFD 置位）。worker w 只等待
    /// app_rx_worker_eventfds[w % app_rx_worker_count]，RX 数据面唤醒无惊群。
    app_rx_worker_eventfds: [zabi.ipc.MAX_WORKER_RX_EFDS]i32 = [_]i32{-1} ** zabi.ipc.MAX_WORKER_RX_EFDS,
    app_rx_worker_count: u32 = 0,
    /// 本上下文的在途控制命令槽位（0 = 空闲）。
    in_flight_slot: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    /// 串行化本上下文的关闭/拆除。
    close_mutex: Mutex = .{},
    /// 延迟到静默拆除时才处理的主轮询描述符。
    retired_primary_epoll: i32 = -1,
    retired_primary_queue: i32 = -1,
    /// 本上下文的 accept 轮询游标与批量锁。
    accept_conn_rr: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
    accept_batch_mutex: Mutex = .{},
    /// 与会话 daemon 协商的能力集。
    dns_config_supported: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    udp_auto_supported: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    peer_passthrough_supported: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 多连接 IPC 池：每个连接独立处理 IPC 消息，实现并行 accept_conn 处理。
    ipc_connections: [MAX_IPC_CONNECTIONS]IpcConnection = [_]IpcConnection{.{}} ** MAX_IPC_CONNECTIONS,
    ipc_connection_count: usize = 0,
    next_ipc_conn_idx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),

    pub fn epollAdd(self: *const IpcContext, fd: i32, events: u32) !void {
        if (self.backend_epoll_fd < 0) return error.EpollUnavailable;
        var event = std.os.linux.epoll_event{ .events = events, .data = .{ .fd = fd } };
        const rc = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(self.backend_epoll_fd),
            std.os.linux.EPOLL.CTL_ADD,
            @intCast(fd),
            @intFromPtr(&event),
        );
        if (std.os.linux.errno(rc) != .SUCCESS) {
            if (std.os.linux.errno(rc) == .EXIST) {
                const mod_rc = std.os.linux.syscall4(
                    std.os.linux.SYS.epoll_ctl,
                    @intCast(self.backend_epoll_fd),
                    std.os.linux.EPOLL.CTL_MOD,
                    @intCast(fd),
                    @intFromPtr(&event),
                );
                if (std.os.linux.errno(mod_rc) == .SUCCESS) return;
            }
            return error.EpollAddFailed;
        }
    }

    pub fn epollDel(self: *const IpcContext, fd: i32) void {
        if (self.backend_epoll_fd < 0 or fd < 0) return;
        _ = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(self.backend_epoll_fd),
            std.os.linux.EPOLL.CTL_DEL,
            @intCast(fd),
            0,
        );
    }

    /// 关闭所有自有描述符并重置全部字段。幂等，且对
    /// 部分初始化状态安全。`ipc_connections[0]` 通常别名
    /// 主描述符，因此在此恰好关闭一次。
    pub fn deinit(self: *IpcContext) void {
        for (self.ipc_connections[0..self.ipc_connection_count]) |*connection| {
            if (connection.uds_fd >= 0 and connection.uds_fd != self.uds_fd) _ = std.os.linux.close(connection.uds_fd);
            if (connection.backend_epoll_fd >= 0 and connection.backend_epoll_fd != self.backend_epoll_fd) _ = std.os.linux.close(connection.backend_epoll_fd);
            if (connection.queue_eventfd >= 0 and connection.queue_eventfd != self.queue_eventfd) _ = std.os.linux.close(connection.queue_eventfd);
            connection.* = .{};
        }
        if (self.uds_fd >= 0) _ = std.os.linux.close(self.uds_fd);
        if (self.backend_epoll_fd >= 0) _ = std.os.linux.close(self.backend_epoll_fd);
        if (self.queue_eventfd >= 0) _ = std.os.linux.close(self.queue_eventfd);
        if (self.app_rx_eventfd >= 0) _ = std.os.linux.close(self.app_rx_eventfd);
        if (self.app_tx_eventfd >= 0 and self.app_tx_eventfd != self.app_rx_eventfd) _ = std.os.linux.close(self.app_tx_eventfd);
        for (0..@min(@as(usize, @intCast(self.app_rx_worker_count)), self.app_rx_worker_eventfds.len)) |i| {
            if (self.app_rx_worker_eventfds[i] >= 0) _ = std.os.linux.close(self.app_rx_worker_eventfds[i]);
        }
        self.* = .{};
    }

    /// 本 worker 的 per-worker RX 唤醒 fd；未协商时 -1。
    pub inline fn appRxWorkerEventfd(self: *const IpcContext, worker_id: u16) i32 {
        const n: usize = @intCast(self.app_rx_worker_count);
        if (n == 0) return -1;
        return self.app_rx_worker_eventfds[@mod(@as(usize, worker_id), n)];
    }

    /// 判断 fd 是否 per-worker RX 唤醒 fd（防止 per-conn 清理路径误关）。
    pub fn isAppRxWorkerEventfd(self: *const IpcContext, fd: i32) bool {
        if (fd < 0) return false;
        for (0..@min(@as(usize, @intCast(self.app_rx_worker_count)), self.app_rx_worker_eventfds.len)) |i| {
            if (self.app_rx_worker_eventfds[i] == fd) return true;
        }
        return false;
    }
};

pub var default_ipc: IpcContext = .{};

pub fn connectUnixSeqpacket(path: []const u8) !i32 {
    const fd_raw = std.os.linux.socket(
        std.os.linux.AF.UNIX,
        std.os.linux.SOCK.SEQPACKET | std.os.linux.SOCK.NONBLOCK,
        0,
    );
    const signed_fd = @as(isize, @bitCast(fd_raw));
    if (signed_fd < 0) return error.SocketCreateFailed;
    const fd: i32 = @intCast(signed_fd);

    // P0-PERF 2026-08-03: 增大 UDS socket 发送缓冲区，避免 close_conn 批量
    // 发送时因 sendmsg buffer 满返回 WouldBlock，导致连接关闭积压。
    const sendbuf_size: usize = 1024 * 1024; // 1MB
    _ = std.os.linux.setsockopt(fd, std.os.linux.SOL.SOCKET, std.os.linux.SO.SNDBUF, @ptrCast(&sendbuf_size), @sizeOf(usize));
    const recvbuf_size: usize = 1024 * 1024; // 1MB
    _ = std.os.linux.setsockopt(fd, std.os.linux.SOL.SOCKET, std.os.linux.SO.RCVBUF, @ptrCast(&recvbuf_size), @sizeOf(usize));

    // ROOT-CAUSE-FIX: 必须将整个 sockaddr_un 清零，否则 path[107] 可能是栈上垃圾值。
    // 内核 unix_mkname() 检查 path[len-sizeof(short)-1]（即 path[107]）是否为 null：
    //   - 如果非 null，内核认为路径未以 null 结尾，使用全部 108 字节作为路径名
    //   - 108 字节中前 22 字节是 "/var/run/zlstack.sock\0"，后 86 字节是垃圾
    //   - 内核找不到匹配的 socket 文件，返回 ECONNREFUSED
    // 之前用 .path = undefined 在 ReleaseFast 下依赖栈恰好为零，是潜在 bug。
    var addr = std.mem.zeroes(std.os.linux.sockaddr.un);
    addr.family = std.os.linux.AF.UNIX;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;

    // 传递精确的地址长度（family 2 字节 + path 字符串 + null 终止符），
    // 而非 @sizeOf(sockaddr.un)=110，避免内核检查 path[107]。
    const addr_len: std.os.linux.socklen_t = @intCast(@sizeOf(u16) + path.len + 1);
    const connect_rc = std.os.linux.connect(fd, @ptrCast(&addr), addr_len);
    if (std.os.linux.errno(connect_rc) != .SUCCESS) {
        _ = std.os.linux.close(fd);
        return error.SocketConnectFailed;
    }

    return fd;
}

pub fn epollAddIn(ctx: *IpcContext, fd: i32, events: u32) !void {
    return ctx.epollAdd(fd, events);
}

pub fn epollAdd(fd: i32, events: u32) !void {
    return epollAddIn(&default_ipc, fd, events);
}

pub fn epollDelIn(ctx: *IpcContext, fd: i32) void {
    ctx.epollDel(fd);
}

pub fn epollDel(fd: i32) void {
    epollDelIn(&default_ipc, fd);
}

pub fn createConnectionEpoll(conn: *IpcConnection) !void {
    if (conn.backend_epoll_fd >= 0) return;
    const epoll_raw = std.os.linux.syscall1(std.os.linux.SYS.epoll_create1, 0);
    if (std.os.linux.errno(epoll_raw) != .SUCCESS) return error.EpollCreateFailed;
    conn.backend_epoll_fd = @intCast(epoll_raw);
    errdefer {
        _ = std.os.linux.close(conn.backend_epoll_fd);
        conn.backend_epoll_fd = -1;
    }
    const efd_raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(efd_raw) != .SUCCESS) return error.EventFdCreateFailed;
    conn.queue_eventfd = @intCast(efd_raw);
    errdefer {
        _ = std.os.linux.close(conn.queue_eventfd);
        conn.queue_eventfd = -1;
    }
    try connEpollAdd(conn, conn.queue_eventfd, std.os.linux.EPOLL.IN);
    try connEpollAdd(conn, conn.uds_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
}

pub fn connEpollAdd(conn: *const IpcConnection, fd: i32, events: u32) !void {
    if (conn.backend_epoll_fd < 0) return error.EpollUnavailable;
    var event = std.os.linux.epoll_event{ .events = events, .data = .{ .fd = fd } };
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(conn.backend_epoll_fd),
        std.os.linux.EPOLL.CTL_ADD,
        @intCast(fd),
        @intFromPtr(&event),
    );
    if (std.os.linux.errno(rc) != .SUCCESS) return error.EpollAddFailed;
}

pub fn connEpollDel(conn: *const IpcConnection, fd: i32) void {
    if (conn.backend_epoll_fd < 0 or fd < 0) return;
    _ = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(conn.backend_epoll_fd),
        std.os.linux.EPOLL.CTL_DEL,
        @intCast(fd),
        0,
    );
}

pub fn createBackendPollerIn(ctx: *IpcContext) !void {
    if (ctx.backend_epoll_fd >= 0) return;
    const epoll_raw = std.os.linux.syscall1(std.os.linux.SYS.epoll_create1, 0);
    if (std.os.linux.errno(epoll_raw) != .SUCCESS) return error.EpollCreateFailed;
    ctx.backend_epoll_fd = @intCast(epoll_raw);
    errdefer {
        _ = std.os.linux.close(ctx.backend_epoll_fd);
        ctx.backend_epoll_fd = -1;
    }

    const efd_raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(efd_raw) != .SUCCESS) return error.EventFdCreateFailed;
    ctx.queue_eventfd = @intCast(efd_raw);
    errdefer {
        _ = std.os.linux.close(ctx.queue_eventfd);
        ctx.queue_eventfd = -1;
    }
    try epollAddIn(ctx, ctx.queue_eventfd, std.os.linux.EPOLL.IN);
    try epollAddIn(ctx, ctx.uds_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
}

pub fn createBackendPoller() !void {
    return createBackendPollerIn(&default_ipc);
}

pub fn drainEventfd(fd: i32) void {
    var counter: u64 = undefined;
    // 所有链路 eventfd 均以默认 counter 模式创建（无 EFD_SEMAPHORE）：一次 read
    // 返回并清零整个计数；此前的 while(read()!=EAGAIN) 在每次唤醒多一次必然
    // EAGAIN 的 read 系统调用（strace 中 read EAGAIN ~49%，即该冗余读取）。
    // 读后新到达的计数由 level-triggered epoll 在下轮 waitOn 立即再次就绪。
    const rc = std.os.linux.read(fd, @ptrCast(&counter), @sizeOf(u64));
    const errno = std.os.linux.errno(rc);
    if (errno == .SUCCESS or errno == .AGAIN) return;
    // P1-2: 非 EAGAIN 错误（EBADF/EIO 等）不应被静默吞掉，至少计数留痕。
    // 使用 swallowed.note 而非日志，因为此函数在热路径（每轮 waitOn）调用。
    swallowed.note(.ipc_best_effort);
}

fn decodeIpcMsgType(raw: u8) ?zabi.ipc.IpcMsgType {
    return switch (raw) {
        @intFromEnum(zabi.ipc.IpcMsgType.register_app) => .register_app,
        @intFromEnum(zabi.ipc.IpcMsgType.bind_port) => .bind_port,
        @intFromEnum(zabi.ipc.IpcMsgType.connect_req) => .connect_req,
        @intFromEnum(zabi.ipc.IpcMsgType.accept_conn) => .accept_conn,
        @intFromEnum(zabi.ipc.IpcMsgType.accept_conn_batch) => .accept_conn_batch,
        @intFromEnum(zabi.ipc.IpcMsgType.close_conn) => .close_conn,
        @intFromEnum(zabi.ipc.IpcMsgType.close_conn_batch) => .close_conn_batch,
        @intFromEnum(zabi.ipc.IpcMsgType.async_event) => .async_event,
        @intFromEnum(zabi.ipc.IpcMsgType.bind_port_all) => .bind_port_all,
        @intFromEnum(zabi.ipc.IpcMsgType.bind_udp_port) => .bind_udp_port,
        @intFromEnum(zabi.ipc.IpcMsgType.get_dns_config) => .get_dns_config,
        @intFromEnum(zabi.ipc.IpcMsgType.bind_udp_auto) => .bind_udp_auto,
        @intFromEnum(zabi.ipc.IpcMsgType.register_worker) => .register_worker,
        @intFromEnum(zabi.ipc.IpcMsgType.handoff_takeover) => .handoff_takeover,
        @intFromEnum(zabi.ipc.IpcMsgType.share_umem) => .share_umem,
        @intFromEnum(zabi.ipc.IpcMsgType.set_tls_crypto) => .set_tls_crypto,
        @intFromEnum(zabi.ipc.IpcMsgType.shard_direct_attach) => .shard_direct_attach,
        else => null,
    };
}

fn validateReceivedFd(fd: i32) bool {
    if (fd < 0) return false;
    const rc = std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0);
    return std.os.linux.errno(rc) == .SUCCESS;
}

pub fn sendIpcRecord(fd: i32, msg_type: zabi.ipc.IpcMsgType, payload: []const u8) !void {
    if (fd < 0) return error.NotConnected;
    if (payload.len + ipc_header_len > zabi.ipc.MAX_IPC_RECORD_BYTES) return error.RecordTooLarge;
    const header = zabi.ipc.IpcHeader{ .msg_type = msg_type, .reserved = 0, .len = @intCast(payload.len) };
    var iov = [2]std.posix.iovec{
        .{ .base = @ptrCast(@constCast(&header)), .len = ipc_header_len },
        .{ .base = @constCast(payload.ptr), .len = payload.len },
    };
    var msg = std.os.linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iov.len,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    const rc = std.os.linux.syscall3(std.os.linux.SYS.sendmsg, @intCast(fd), @intFromPtr(&msg), std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.NOSIGNAL);
    const errno = std.os.linux.errno(rc);
    if (errno != .SUCCESS) return if (errno == .AGAIN) error.WouldBlock else error.SendFailed;
    if (rc != ipc_header_len + payload.len) return error.PartialRecord;
}

test "ipc: disconnected control peer cannot terminate the client with SIGPIPE" {
    const linux = std.os.linux;
    var sockets: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET, 0, &sockets)) != .SUCCESS) return error.TestSocketPairFailed;
    defer _ = linux.close(sockets[0]);
    _ = linux.close(sockets[1]);
    const child = linux.fork();
    if (linux.errno(child) != .SUCCESS) return error.TestForkFailed;
    if (child == 0) {
        const action = linux.Sigaction{ .handler = .{ .handler = linux.SIG.DFL }, .mask = linux.sigemptyset(), .flags = 0 };
        if (linux.errno(linux.sigaction(.PIPE, &action, null)) != .SUCCESS) linux.exit_group(10);
        var signals = linux.sigemptyset();
        linux.sigaddset(&signals, .PIPE);
        if (linux.errno(linux.sigprocmask(linux.SIG.UNBLOCK, &signals, null)) != .SUCCESS) linux.exit_group(13);
        sendIpcRecord(sockets[0], .close_conn, &.{}) catch |err| {
            if (err == error.SendFailed) linux.exit_group(0);
            linux.exit_group(11);
        };
        linux.exit_group(12);
    }
    var status: u32 = 0;
    if (linux.errno(linux.waitpid(@intCast(child), &status, 0)) != .SUCCESS) return error.TestWaitFailed;
    try std.testing.expect(linux.W.IFEXITED(status));
    try std.testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(status));
}

pub fn recvIpcRecordNonBlocking(fd: i32) !?IpcRecord {
    var raw: [zabi.ipc.MAX_IPC_RECORD_BYTES]u8 = undefined;
    var control: [ipc_control_len]u8 align(@alignOf(std.os.linux.cmsghdr)) = undefined;
    var iov = [1]std.posix.iovec{.{ .base = &raw, .len = raw.len }};
    var msg = std.os.linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iov.len,
        .control = &control[0],
        .controllen = control.len,
        .flags = 0,
    };
    const rc = std.os.linux.syscall3(std.os.linux.SYS.recvmsg, @intCast(fd), @intFromPtr(&msg), std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.CMSG_CLOEXEC);
    const errno = std.os.linux.errno(rc);
    if (errno != .SUCCESS) return if (errno == .AGAIN) null else error.ReceiveFailed;
    const total_len: usize = @intCast(rc);
    var record = IpcRecord{ .header = undefined, .payload_len = 0 };
    errdefer record.closeFds();
    if ((msg.flags & (std.os.linux.MSG.TRUNC | std.os.linux.MSG.CTRUNC)) != 0) {
        // P1-5: 截断时显式关闭已接收的 fd，防止泄漏。
        // 使用 CMSG_FIRSTHDR/CMSG_NXTHDR 语义遍历所有 cmsg，
        // 对每条 SCM_RIGHTS cmsg 中的 fd 执行 close()，并做严格边界检查。
        if (msg.controllen >= @sizeOf(std.os.linux.cmsghdr)) {
            var cmsg_off: usize = 0;
            while (cmsg_off + @sizeOf(std.os.linux.cmsghdr) <= msg.controllen) {
                const cmsg_ptr: *align(1) const std.os.linux.cmsghdr = @ptrCast(&control[cmsg_off]);
                const this_cmsg_len = cmsg_ptr.len;
                // P1-5: cmsg_len 必须至少等于 cmsghdr 大小，且不超出 controllen
                if (this_cmsg_len < @sizeOf(std.os.linux.cmsghdr) or this_cmsg_len > msg.controllen - cmsg_off) break;
                if (cmsg_ptr.level == std.os.linux.SOL.SOCKET and cmsg_ptr.type == std.os.linux.SCM.RIGHTS) {
                    const fd_bytes_trunc = this_cmsg_len - @sizeOf(std.os.linux.cmsghdr);
                    if (fd_bytes_trunc > 0 and fd_bytes_trunc % @sizeOf(i32) == 0) {
                        const fd_data_start = cmsg_off + @sizeOf(std.os.linux.cmsghdr);
                        // P1-5: 确保 fd 数据不超出 control buffer 边界
                        if (fd_data_start + fd_bytes_trunc <= control.len) {
                            const received_trunc: [*]align(1) const i32 = @ptrCast(&control[fd_data_start]);
                            const fd_count_trunc = fd_bytes_trunc / @sizeOf(i32);
                            for (received_trunc[0..fd_count_trunc]) |trunc_fd| {
                                if (trunc_fd >= 0) _ = std.os.linux.close(trunc_fd);
                            }
                        }
                    }
                }
                // P1-5: 按 CMSG_NXTHDR 对齐规则前进
                cmsg_off += std.mem.alignForward(usize, this_cmsg_len, @alignOf(std.os.linux.cmsghdr));
            }
        }
        return error.TruncatedRecord;
    }
    // 在报告意外控制消息前收集所有已安装的 RIGHTS fd，
    // 以免先前的凭据消息掩盖后续 fd。
    var cmsg_offset: usize = 0;
    var invalid_control = false;
    while (cmsg_offset < msg.controllen) {
        const remaining = msg.controllen - cmsg_offset;
        if (remaining < @sizeOf(std.os.linux.cmsghdr)) return error.InvalidControlMessage;
        const cmsg: *align(1) const std.os.linux.cmsghdr = @ptrCast(&control[cmsg_offset]);
        const cmsg_len = cmsg.len;
        if (cmsg_len < @sizeOf(std.os.linux.cmsghdr) or cmsg_len > remaining) return error.InvalidControlMessage;
        if (cmsg.level == std.os.linux.SOL.SOCKET and cmsg.type == std.os.linux.SCM.RIGHTS) {
            const fd_bytes = cmsg_len - @sizeOf(std.os.linux.cmsghdr);
            if (fd_bytes % @sizeOf(i32) != 0) return error.InvalidControlMessage;
            const received: [*]align(1) const i32 = @ptrCast(&control[cmsg_offset + @sizeOf(std.os.linux.cmsghdr)]);
            for (received[0 .. fd_bytes / @sizeOf(i32)]) |received_fd| {
                if (record.fd_count == max_record_fds) {
                    if (received_fd >= 0) _ = std.os.linux.close(received_fd);
                    invalid_control = true;
                } else {
                    record.fds[record.fd_count] = received_fd;
                    record.fd_count += 1;
                }
            }
        } else {
            invalid_control = true;
        }
        const aligned = std.mem.alignForward(usize, cmsg_len, @alignOf(std.os.linux.cmsghdr));
        if (aligned > remaining) {
            if (cmsg_len != remaining) return error.InvalidControlMessage;
            cmsg_offset = msg.controllen;
        } else {
            cmsg_offset += aligned;
        }
    }
    if (invalid_control) return error.InvalidControlMessage;
    for (record.fds[0..record.fd_count]) |received_fd| {
        if (!validateReceivedFd(received_fd)) return error.InvalidReceivedFd;
    }

    // 零长 SEQPACKET 记录仍可能携带已安装的 SCM_RIGHTS。
    if (total_len == 0) return error.Eof;
    if (total_len < ipc_header_len) return error.InvalidHeader;
    const msg_type = decodeIpcMsgType(raw[4]) orelse return error.InvalidHeader;
    record.header = .{
        .magic = std.mem.readInt(u32, raw[0..4], .little),
        .msg_type = msg_type,
        .reserved = raw[5],
        .len = std.mem.readInt(u16, raw[6..8], .little),
    };
    if (record.header.magic != zabi.contract.magic.ipc or record.header.reserved != 0) return error.InvalidHeader;
    record.payload_len = total_len - ipc_header_len;
    if (record.header.len != record.payload_len or total_len != ipc_header_len + record.header.len) return error.InvalidHeader;
    @memcpy(record.payload[0..record.payload_len], raw[ipc_header_len..total_len]);

    const expected_len = zabi.ipc.expectedResponseLen(record.header.msg_type) orelse return error.InvalidHeader;
    if (record.payload_len != expected_len) return error.InvalidHeader;
    // 单条 accept_conn/connect_req 成功返回 2 个 fd；
    // register_app 共享通道模式返回 2 个 fd（rx/tx eventfd），旧模式返回 0 个 fd；
    // 批量 accept 在共享通道模式返回 0 个 fd，旧模式返回 2*count 个 fd。
    if (record.header.msg_type == .register_app) {
        // 共享通道 2 fd；legacy 0 fd；Stage3-① per-worker 唤醒为 2..2+MAX。
        if (record.fd_count != 0 and record.fd_count < 2) return error.UnexpectedFdCount;
        if (record.fd_count > 2 + zabi.ipc.MAX_WORKER_RX_EFDS) return error.UnexpectedFdCount;
    } else if (record.header.msg_type == .share_umem) {
        // 历史任务15: 成功时 1 个 UMEM memfd，失败时 0 个。
        if (record.fd_count > 1) return error.UnexpectedFdCount;
    } else if (record.header.msg_type == .shard_direct_attach) {
        // Shard-Direct region attach: 成功时最多 1 个 region memfd，失败时 0 个。
        const is_success = std.mem.readInt(i32, record.payload[0..@sizeOf(i32)], .little) == @intFromEnum(zabi.Error.SUCCESS);
        if (record.fd_count > 1 or (!is_success and record.fd_count != 0)) return error.UnexpectedFdCount;
    } else if (record.header.msg_type == .accept_conn_batch) {
        const is_success = std.mem.readInt(i32, record.payload[0..@sizeOf(i32)], .little) == @intFromEnum(zabi.Error.SUCCESS);
        const legacy_expected: u8 = if (is_success)
            @intCast(2 * std.mem.readInt(u32, record.payload[@sizeOf(i32) .. @sizeOf(i32) + @sizeOf(u32)], .little))
        else
            0;
        if (record.fd_count != 0 and record.fd_count != legacy_expected) return error.UnexpectedFdCount;
    } else {
        const is_success = std.mem.readInt(i32, record.payload[0..@sizeOf(i32)], .little) == @intFromEnum(zabi.Error.SUCCESS);
        switch (record.header.msg_type) {
            .accept_conn, .connect_req => {
                if (is_success) {
                    if (record.fd_count != 0 and record.fd_count != 2) return error.UnexpectedFdCount;
                } else {
                    if (record.fd_count != 0) return error.UnexpectedFdCount;
                }
            },
            else => {
                if (record.fd_count != 0) return error.UnexpectedFdCount;
            },
        }
    }
    return record;
}

test "ipc: empty and short responses close SCM_RIGHTS descriptors" {
    for ([_]usize{ 1, 0 }) |length| {
        var sockets: [2]i32 = undefined;
        if (std.os.linux.errno(std.os.linux.socketpair(std.os.linux.AF.UNIX, std.os.linux.SOCK.SEQPACKET, 0, &sockets)) != .SUCCESS) return error.TestSocketPairFailed;
        defer _ = std.os.linux.close(sockets[0]);
        defer _ = std.os.linux.close(sockets[1]);
        const raw_fd = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
        if (std.os.linux.errno(raw_fd) != .SUCCESS) return error.EventfdFailed;
        const sent_fd: i32 = @intCast(raw_fd);
        defer _ = std.os.linux.close(sent_fd);
        const candidate_raw = std.os.linux.fcntl(sent_fd, std.os.linux.F.DUPFD_CLOEXEC, 0);
        if (std.os.linux.errno(candidate_raw) != .SUCCESS) return error.TestDuplicateFailed;
        const candidate: i32 = @intCast(candidate_raw);
        _ = std.os.linux.close(candidate);
        var candidate_open = true;
        defer if (candidate_open) {
            _ = std.os.linux.close(candidate);
        };

        var payload = [_]u8{0};
        var iov = [_]std.posix.iovec{.{ .base = &payload, .len = length }};
        var control: [std.mem.alignForward(usize, @sizeOf(std.os.linux.cmsghdr) + @sizeOf(i32), @alignOf(std.os.linux.cmsghdr))]u8 align(@alignOf(std.os.linux.cmsghdr)) = [_]u8{0} ** std.mem.alignForward(usize, @sizeOf(std.os.linux.cmsghdr) + @sizeOf(i32), @alignOf(std.os.linux.cmsghdr));
        const cmsg: *std.os.linux.cmsghdr = @ptrCast(@alignCast(&control));
        cmsg.* = .{ .len = @sizeOf(std.os.linux.cmsghdr) + @sizeOf(i32), .level = std.os.linux.SOL.SOCKET, .type = std.os.linux.SCM.RIGHTS };
        const fd_ptr: *i32 = @ptrCast(@alignCast(&control[@sizeOf(std.os.linux.cmsghdr)]));
        fd_ptr.* = sent_fd;
        var msg = std.os.linux.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &control, .controllen = control.len, .flags = 0 };
        const sent = std.os.linux.syscall3(std.os.linux.SYS.sendmsg, @intCast(sockets[0]), @intFromPtr(&msg), std.os.linux.MSG.NOSIGNAL);
        if (std.os.linux.errno(sent) != .SUCCESS or sent != length) return error.TestSendFailed;
        if (length == 0) {
            try std.testing.expectError(error.Eof, recvIpcRecordNonBlocking(sockets[1]));
        } else {
            try std.testing.expectError(error.InvalidHeader, recvIpcRecordNonBlocking(sockets[1]));
        }
        const fd_status = std.os.linux.errno(std.os.linux.fcntl(candidate, std.os.linux.F.GETFD, 0));
        if (fd_status == .BADF) candidate_open = false;
        try std.testing.expectEqual(std.os.linux.E.BADF, fd_status);
    }
}

test "ipc: unexpected credentials do not leak following SCM_RIGHTS" {
    for ([_]usize{1}) |length| {
        var sockets: [2]i32 = undefined;
        if (std.os.linux.errno(std.os.linux.socketpair(std.os.linux.AF.UNIX, std.os.linux.SOCK.SEQPACKET, 0, &sockets)) != .SUCCESS) return error.TestSocketPairFailed;
        defer _ = std.os.linux.close(sockets[0]);
        defer _ = std.os.linux.close(sockets[1]);
        const enabled: i32 = 1;
        const set_rc = std.os.linux.setsockopt(sockets[1], std.os.linux.SOL.SOCKET, std.os.linux.SO.PASSCRED, @ptrCast(&enabled), @sizeOf(i32));
        if (std.os.linux.errno(set_rc) != .SUCCESS) return error.TestSocketOptionFailed;
        const raw_fd = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
        if (std.os.linux.errno(raw_fd) != .SUCCESS) return error.EventfdFailed;
        const sent_fd: i32 = @intCast(raw_fd);
        defer _ = std.os.linux.close(sent_fd);
        const candidate_raw = std.os.linux.fcntl(sent_fd, std.os.linux.F.DUPFD_CLOEXEC, 0);
        if (std.os.linux.errno(candidate_raw) != .SUCCESS) return error.TestDuplicateFailed;
        const candidate: i32 = @intCast(candidate_raw);
        _ = std.os.linux.close(candidate);
        var candidate_open = true;
        defer if (candidate_open) {
            _ = std.os.linux.close(candidate);
        };

        var payload = [_]u8{0};
        var iov = [_]std.posix.iovec{.{ .base = &payload, .len = length }};
        var control: [std.mem.alignForward(usize, @sizeOf(std.os.linux.cmsghdr) + @sizeOf(i32), @alignOf(std.os.linux.cmsghdr))]u8 align(@alignOf(std.os.linux.cmsghdr)) = [_]u8{0} ** std.mem.alignForward(usize, @sizeOf(std.os.linux.cmsghdr) + @sizeOf(i32), @alignOf(std.os.linux.cmsghdr));
        const cmsg: *std.os.linux.cmsghdr = @ptrCast(@alignCast(&control));
        cmsg.* = .{ .len = @sizeOf(std.os.linux.cmsghdr) + @sizeOf(i32), .level = std.os.linux.SOL.SOCKET, .type = std.os.linux.SCM.RIGHTS };
        const fd_ptr: *i32 = @ptrCast(@alignCast(&control[@sizeOf(std.os.linux.cmsghdr)]));
        fd_ptr.* = sent_fd;
        var msg = std.os.linux.msghdr{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &control, .controllen = control.len, .flags = 0 };
        const sent = std.os.linux.syscall3(std.os.linux.SYS.sendmsg, @intCast(sockets[0]), @intFromPtr(&msg), std.os.linux.MSG.NOSIGNAL);
        if (std.os.linux.errno(sent) != .SUCCESS or sent != length) return error.TestSendFailed;
        try std.testing.expectError(error.InvalidControlMessage, recvIpcRecordNonBlocking(sockets[1]));
        const fd_status = std.os.linux.errno(std.os.linux.fcntl(candidate, std.os.linux.F.GETFD, 0));
        if (fd_status == .BADF) candidate_open = false;
        try std.testing.expectEqual(std.os.linux.E.BADF, fd_status);
    }
}

test "ipc: independent IpcContext instances isolate state" {
    var ctx_a: IpcContext = .{};
    const ctx_b: IpcContext = .{};

    ctx_a.uds_fd = 11;
    ctx_a.ipc_connected = true;
    ctx_a.ipc_connection_count = 2;

    try std.testing.expectEqual(@as(i32, -1), ctx_b.uds_fd);
    try std.testing.expect(!ctx_b.ipc_connected);
    try std.testing.expectEqual(@as(usize, 0), ctx_b.ipc_connection_count);
    try std.testing.expectEqual(@as(i32, -1), default_ipc.uds_fd);
    try std.testing.expect(!default_ipc.ipc_connected);
}

test "ipc: IpcContext.deinit closes owned fds only once and is idempotent" {
    var ctx_a: IpcContext = .{};
    var ctx_b: IpcContext = .{};
    const raw_a = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
    const raw_b = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);

    ctx_a.app_rx_eventfd = @intCast(raw_a);
    ctx_a.app_tx_eventfd = @intCast(raw_a);
    ctx_a.uds_fd = -1;
    ctx_b.app_rx_eventfd = @intCast(raw_b);
    ctx_b.app_tx_eventfd = @intCast(raw_b);
    ctx_b.uds_fd = -1;

    ctx_a.deinit();

    try std.testing.expectEqual(@as(i32, -1), ctx_a.app_rx_eventfd);
    try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(@intCast(raw_a), std.os.linux.F.GETFD, 0)));
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.fcntl(@intCast(raw_b), std.os.linux.F.GETFD, 0)));

    ctx_a.deinit();
    ctx_b.deinit();
}
