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
    /// P0-PERF: per-connection mutex for parallel accept_conn IPC.
    /// Each IpcConnection has its own mutex so concurrent accept() calls
    /// on different UDS connections do not serialize on a single global lock.
    /// Aligned to 64 bytes to prevent false sharing between connections.
    mutex: Mutex align(64) = .{},
};

pub var uds_fd: i32 = -1;
pub var ipc_connected = false;
pub var backend_epoll_fd: i32 = -1;
pub var queue_eventfd: i32 = -1;
/// App 级共享通知通道（替代逐连接 eventfd）。
pub var app_rx_eventfd: i32 = -1;
pub var app_tx_eventfd: i32 = -1;

/// 多连接 IPC 池：每个连接独立处理 IPC 消息，实现并行 accept_conn 处理。
pub var ipc_connections: [MAX_IPC_CONNECTIONS]IpcConnection = [_]IpcConnection{.{}} ** MAX_IPC_CONNECTIONS;
pub var ipc_connection_count: usize = 0;
pub var next_ipc_conn_idx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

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

pub fn epollAdd(fd: i32, events: u32) !void {
    if (backend_epoll_fd < 0) return error.EpollUnavailable;
    var event = std.os.linux.epoll_event{ .events = events, .data = .{ .fd = fd } };
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(backend_epoll_fd),
        std.os.linux.EPOLL.CTL_ADD,
        @intCast(fd),
        @intFromPtr(&event),
    );
    if (std.os.linux.errno(rc) != .SUCCESS) {
        if (std.os.linux.errno(rc) == .EXIST) {
            const mod_rc = std.os.linux.syscall4(
                std.os.linux.SYS.epoll_ctl,
                @intCast(backend_epoll_fd),
                std.os.linux.EPOLL.CTL_MOD,
                @intCast(fd),
                @intFromPtr(&event),
            );
            if (std.os.linux.errno(mod_rc) == .SUCCESS) return;
        }
        return error.EpollAddFailed;
    }
}

pub fn epollDel(fd: i32) void {
    if (backend_epoll_fd < 0 or fd < 0) return;
    _ = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(backend_epoll_fd),
        std.os.linux.EPOLL.CTL_DEL,
        @intCast(fd),
        0,
    );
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

pub fn createBackendPoller() !void {
    if (backend_epoll_fd >= 0) return;
    const epoll_raw = std.os.linux.syscall1(std.os.linux.SYS.epoll_create1, 0);
    if (std.os.linux.errno(epoll_raw) != .SUCCESS) return error.EpollCreateFailed;
    backend_epoll_fd = @intCast(epoll_raw);
    errdefer {
        _ = std.os.linux.close(backend_epoll_fd);
        backend_epoll_fd = -1;
    }

    const efd_raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(efd_raw) != .SUCCESS) return error.EventFdCreateFailed;
    queue_eventfd = @intCast(efd_raw);
    errdefer {
        _ = std.os.linux.close(queue_eventfd);
        queue_eventfd = -1;
    }
    try epollAdd(queue_eventfd, std.os.linux.EPOLL.IN);
    try epollAdd(uds_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
}

pub fn drainEventfd(fd: i32) void {
    var counter: u64 = undefined;
    while (true) {
        const rc = std.os.linux.read(fd, @ptrCast(&counter), @sizeOf(u64));
        const errno = std.os.linux.errno(rc);
        if (errno == .SUCCESS) continue;
        if (errno == .AGAIN) return;
        // P1-2: 非 EAGAIN 错误（EBADF/EIO 等）不应被静默吞掉，至少计数留痕。
        // 使用 swallowed.note 而非日志，因为此函数在热路径（每轮 waitOn）调用。
        swallowed.note(.ipc_best_effort);
        return;
    }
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
        else => null,
    };
}

fn expectedResponseLen(msg_type: zabi.ipc.IpcMsgType) ?usize {
    return switch (msg_type) {
        .register_app => @sizeOf(zabi.ipc.RegisterAppResp),
        .get_dns_config => @sizeOf(zabi.ipc.GetDnsConfigResp),
        .bind_udp_auto => @sizeOf(zabi.ipc.BindUdpAutoResp),
        .bind_port, .bind_port_all, .bind_udp_port => @sizeOf(zabi.ipc.BindPortResp),
        .connect_req => @sizeOf(zabi.ipc.ConnectResp),
        .accept_conn => @sizeOf(zabi.ipc.AcceptConnResp),
        .accept_conn_batch => @sizeOf(zabi.ipc.AcceptBatchResp),
        .close_conn => @sizeOf(zabi.ipc.CloseConnResp),
        .close_conn_batch => @sizeOf(zabi.ipc.CloseBatchResp),
        .register_worker => @sizeOf(zabi.ipc.RegisterWorkerResp),
        .async_event => @sizeOf(zabi.ipc.AsyncEvent),
        .handoff_takeover => @sizeOf(zabi.ipc.HandoffTakeoverResp),
        .share_umem => @sizeOf(zabi.ipc.ShareUmemResp),
        .set_tls_crypto => @sizeOf(zabi.ipc.SetTlsCryptoResp),
        .register_async => null,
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
    const rc = std.os.linux.syscall3(std.os.linux.SYS.sendmsg, @intCast(fd), @intFromPtr(&msg), std.os.linux.MSG.DONTWAIT);
    const errno = std.os.linux.errno(rc);
    if (errno != .SUCCESS) return if (errno == .AGAIN) error.WouldBlock else error.SendFailed;
    if (rc != ipc_header_len + payload.len) return error.PartialRecord;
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
    if (rc == 0) return error.Eof;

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
    if (total_len < ipc_header_len) return error.InvalidHeader;
    const msg_type = decodeIpcMsgType(raw[4]) orelse return error.InvalidHeader;
    record.header = .{
        .magic = std.mem.readInt(u32, raw[0..4], .little),
        .msg_type = msg_type,
        .reserved = raw[5],
        .len = std.mem.readInt(u16, raw[6..8], .little),
    };
    if (record.header.magic != 0x5A4C5354 or record.header.reserved != 0) return error.InvalidHeader;
    record.payload_len = total_len - ipc_header_len;
    if (record.header.len != record.payload_len or total_len != ipc_header_len + record.header.len) return error.InvalidHeader;
    @memcpy(record.payload[0..record.payload_len], raw[ipc_header_len..total_len]);

    if (msg.controllen != 0) {
        if (msg.controllen < @sizeOf(std.os.linux.cmsghdr)) return error.InvalidControlMessage;
        const cmsg: *align(1) const std.os.linux.cmsghdr = @ptrCast(&control[0]);
        const cmsg_len = cmsg.len;
        if (cmsg.level != std.os.linux.SOL.SOCKET or cmsg.type != std.os.linux.SCM.RIGHTS or
            cmsg_len < @sizeOf(std.os.linux.cmsghdr) or cmsg_len > msg.controllen)
            return error.InvalidControlMessage;
        const fd_bytes = cmsg_len - @sizeOf(std.os.linux.cmsghdr);
        if (fd_bytes % @sizeOf(i32) != 0 or fd_bytes / @sizeOf(i32) > max_record_fds) return error.InvalidControlMessage;
        const received: [*]align(1) const i32 = @ptrCast(&control[@sizeOf(std.os.linux.cmsghdr)]);
        record.fd_count = @intCast(fd_bytes / @sizeOf(i32));
        for (record.fds[0..record.fd_count], 0..) |*out, idx| out.* = received[idx];
        for (record.fds[0..record.fd_count]) |received_fd| {
            if (!validateReceivedFd(received_fd)) return error.InvalidReceivedFd;
        }
    }

    const expected_len = expectedResponseLen(record.header.msg_type) orelse return error.InvalidHeader;
    if (record.payload_len != expected_len) return error.InvalidHeader;
    // 单条 accept_conn/connect_req 成功返回 2 个 fd；
    // register_app 共享通道模式返回 2 个 fd（rx/tx eventfd），旧模式返回 0 个 fd；
    // 批量 accept 在共享通道模式返回 0 个 fd，旧模式返回 2*count 个 fd。
    if (record.header.msg_type == .register_app) {
        if (record.fd_count != 2 and record.fd_count != 0) return error.UnexpectedFdCount;
    } else if (record.header.msg_type == .share_umem) {
        // P0-TASK15: 成功时 1 个 UMEM memfd，失败时 0 个。
        if (record.fd_count > 1) return error.UnexpectedFdCount;
    } else if (record.header.msg_type == .accept_conn_batch) {
        const is_success = std.mem.readInt(i32, record.payload[0..@sizeOf(i32)], .little) == @intFromEnum(zabi.Error.SUCCESS);
        const legacy_expected: u8 = if (is_success)
            @intCast(2 * std.mem.readInt(u32, record.payload[@sizeOf(i32) .. @sizeOf(i32) + @sizeOf(u32)], .little))
        else
            0;
        if (record.fd_count != 0 and record.fd_count != legacy_expected) return error.UnexpectedFdCount;
    } else {
        const expected_fds: u8 = switch (record.header.msg_type) {
            .accept_conn, .connect_req => if (std.mem.readInt(i32, record.payload[0..@sizeOf(i32)], .little) == @intFromEnum(zabi.Error.SUCCESS)) 2 else 0,
            else => 0,
        };
        if (record.fd_count != expected_fds) return error.UnexpectedFdCount;
    }
    return record;
}
