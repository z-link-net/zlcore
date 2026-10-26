// ipc_client_conn.zig — Task 7.2: 从 ipc_client.zig 拆分
// 连接建立（connect）、DNS 解析（resolveHost）、IPC 错误映射（mapIpcError）。

const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const close_queue = @import("close_queue.zig");
const parent = @import("ipc_client.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const ConnectReq = zabi.ipc.ConnectReq;
const ConnectResp = zabi.ipc.ConnectResp;

pub fn connect(host: []const u8, port: u16) !u64 {
    try parent.initRuntime();

    const ip = try resolveHost(host);

    runtime.lockControlMutex("connect");
    defer runtime.control_mutex.unlock();
    const req = ConnectReq{ .remote_ip = ip, .remote_port = port };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try parent.issueIpcCommand(ipc.uds_fd, ConnectResp, .connect_req, req, &rx_fd, &tx_fd);

    if (resp.status != 0) {
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
        return mapIpcError(resp.status);
    }

    // 本地资源失败：daemon 侧连接已建立（eventfds 已送达），必须异步回收，
    // 否则会留下永远无法关闭的孤儿连接。热路径禁止 catch unreachable。
    const rollback = struct {
        fn run(conn_id: u64, rfd: i32, tfd: i32) void {
            close_queue.enqueuePendingClose(conn_id);
            if (rfd >= 0) {
                worker_epoll.connEpollDelOwner(0, rfd);
                _ = std.os.linux.close(rfd);
            }
            if (tfd >= 0) _ = std.os.linux.close(tfd);
        }
    };

    const c = conn.allocConn() catch |err| {
        rollback.run(resp.conn_id, rx_fd, tx_fd);
        return err;
    };
    var conn_installed = false;
    errdefer if (!conn_installed) conn.releaseConn(c);
    c.* = .{
        .conn_id = resp.conn_id,
        .state = .connecting,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = .empty,
        .mutex = .{},
        .ipc_owned = true,
    };
    if (rx_fd >= 0) {
        worker_epoll.connEpollAddOwner(0, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
            rollback.run(resp.conn_id, rx_fd, tx_fd);
            return err;
        };
    }
    conn.putConnCached(resp.conn_id, c) catch |err| {
        rollback.run(resp.conn_id, rx_fd, tx_fd);
        return err;
    };
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;

    return resp.conn_id;
}

/// P3-12: 解析主机地址为 IPv4 网络序 u32。
/// 注意：此函数仅支持 IPv4 点分十进制字面量（如 "192.168.1.1"），
/// 不支持 DNS 域名解析。如需域名支持，上层应在调用前自行 resolve。
/// 这是设计决策：zlstack 控制面路径使用 IP 字面量避免 DNS 超时不确定性。
fn resolveHost(host: []const u8) !u32 {
    const addr = try std.Io.net.Ip4Address.parse(host, 0);
    return std.mem.readInt(u32, &addr.bytes, .big);
}

pub fn mapIpcError(status: i32) anyerror {
    const err: zabi.Error = @enumFromInt(status);
    return switch (err) {
        .SUCCESS => unreachable,
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .NO_MEMORY => error.OutOfMemory,
        .INVALID => error.InvalidArgument,
        .NOT_SUPPORTED => error.NotSupported,
        .BACKEND_UNAVAILABLE => error.BackendUnavailable,
        .UNKNOWN => error.Unknown,
        .CONN_RESET => error.ConnectionReset,
        .TIMED_OUT => error.TimedOut,
        .CONN_REFUSED => error.ConnectionRefused,
        .ADDR_IN_USE => error.AddressInUse,
        .CLOSED => error.Closed,
        .BUFFER_TOO_SMALL => error.BufferTooSmall,
    };
}
