// ipc_client_conn.zig — Task 7.2: 从 ipc_client.zig 拆分
// 连接建立（connect）、DNS 解析（resolveHost）、IPC 错误映射（mapIpcError）。

const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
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
    errdefer {
        worker_epoll.connEpollDelOwner(0, rx_fd);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
    }

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    const c = std.heap.c_allocator.create(conn.Connection) catch unreachable;
    var conn_installed = false;
    errdefer if (!conn_installed) {
        c.rx_descs.deinit(std.heap.c_allocator);
        conn.releaseConn(c);
    };
    c.* = .{
        .conn_id = resp.conn_id,
        .state = .connecting,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    if (rx_fd >= 0) try worker_epoll.connEpollAddOwner(0, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
    try conn.putConnCached(resp.conn_id, c);
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;

    return resp.conn_id;
}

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
