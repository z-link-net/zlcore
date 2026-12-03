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
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const ConnectReq = zabi.ipc.ConnectReq;
const ConnectResp = zabi.ipc.ConnectResp;

pub fn connectIn(zlctx: *ZlstackContext, host: []const u8, port: u16) !u64 {
    const ip = try resolveHost(host);
    return connectIpIn(zlctx, ip, port);
}

pub fn connect(host: []const u8, port: u16) !u64 {
    return connectIn(default_zlstack_context, host, port);
}

pub fn connectIpIn(zlctx: *ZlstackContext, ip: u32, port: u16) !u64 {
    try parent.initRuntime();

    runtime.lockControlMutexIn(zlctx.runtime_ctx, "connect");
    defer zlctx.runtime_ctx.control_mutex.unlock();
    const req = ConnectReq{ .remote_ip = ip, .remote_port = port };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try parent.issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, ConnectResp, .connect_req, req, &rx_fd, &tx_fd);

    if (resp.status != 0) {
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
        return mapIpcError(resp.status);
    }

    if (zlctx.ipc_ctx.app_tx_eventfd >= 0) {
        if (tx_fd >= 0 and tx_fd != zlctx.ipc_ctx.app_tx_eventfd) {
            _ = std.os.linux.close(tx_fd);
        }
        tx_fd = zlctx.ipc_ctx.app_tx_eventfd;
    }

    // 本地资源失败：daemon 侧连接已建立（eventfds 已送达），必须异步回收，
    // 否则会留下永远无法关闭的孤儿连接。热路径禁止 catch unreachable。
    const Rollback = struct {
        zlctx: *ZlstackContext,

        fn run(self: @This(), conn_id: u64, rfd: i32, tfd: i32) void {
            self.zlctx.close_queue_ctx.enqueue(conn_id);
            if (rfd >= 0) {
                worker_epoll.connEpollDelOwnerIn(self.zlctx.worker_ctx, 0, rfd);
                _ = std.os.linux.close(rfd);
            }
            if (tfd >= 0 and tfd != self.zlctx.ipc_ctx.app_tx_eventfd) _ = std.os.linux.close(tfd);
        }
    };
    const rollback = Rollback{ .zlctx = zlctx };

    const c = conn.allocConnIn(zlctx.conn_ctx) catch |err| {
        rollback.run(resp.conn_id, rx_fd, tx_fd);
        return err;
    };
    var conn_installed = false;
    errdefer if (!conn_installed) conn.releaseConnIn(zlctx.conn_ctx, c);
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
        worker_epoll.connEpollAddOwnerIn(zlctx.worker_ctx, 0, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
            rollback.run(resp.conn_id, rx_fd, tx_fd);
            return err;
        };
    }
    conn.putConnCachedIn(zlctx.conn_ctx, resp.conn_id, c) catch |err| {
        rollback.run(resp.conn_id, rx_fd, tx_fd);
        return err;
    };
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;

    return resp.conn_id;
}

pub fn connectIp(ip: u32, port: u16) !u64 {
    return connectIpIn(default_zlstack_context, ip, port);
}

/// P3-12: 解析主机地址为 IPv4 网络序 u32。
/// 注意：此函数仅支持 IPv4 点分十进制字面量（如 "192.168.1.1"），
/// 不支持 DNS 域名解析。如需域名支持，上层应在调用前自行 resolve。
/// 这是设计决策：zlstack 控制面路径使用 IP 字面量避免 DNS 超时不确定性。
fn resolveHost(host: []const u8) !u32 {
    const addr = try std.Io.net.Ip4Address.parse(host, 0);
    return std.mem.readInt(u32, &addr.bytes, .big);
}

/// 最近一次未知 IPC 状态码的原始数值（排障用）。
/// 未知 `status` 来自跨进程 `status: i32` 字段：daemon 侧可能比本端更新，
/// 引入了本版本尚未定义的错误码。丢弃原值会让现场只剩一个模糊的
/// `IpcUnknownStatus`，所以同时 warn 打印并在此留存最近一次取值。
var unknown_status_seen = std.atomic.Value(bool).init(false);
var unknown_status_value = std.atomic.Value(i32).init(0);

/// 返回最近一次未知 IPC 状态码的原始值；从未出现过返回 `null`。
/// 仅供排障与回归测试读取，热路径不调用。
pub fn lastUnknownIpcStatus() ?i32 {
    if (!unknown_status_seen.load(.acquire)) return null;
    return unknown_status_value.load(.monotonic);
}

/// IPC 状态码 → Zig error。
/// `status` 由对端写入，属于不可信输入：**禁止**直接 `@enumFromInt`，
/// 未知标签在 Debug/ReleaseSafe 下 trap、ReleaseFast 下是 UB。
/// 这里改用 `std.enums.fromInt`（运行时遍历 comptime 值表逐值比对，不假设枚举连续或非负），
/// 未知值统一映射为 `error.IpcUnknownStatus`，原值经 `lastUnknownIpcStatus()` 留存。
pub fn mapIpcError(status: i32) anyerror {
    const err = std.enums.fromInt(zabi.Error, status) orelse {
        unknown_status_value.store(status, .monotonic);
        unknown_status_seen.store(true, .release);
        if (!@import("builtin").is_test) {
            std.log.warn("mapIpcError: unknown IPC status {d}（daemon 与 zlcore 版本不一致？）→ IpcUnknownStatus", .{status});
        }
        return error.IpcUnknownStatus;
    };
    return switch (err) {
        // 调用方（connect/accept/send/recv/acceptBatch…）均先判 `status != 0`，
        // 走到这里的 0 是本端契约违例而非远端输入，保持原断言。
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
        .DNS_NOT_CONFIGURED => error.DnsNotConfigured,
    };
}

const testing = std.testing;

test "mapIpcError: 已定义状态码逐值映射（与 zlstack-abi error.zig 对齐）" {
    const cases = [_]struct { status: i32, expected: anyerror }{
        .{ .status = -1, .expected = error.WouldBlock },
        .{ .status = -13, .expected = error.DnsNotConfigured },
        .{ .status = -2, .expected = error.BadFd },
        .{ .status = -3, .expected = error.OutOfMemory },
        .{ .status = -4, .expected = error.InvalidArgument },
        .{ .status = -5, .expected = error.NotSupported },
        .{ .status = -6, .expected = error.BackendUnavailable },
        .{ .status = -7, .expected = error.ConnectionReset },
        .{ .status = -8, .expected = error.TimedOut },
        .{ .status = -9, .expected = error.ConnectionRefused },
        .{ .status = -10, .expected = error.AddressInUse },
        .{ .status = -11, .expected = error.Closed },
        .{ .status = -12, .expected = error.BufferTooSmall },
        .{ .status = -99, .expected = error.Unknown },
    };
    for (cases) |c| try testing.expectEqual(c.expected, mapIpcError(c.status));
}

test "mapIpcError: 未知 status 不 trap，统一 IpcUnknownStatus 并保留原值" {
    // -14 是紧邻已定义区间的下一个码（最可能的新增位置），
    // -100 是 UNKNOWN(-99) 之外，INT_MAX 模拟被踩脏/未初始化的 status 字段。
    const unknown = [_]i32{ -14, -100, std.math.maxInt(i32) };
    for (unknown) |status| {
        try testing.expectEqual(@as(anyerror, error.IpcUnknownStatus), mapIpcError(status));
        try testing.expectEqual(status, lastUnknownIpcStatus().?);
    }
}
