//! 进程内直连 socket 的 C ABI 绑定（direct 模式）。
const std = @import("std");
const socket_traits = @import("../../traits/socket.zig");
const zabi = @import("zlstack_abi");
const stats = @import("stats.zig");

const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;
const SendRequest = socket_traits.SendRequest;
pub const Error = zabi.Error;
pub const EventType = zabi.EventType;

// 再导出统计类型
pub const StageStats = stats.StageStats;
pub const SocketStageSnapshot = stats.SocketStageSnapshot;
pub const globalStageStats = stats.globalStageStats;
pub const getXdpDebugInfo = stats.getXdpDebugInfo;

const C_SocketEvent = extern struct {
    typ: zabi.EventType,
    conn_id: u64,
    listener_id: u64,
    data_ptr: ?*const u8,
    data_len: u64,
};

const C_SendRequest = extern struct {
    conn_id: u64,
    data: [*]const u8,
    len: usize,
};

// C ABI 进程内直连绑定
extern fn zl_init() callconv(.c) zabi.Error;
extern fn zl_listener_create(port: u16) callconv(.c) u64;
extern fn zl_listener_create_all(port: u16) callconv(.c) zabi.Error;
extern fn zl_conn_open(flow_id: u64) callconv(.c) u64;
extern fn zl_conn_send(conn: u64, buf: [*]const u8, len: usize) callconv(.c) isize;
extern fn zl_conn_send_batch_multi(reqs: [*]const C_SendRequest, count: usize) callconv(.c) isize;
extern fn zl_conn_recv(conn: u64, buf: [*]u8, len: usize) callconv(.c) isize;
extern fn zl_close(conn: u64) callconv(.c) zabi.Error;
extern fn zl_flush() callconv(.c) void;
extern fn zl_wait(timeout_ms: c_int) callconv(.c) isize;

extern fn zlstack_wait_on(worker_id: u16, timeout_ms: i32) usize;
extern fn zlstack_reap_on(worker_id: u16) C_SocketEvent;
extern fn zlstack_reap_on_batch(worker_id: u16, out: [*]C_SocketEvent, out_len: usize) usize;
extern fn zlstack_drive_once() usize;
extern fn __zlstack_runtime_ready() bool;

var is_inited: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

pub fn initRuntime() !void {
    if (is_inited.swap(true, .acq_rel)) return;
    const rc = zl_init();
    if (rc != .SUCCESS) {
        is_inited.store(false, .release);
        std.log.err("direct_socket: zl_init failed: {any}", .{rc});
        return error.RuntimeInitFailed;
    }
}

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    return 4;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    return 4;
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    try initRuntime();
    return config.queue_id;
}

pub fn waitForWorkerCount(n: usize) void {
    _ = n;
}

pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
}

pub fn listen(port: u16) !u64 {
    try initRuntime();
    const handle = zl_listener_create(port);
    if (handle == 0) return error.BindFailed;
    return handle;
}

pub fn listenOnAllShards(port: u16) !u64 {
    try initRuntime();
    const rc = zl_listener_create_all(port);
    if (rc != .SUCCESS) return error.BindFailed;
    return try listen(port);
}

pub fn accept(listener_id: u64) !u64 {
    _ = listener_id;
    return error.WouldBlock;
}

pub fn connect(host: []const u8, port: u16) !u64 {
    _ = host;
    _ = port;
    const handle = zl_conn_open(0);
    if (handle == 0) return error.ConnectionFailed;
    return handle;
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    const rc = zl_conn_send(conn_id, buf.ptr, buf.len);
    if (rc < 0) return classifySendRc(@intCast(rc));
    return @intCast(rc);
}

/// C 门面 `zl_conn_send` 的负返回值 → Zig error。
/// 用 `std.enums.fromInt` 而非 `@enumFromInt`：`rc` 源自跨进程数据，
/// 未知标签在 Debug/ReleaseSafe 下 trap、ReleaseFast 下 UB（生态 Wiki「21 错误码与故障传播」§4.2）。
/// 未知码统一归入 `SendFailed`——数据面本来就是有损映射，但必须是**可控的**有损。
pub fn classifySendRc(rc: i32) anyerror {
    const err_code = std.enums.fromInt(zabi.Error, rc) orelse return error.SendFailed;
    return switch (err_code) {
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .CLOSED => error.Closed,
        .NO_MEMORY => error.NoMemory,
        else => error.SendFailed,
    };
}

pub fn sendBatchMulti(reqs: []const SendRequest) anyerror!usize {
    if (reqs.len == 0) return 0;
    var c_reqs: [128]C_SendRequest = undefined;
    const count = @min(reqs.len, c_reqs.len);
    for (0..count) |i| {
        c_reqs[i] = .{
            .conn_id = reqs[i].conn_id,
            .data = reqs[i].data.ptr,
            .len = reqs[i].data.len,
        };
    }
    const rc = zl_conn_send_batch_multi(&c_reqs, count);
    if (rc < 0) return error.SendFailed;
    return @intCast(rc);
}

pub fn recv(conn_id: u64, out: []u8) !usize {
    const rc = zl_conn_recv(conn_id, out.ptr, out.len);
    if (rc < 0) return classifyRecvRc(@intCast(rc));
    return @intCast(rc);
}

/// 同 `classifySendRc`，但接收路径不单独区分 `NO_MEMORY`（历史口径，见生态 Wiki「21 错误码与故障传播」§4.1）。
pub fn classifyRecvRc(rc: i32) anyerror {
    const err_code = std.enums.fromInt(zabi.Error, rc) orelse return error.RecvFailed;
    return switch (err_code) {
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .CLOSED => error.Closed,
        else => error.RecvFailed,
    };
}

pub const ZcBuffer = struct {
    data: []const u8,
    handle: *anyopaque,
};

pub fn recvZcTcp(conn_id: u64) !ZcBuffer {
    _ = conn_id;
    return error.Unsupported;
}

pub fn releaseZcBuffer(handle: *anyopaque) void {
    _ = handle;
}

pub fn close(conn_id: u64) !void {
    const rc = zl_close(conn_id);
    if (rc != .SUCCESS) return error.CloseFailed;
}

pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    return zlstack_wait_on(worker_id, timeout_ms);
}

pub fn driveOnce() !usize {
    return zlstack_drive_once();
}

pub fn driveAndPublish() !usize {
    return zlstack_drive_once();
}

pub fn driveAndPublishOn(worker_id: u16) !usize {
    _ = worker_id;
    return zlstack_drive_once();
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    const c_ev = zlstack_reap_on(worker_id);
    if (c_ev.typ == .none) return null;
    return .{
        .typ = c_ev.typ,
        .conn_id = c_ev.conn_id,
        .listener_id = c_ev.listener_id,
        .data = if (c_ev.data_ptr) |ptr| ptr[0..c_ev.data_len] else null,
    };
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    var c_events: [64]C_SocketEvent = undefined;
    const capped = @min(out.len, c_events.len);
    const n = zlstack_reap_on_batch(worker_id, &c_events, capped);
    for (0..n) |i| {
        out[i] = .{
            .typ = c_events[i].typ,
            .conn_id = if (c_events[i].conn_id != 0) c_events[i].conn_id else null,
            .listener_id = if (c_events[i].listener_id != 0) c_events[i].listener_id else null,
            .data = if (c_events[i].data_ptr) |ptr| ptr[0..c_events[i].data_len] else null,
        };
    }
    return n;
}

// UDP 桩实现
pub const UdpHandle = u64;
pub const UdpRecv = struct {
    n: usize,
    conn_id: UdpHandle,
};

pub fn udpOpen(local_port: u16) !UdpHandle {
    _ = local_port;
    return error.Unsupported;
}

pub fn udpClose(handle: UdpHandle) !void {
    _ = handle;
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    _ = handle;
    _ = dst_ip;
    _ = dst_port;
    _ = buf;
    return error.Unsupported;
}

pub fn udpSendTo6(handle: UdpHandle, dst_ip6: [16]u8, dst_port: u16, buf: []const u8) !usize {
    _ = handle;
    _ = dst_ip6;
    _ = dst_port;
    _ = buf;
    return error.Unsupported;
}

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    _ = handle;
    _ = out;
    return error.Unsupported;
}

pub fn udpRecv6(handle: UdpHandle, out: []u8) !UdpRecv {
    _ = handle;
    _ = out;
    return error.Unsupported;
}

pub fn recvZc(handle: UdpHandle) !ZcBuffer {
    _ = handle;
    return error.Unsupported;
}

pub fn setConnWorker(conn_id: u64, worker_id: u16) void {
    _ = conn_id;
    _ = worker_id;
}

pub fn eventQueueProjection(handle: u64) u16 {
    if ((handle & 0xFFFF_0000_0000_0000) == 0xFFFF_0000_0000_0000) {
        return @intCast(handle & 0x3);
    }
    return @intCast((handle >> 48) & 0xFFFF);
}

pub fn flushPendingTxNotify() void {
    zl_flush();
}

// 本文件默认不在编译图内（需 -Denable_deprecated_direct=true）。下面的用例只碰
// 纯函数 classify*，由 src/zlstack_backend_tests.zig 显式引入后才参与编译，
// 不依赖任何 zl_* C 符号，也不改变默认构建图。
const testing = std.testing;

test "classifySendRc: 已知码逐值 + 未知码不 trap（-13 / -100 / INT_MAX）" {
    try testing.expectEqual(@as(anyerror, error.WouldBlock), classifySendRc(-1));
    try testing.expectEqual(@as(anyerror, error.BadFd), classifySendRc(-2));
    try testing.expectEqual(@as(anyerror, error.NoMemory), classifySendRc(-3));
    try testing.expectEqual(@as(anyerror, error.Closed), classifySendRc(-11));
    const unknown = [_]i32{ -13, -100, std.math.maxInt(i32) };
    for (unknown) |rc| try testing.expectEqual(@as(anyerror, error.SendFailed), classifySendRc(rc));
}

test "classifyRecvRc: 未知码不 trap，且 NO_MEMORY 归入 RecvFailed（历史口径）" {
    try testing.expectEqual(@as(anyerror, error.WouldBlock), classifyRecvRc(-1));
    try testing.expectEqual(@as(anyerror, error.Closed), classifyRecvRc(-11));
    try testing.expectEqual(@as(anyerror, error.RecvFailed), classifyRecvRc(-3));
    const unknown = [_]i32{ -13, -100, std.math.maxInt(i32) };
    for (unknown) |rc| try testing.expectEqual(@as(anyerror, error.RecvFailed), classifyRecvRc(rc));
}
