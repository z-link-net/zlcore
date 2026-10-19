const std = @import("std");
const socket_traits = @import("../../traits/socket.zig");
const zabi = @import("zlstack_abi");
const stats = @import("stats.zig");

const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;
const SendRequest = socket_traits.SendRequest;
pub const Error = zabi.Error;
pub const EventType = zabi.EventType;

// Re-export stats types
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

// C ABI direct in-process bindings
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
    if (rc < 0) {
        const err_code: zabi.Error = @enumFromInt(@as(i32, @intCast(rc)));
        return switch (err_code) {
            .WOULD_BLOCK => error.WouldBlock,
            .BAD_FD => error.BadFd,
            .CLOSED => error.Closed,
            .NO_MEMORY => error.NoMemory,
            else => error.SendFailed,
        };
    }
    return @intCast(rc);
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
    if (rc < 0) {
        const err_code: zabi.Error = @enumFromInt(@as(i32, @intCast(rc)));
        return switch (err_code) {
            .WOULD_BLOCK => error.WouldBlock,
            .BAD_FD => error.BadFd,
            .CLOSED => error.Closed,
            else => error.RecvFailed,
        };
    }
    return @intCast(rc);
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

// UDP stubs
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

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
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
