//! In-process stack hooks for the zlstack backend.
//!
//! The default implementation is IPC-only: no in-process runtime is present, so
//! readiness is false and the poll path stays on the UDS control plane. An
//! embedder that links the daemon/SDK library can install the C hooks exported
//! by `zlstack/src/abi/zlcore_hooks.zig` (or the SDK) before initializing.
//!
//! This indirection is the stable provider seam: applications link zlcore only,
//! and the in-process stack is an optional provider instead of a hard link
//! dependency on libzlstack.

const std = @import("std");
const zabi = @import("zlstack_abi");

pub const C_SocketEvent = extern struct {
    typ: zabi.EventType,
    conn_id: u64,
    listener_id: u64,
    data_ptr: ?*const u8,
    data_len: u64,
};

pub const Hooks = struct {
    runtime_ready: *const fn () callconv(.c) bool = notReady,
    drive_once: *const fn () callconv(.c) usize = zero,
    reap_on: *const fn (worker_id: u16) callconv(.c) C_SocketEvent = emptyEvent,
    reap_on_batch: *const fn (worker_id: u16, out: [*]C_SocketEvent, out_len: usize) callconv(.c) usize = zeroBatch,
    ipc_close_conn: *const fn (conn_id: u64) callconv(.c) void = noopClose,
};

fn notReady() callconv(.c) bool {
    return false;
}

fn zero() callconv(.c) usize {
    return 0;
}

fn zeroBatch(_: u16, _: [*]C_SocketEvent, _: usize) callconv(.c) usize {
    return 0;
}

fn emptyEvent(_: u16) callconv(.c) C_SocketEvent {
    return .{ .typ = .recv_ready, .conn_id = 0, .listener_id = 0, .data_ptr = null, .data_len = 0 };
}

fn noopClose(_: u64) callconv(.c) void {}

var hooks: Hooks = .{};

/// Install the in-process provider. Call once during startup, before any poll.
pub fn install(new_hooks: Hooks) void {
    hooks = new_hooks;
}

/// Restore the IPC-only defaults (tests and teardown).
pub fn reset() void {
    hooks = .{};
}

pub fn runtimeReady() bool {
    return hooks.runtime_ready();
}

pub fn reapOn(worker_id: u16) C_SocketEvent {
    return hooks.reap_on(worker_id);
}

pub fn reapOnBatch(worker_id: u16, out: [*]C_SocketEvent, out_len: usize) usize {
    return hooks.reap_on_batch(worker_id, out, out_len);
}

pub fn driveOnce() usize {
    return hooks.drive_once();
}

pub fn ipcCloseConn(conn_id: u64) void {
    hooks.ipc_close_conn(conn_id);
}
