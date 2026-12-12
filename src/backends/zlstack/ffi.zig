//! zlstack 后端的进程内协议栈钩子。
//!
//! 默认实现仅走 IPC：没有进程内运行时，因此就绪状态为 false，
//! 轮询路径保持在 UDS 控制面。
//! 链接 daemon/SDK 库的嵌入方可在初始化前安装
//! `zlstack/src/abi/zlcore_hooks.zig`（或 SDK）导出的 C 钩子。
//!
//! 这层间接是稳定的 provider 接缝：应用只链接 zlcore，
//! 进程内协议栈作为可选 provider 注入，
//! 而不是对 libzlstack 的硬链接依赖。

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

/// 安装进程内 provider。启动期间、任何轮询之前调用一次。
pub fn install(new_hooks: Hooks) void {
    hooks = new_hooks;
}

/// 恢复仅 IPC 的默认值（测试与拆除）。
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
