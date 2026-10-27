const std = @import("std");
const zabi = @import("zlstack_abi");

pub const C_SocketEvent = extern struct {
    typ: zabi.EventType,
    conn_id: u64,
    listener_id: u64,
    data_ptr: ?*const u8,
    data_len: u64,
};

pub extern fn zlstack_reap_on(worker_id: u16) C_SocketEvent;
pub extern fn zlstack_reap_on_batch(worker_id: u16, out: [*]C_SocketEvent, out_len: usize) usize;
pub extern fn zlstack_drive_once() usize;
pub extern fn __zlstack_runtime_ready() bool;

pub extern fn zlstack_ipc_close_conn(conn_id: u64) void;
