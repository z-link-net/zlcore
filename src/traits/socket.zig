const std = @import("std");

pub const SocketEventType = enum(u8) {
    accept_ready,
    connected,
    recv_ready,
    send_ready,
    closed,
    err,
};

pub const SocketEvent = struct {
    typ: SocketEventType,
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
};

pub const WorkerConfig = struct {
    worker_id: u16,
    numa_node: u32,
    cpu_id: u32,
};

pub const SendRequest = struct {
    conn_id: u64,
    buf: []const u8,
};

/// 编译期接口校验，确保实现类符合 SocketApi 规范
pub fn isSocketApi(comptime T: type) bool {
    return @hasDecl(T, "registerWorker") and
           @hasDecl(T, "unregisterWorker") and
           @hasDecl(T, "listen") and
           @hasDecl(T, "accept") and
           @hasDecl(T, "connect") and
           @hasDecl(T, "send") and
           @hasDecl(T, "recv") and
           @hasDecl(T, "close") and
           @hasDecl(T, "waitOn") and
           @hasDecl(T, "reapOn") and
           @hasDecl(T, "sendBatchMulti");
}
