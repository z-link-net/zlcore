const std = @import("std");
const shm = @import("shm.zig");
const ipc = @import("ipc.zig");
const runtime = @import("runtime.zig");
const worker_epoll = @import("worker_epoll.zig");
const conn = @import("conn.zig");
const close_queue = @import("close_queue.zig");
const pending_rx = @import("pending_rx.zig");

/// 聚合句柄：把一次 zlstack 会话所需的 SHM / IPC / runtime / worker 状态
/// 绑在一起传递。字段指向具体实例，默认值指向进程级单例，因此现有调用方
/// 可以先零改动迁移；需要多实例时把字段换成各自实例的指针即可。
pub const ZlstackContext = struct {
    shm_ctx: *shm.ShmContext = &shm.default_context,
    ipc_ctx: *ipc.IpcContext = &ipc.default_ipc,
    runtime_ctx: *runtime.RuntimeContext = &runtime.default_runtime,
    worker_ctx: *worker_epoll.WorkerContext = &worker_epoll.default_worker_context,
    conn_ctx: *conn.ConnTableContext = &conn.default_conn_table,
    close_queue_ctx: *close_queue.CloseQueueContext = &close_queue.default_close_queue,
    pending_rx_ctx: *pending_rx.PendingRxContext = &pending_rx.default_pending_rx,
    /// 该实例连接的 daemon UDS 路径；null 表示沿用 ZLSTACK_IPC_PATH/默认路径。
    socket_path: ?[]const u8 = null,

    pub inline fn isReady(self: *const ZlstackContext) bool {
        return self.runtime_ctx.isReady();
    }

    /// 仅释放 SHM/IPC 的底层资源。完整生命周期（drain、关闭连接、worker
    /// epoll）仍由 ipc_client 的 teardown 入口负责。
    pub fn releaseState(self: *ZlstackContext, release_mappings: bool) void {
        self.ipc_ctx.deinit();
        self.shm_ctx.deinit(release_mappings);
    }
};

pub var default_zlstack_context: ZlstackContext = .{};

test "context: default aggregate references the process singletons" {
    try std.testing.expect(default_zlstack_context.shm_ctx == &shm.default_context);
    try std.testing.expect(default_zlstack_context.ipc_ctx == &ipc.default_ipc);
    try std.testing.expect(default_zlstack_context.runtime_ctx == &runtime.default_runtime);
    try std.testing.expect(default_zlstack_context.worker_ctx == &worker_epoll.default_worker_context);
    try std.testing.expect(default_zlstack_context.conn_ctx == &conn.default_conn_table);
    try std.testing.expect(default_zlstack_context.close_queue_ctx == &close_queue.default_close_queue);
    try std.testing.expect(default_zlstack_context.pending_rx_ctx == &pending_rx.default_pending_rx);
}
