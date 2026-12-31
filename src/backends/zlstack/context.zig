//! zlstack 后端上下文装配与默认实例。
const std = @import("std");
const zabi = @import("zlstack_abi");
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
    /// D1.5/D1.6 Shard-Direct 独立 region 视图（未协商/attach 成功时为 -1/null）。
    shard_direct_fd: i32 = -1,
    shard_direct_mapping: ?[]align(4096) u8 = null,
    shard_direct_header: ?*zabi.shard_direct_shm.ShardDirectRegionHeader = null,
    shard_direct_layout: ?zabi.shard_direct_shm.Layout = null,

    pub inline fn isReady(self: *const ZlstackContext) bool {
        return self.runtime_ctx.isReady();
    }

    pub fn releaseShardDirect(self: *ZlstackContext) void {
        if (self.shard_direct_mapping) |mapping| {
            std.posix.munmap(mapping);
            self.shard_direct_mapping = null;
        }
        if (self.shard_direct_fd >= 0) {
            _ = std.os.linux.close(self.shard_direct_fd);
            self.shard_direct_fd = -1;
        }
        self.shard_direct_header = null;
        self.shard_direct_layout = null;
        self.shm_ctx.shard_direct_region = null;
        self.shm_ctx.shard_direct_header = null;
        self.shm_ctx.shard_direct_layout = null;
    }

    /// 仅释放 SHM/IPC 的底层资源。完整生命周期（drain、关闭连接、worker
    /// epoll）仍由 ipc_client 的 teardown 入口负责。
    pub fn releaseState(self: *ZlstackContext, release_mappings: bool) void {
        self.releaseShardDirect();
        self.ipc_ctx.deinit();
        self.shm_ctx.deinit(release_mappings);
    }
};

pub var default_zlstack_context: ZlstackContext = .{};

/// 单实例快照：只读取 Context 已有的状态/计数，不在热路径新增计数器。
pub const ContextMetrics = struct {
    ready: bool,
    session_lost: bool,
    in_flight: bool,
    worker_count: u32,
    queue_count: u32,
    ipc_connections: usize,
    pending_rx: usize,
    conn_count: usize,
    shm_total_buffers: u32,
    shm_free_buffers: u32,
    shm_used_buffers: u32,
    shm_usage_ratio: f32,
    watermark: shm.WatermarkLevel,
    accept_rr: u32,
    dns_config_supported: bool,
    udp_auto_supported: bool,
    peer_passthrough_supported: bool,
};

pub fn snapshotMetrics(zlctx: *const ZlstackContext) ContextMetrics {
    const pool = zlctx.shm_ctx.getStats();
    return .{
        .ready = zlctx.runtime_ctx.isReady(),
        .session_lost = zlctx.runtime_ctx.isSessionLost(),
        .in_flight = zlctx.ipc_ctx.in_flight_slot.load(.acquire) != 0,
        .worker_count = @intCast(zlctx.runtime_ctx.worker_count),
        .queue_count = @intCast(zlctx.runtime_ctx.queue_count),
        .ipc_connections = zlctx.ipc_ctx.ipc_connection_count,
        .pending_rx = zlctx.pending_rx_ctx.pending_rx_count.load(.acquire),
        .conn_count = conn.countIn(zlctx.conn_ctx),
        .shm_total_buffers = pool.total_buffers,
        .shm_free_buffers = pool.free_buffers,
        .shm_used_buffers = pool.used_buffers,
        .shm_usage_ratio = pool.usage_ratio,
        .watermark = pool.watermark,
        .accept_rr = zlctx.ipc_ctx.accept_conn_rr.load(.monotonic),
        .dns_config_supported = zlctx.ipc_ctx.dns_config_supported.load(.acquire),
        .udp_auto_supported = zlctx.ipc_ctx.udp_auto_supported.load(.acquire),
        .peer_passthrough_supported = zlctx.ipc_ctx.peer_passthrough_supported.load(.acquire),
    };
}

/// 采集侧聚合：把多个实例的快照相加/取最大，不改变热路径计数方式。
pub const AggregateMetrics = struct {
    instances: usize = 0,
    ready_instances: usize = 0,
    session_lost_instances: usize = 0,
    in_flight_instances: usize = 0,
    worker_count: u64 = 0,
    queue_count: u64 = 0,
    ipc_connections: u64 = 0,
    pending_rx: u64 = 0,
    conn_count: u64 = 0,
    shm_total_buffers: u64 = 0,
    shm_free_buffers: u64 = 0,
    shm_used_buffers: u64 = 0,
    max_usage_ratio: f32 = 0.0,
    critical_instances: usize = 0,
};

pub fn aggregateMetrics(contexts: []const *const ZlstackContext) AggregateMetrics {
    var agg = AggregateMetrics{};
    agg.instances = contexts.len;
    for (contexts) |zlctx| {
        const m = snapshotMetrics(zlctx);
        if (m.ready) agg.ready_instances += 1;
        if (m.session_lost) agg.session_lost_instances += 1;
        if (m.in_flight) agg.in_flight_instances += 1;
        agg.worker_count += m.worker_count;
        agg.queue_count += m.queue_count;
        agg.ipc_connections += @intCast(m.ipc_connections);
        agg.pending_rx += m.pending_rx;
        agg.conn_count += m.conn_count;
        agg.shm_total_buffers += m.shm_total_buffers;
        agg.shm_free_buffers += m.shm_free_buffers;
        agg.shm_used_buffers += m.shm_used_buffers;
        if (m.shm_usage_ratio > agg.max_usage_ratio) agg.max_usage_ratio = m.shm_usage_ratio;
        if (m.watermark == .critical) agg.critical_instances += 1;
    }
    return agg;
}

test "context: default aggregate references the process singletons" {
    try std.testing.expect(default_zlstack_context.shm_ctx == &shm.default_context);
    try std.testing.expect(default_zlstack_context.ipc_ctx == &ipc.default_ipc);
    try std.testing.expect(default_zlstack_context.runtime_ctx == &runtime.default_runtime);
    try std.testing.expect(default_zlstack_context.worker_ctx == &worker_epoll.default_worker_context);
    try std.testing.expect(default_zlstack_context.conn_ctx == &conn.default_conn_table);
    try std.testing.expect(default_zlstack_context.close_queue_ctx == &close_queue.default_close_queue);
    try std.testing.expect(default_zlstack_context.pending_rx_ctx == &pending_rx.default_pending_rx);
}

test "context: metrics snapshot aggregates per-instance gauges" {
    var rt_a: runtime.RuntimeContext = .{};
    var rt_b: runtime.RuntimeContext = .{};
    var pr_a: pending_rx.PendingRxContext = .{};
    var pr_b: pending_rx.PendingRxContext = .{};
    var a = ZlstackContext{ .runtime_ctx = &rt_a, .pending_rx_ctx = &pr_a };
    var b = ZlstackContext{ .runtime_ctx = &rt_b, .pending_rx_ctx = &pr_b };
    a.runtime_ctx.worker_count = 2;
    b.runtime_ctx.worker_count = 3;
    a.runtime_ctx.queue_count = 1;
    b.runtime_ctx.queue_count = 2;
    a.pending_rx_ctx.pending_rx_count.store(4, .release);
    b.pending_rx_ctx.pending_rx_count.store(5, .release);

    const ma = snapshotMetrics(&a);
    try std.testing.expectEqual(@as(u32, 2), ma.worker_count);
    try std.testing.expectEqual(@as(usize, 4), ma.pending_rx);

    const contexts = [_]*const ZlstackContext{ &a, &b };
    const agg = aggregateMetrics(&contexts);
    try std.testing.expectEqual(@as(usize, 2), agg.instances);
    try std.testing.expectEqual(@as(u64, 5), agg.worker_count);
    try std.testing.expectEqual(@as(u64, 3), agg.queue_count);
    try std.testing.expectEqual(@as(u64, 9), agg.pending_rx);
}
