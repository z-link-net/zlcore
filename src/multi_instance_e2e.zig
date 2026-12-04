// 双 daemon 端到端探针：由 scripts/multi_instance_e2e.sh 设置环境变量后运行。
// 每个实例使用完全独立的 ZlstackContext 子上下文，验证 init/listen/accept/send/recv/destroy
// 互不影响。环境缺失时作为普通测试跳过。

const std = @import("std");
const shm = @import("backends/zlstack/shm.zig");
const ipc = @import("backends/zlstack/ipc.zig");
const runtime = @import("backends/zlstack/runtime.zig");
const worker_epoll = @import("backends/zlstack/worker_epoll.zig");
const conn = @import("backends/zlstack/conn.zig");
const close_queue = @import("backends/zlstack/close_queue.zig");
const pending_rx = @import("backends/zlstack/pending_rx.zig");
const udp = @import("backends/zlstack/udp.zig");
const socket = @import("backends/zlstack/socket.zig");
const context = @import("backends/zlstack/context.zig");

const ZlstackContext = context.ZlstackContext;

const Instance = struct {
    ctx: ZlstackContext,
    shm_ctx: *shm.ShmContext,
    ipc_ctx: *ipc.IpcContext,
    rt_ctx: *runtime.RuntimeContext,
    worker_ctx: *worker_epoll.WorkerContext,
    conn_ctx: *conn.ConnTableContext,
    close_ctx: *close_queue.CloseQueueContext,
    pending_ctx: *pending_rx.PendingRxContext,
    udp_ctx: *udp.UdpTableContext,

    fn create(allocator: std.mem.Allocator, socket_path: []const u8) !Instance {
        const shm_ctx = try allocator.create(shm.ShmContext);
        const ipc_ctx = try allocator.create(ipc.IpcContext);
        const rt_ctx = try allocator.create(runtime.RuntimeContext);
        const worker_ctx = try allocator.create(worker_epoll.WorkerContext);
        const conn_ctx = try allocator.create(conn.ConnTableContext);
        const close_ctx = try allocator.create(close_queue.CloseQueueContext);
        const pending_ctx = try allocator.create(pending_rx.PendingRxContext);
        const udp_ctx = try allocator.create(udp.UdpTableContext);
        shm_ctx.* = .{};
        ipc_ctx.* = .{};
        rt_ctx.* = .{};
        worker_ctx.* = .{ .ipc_ctx = ipc_ctx, .runtime_ctx = rt_ctx };
        conn_ctx.* = .{ .ipc_ctx = ipc_ctx, .shm_ctx = shm_ctx, .runtime_ctx = rt_ctx, .worker_ctx = worker_ctx };
        close_ctx.* = .{ .shm_ctx = shm_ctx, .ipc_ctx = ipc_ctx };
        pending_ctx.* = .{ .shm_ctx = shm_ctx, .conn_ctx = conn_ctx };
        udp_ctx.* = .{ .shm_ctx = shm_ctx, .ipc_ctx = ipc_ctx, .runtime_ctx = rt_ctx, .conn_ctx = conn_ctx };
        return .{
            .ctx = .{
                .shm_ctx = shm_ctx,
                .ipc_ctx = ipc_ctx,
                .runtime_ctx = rt_ctx,
                .worker_ctx = worker_ctx,
                .conn_ctx = conn_ctx,
                .close_queue_ctx = close_ctx,
                .pending_rx_ctx = pending_ctx,
                .socket_path = socket_path,
            },
            .shm_ctx = shm_ctx,
            .ipc_ctx = ipc_ctx,
            .rt_ctx = rt_ctx,
            .worker_ctx = worker_ctx,
            .conn_ctx = conn_ctx,
            .close_ctx = close_ctx,
            .pending_ctx = pending_ctx,
            .udp_ctx = udp_ctx,
        };
    }

    fn destroy(self: *Instance) void {
        socket.ipc_client.destroyQuiescedRuntimeInWithUdp(&self.ctx, self.udp_ctx, true);
    }

    fn free(self: *Instance, allocator: std.mem.Allocator) void {
        allocator.destroy(self.shm_ctx);
        allocator.destroy(self.ipc_ctx);
        allocator.destroy(self.rt_ctx);
        allocator.destroy(self.worker_ctx);
        allocator.destroy(self.conn_ctx);
        allocator.destroy(self.close_ctx);
        allocator.destroy(self.pending_ctx);
        allocator.destroy(self.udp_ctx);
    }
};

fn envOrSkip(name: [:0]const u8) ![:0]const u8 {
    const raw = std.c.getenv(name) orelse return error.SkipZigTest;
    return raw[0..std.mem.len(raw) :0];
}

fn acceptOne(inst: *Instance, listener_id: u64) !u64 {
    var out: [8]u64 = undefined;
    for (0..150) |_| {
        const n = try socket.acceptBatchLocalWithContext(&inst.ctx, listener_id, out.len, &out);
        if (n > 0) return out[0];
        _ = socket.waitOnWithContext(&inst.ctx, 0, 100) catch 0;
    }
    return error.AcceptTimeout;
}

fn sendOne(inst: *Instance, conn_id: u64, byte: u8) !void {
    const payload = [1]u8{byte};
    for (0..250) |_| {
        const n = socket.sendWithContext(&inst.ctx, conn_id, &payload) catch |err| switch (err) {
            error.WouldBlock => {
                _ = socket.waitOnWithContext(&inst.ctx, 0, 20) catch 0;
                continue;
            },
            else => return err,
        };
        if (n == 1) {
            socket.flushPendingTxNotify();
            return;
        }
    }
    return error.SendTimeout;
}

fn recvOne(inst: *Instance, conn_id: u64) !u8 {
    var out: [1]u8 = undefined;
    for (0..100_000) |i| {
        if (i < 5) std.log.info("probe: before waitOn i={}", .{i});
        const woken = socket.waitOnWithContext(&inst.ctx, 0, 20) catch 0;
        if (i < 5) std.log.info("probe: after waitOn i={} woken={}", .{ i, woken });
        const n = socket.recvWithContext(&inst.ctx, conn_id, &out) catch |err| switch (err) {
            error.WouldBlock => {
                _ = socket.waitOnWithContext(&inst.ctx, 0, 20) catch 0;
                continue;
            },
            else => return err,
        };
        if (i < 5) std.log.info("probe: recv try={} woken={} n={}", .{ i, woken, n });
        if (n == 1) return out[0];
    }
    return error.RecvTimeout;
}

fn runProbe() !void {
    const path_a = try envOrSkip("ZLSTACK_E2E_IPC_A");
    const path_b = try envOrSkip("ZLSTACK_E2E_IPC_B");
    const ready_path = try envOrSkip("ZLSTACK_E2E_READY");
    const port_a = try std.fmt.parseInt(u16, try envOrSkip("ZLSTACK_E2E_PORT_A"), 10);
    const port_b = try std.fmt.parseInt(u16, try envOrSkip("ZLSTACK_E2E_PORT_B"), 10);

    const allocator = std.heap.c_allocator;
    var a = try Instance.create(allocator, path_a);
    var b = try Instance.create(allocator, path_b);

    try socket.initRuntimeWithContext(&a.ctx);
    try socket.initRuntimeWithContext(&b.ctx);
    std.log.info("probe: both contexts initialized\n", .{});
    const listener_a = try socket.listenWithContext(&a.ctx, port_a);
    std.log.info("probe: listener A={}\n", .{listener_a});
    const listener_b = try socket.listenWithContext(&b.ctx, port_b);
    std.log.info("probe: listener B={}\n", .{listener_b});

    // 通知外部 peer 可以连接；probe 已进入 listen 状态。
    const ready_fd = std.os.linux.create(ready_path.ptr, 0o644);
    if (std.os.linux.errno(ready_fd) != .SUCCESS) return error.ReadyFileFailed;
    _ = std.os.linux.close(@intCast(ready_fd));
    std.log.info("probe: ready file written\n", .{});

    const conn_a = try acceptOne(&a, listener_a);
    std.log.info("probe: accepted A conn={}\n", .{conn_a});
    const conn_b = try acceptOne(&b, listener_b);
    std.log.info("probe: accepted B conn={}\n", .{conn_b});

    const metrics_a = context.snapshotMetrics(&a.ctx);
    std.log.info("probe: metrics A conns={} pending={} shm_used={}/{}\n", .{ metrics_a.conn_count, metrics_a.pending_rx, metrics_a.shm_used_buffers, metrics_a.shm_total_buffers });
    try std.testing.expect(metrics_a.ready);
    try std.testing.expect(metrics_a.conn_count >= 1);
    try std.testing.expect(metrics_a.shm_total_buffers > 0);

    const contexts = [_]*const ZlstackContext{ &a.ctx, &b.ctx };
    const agg = context.aggregateMetrics(&contexts);
    std.log.info("probe: aggregate instances={} ready={} conns={} used={}\n", .{ agg.instances, agg.ready_instances, agg.conn_count, agg.shm_used_buffers });
    try std.testing.expectEqual(@as(usize, 2), agg.instances);
    try std.testing.expect(agg.conn_count >= 2);

    const ops = blk: {
        const raw = std.c.getenv("ZLSTACK_E2E_OPS") orelse break :blk @as(usize, 1);
        break :blk std.fmt.parseInt(usize, std.mem.span(raw), 10) catch 1;
    };
    const pipeline = std.c.getenv("ZLSTACK_E2E_PIPELINE") != null;
    var ts_start: std.os.linux.timespec = undefined;
    var ts_end: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_start);
    if (pipeline) {
        for (0..ops) |_| {
            try sendOne(&a, conn_a, 'A');
            try sendOne(&b, conn_b, 'B');
        }
        for (0..ops) |_| {
            try std.testing.expectEqual(@as(u8, 'A'), try recvOne(&a, conn_a));
            try std.testing.expectEqual(@as(u8, 'B'), try recvOne(&b, conn_b));
        }
    } else {
        for (0..ops) |_| {
            try sendOne(&a, conn_a, 'A');
            try std.testing.expectEqual(@as(u8, 'A'), try recvOne(&a, conn_a));
            try sendOne(&b, conn_b, 'B');
            try std.testing.expectEqual(@as(u8, 'B'), try recvOne(&b, conn_b));
        }
    }
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_end);
    const elapsed_ns = (@as(u64, @intCast(ts_end.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_end.nsec))) - (@as(u64, @intCast(ts_start.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_start.nsec)));
    const round_trips = ops * 2;
    const avg_ns = if (round_trips > 0) elapsed_ns / round_trips else 0;
    const ops_per_sec = if (elapsed_ns > 0) (@as(u64, @intCast(round_trips)) * 1_000_000_000) / elapsed_ns else 0;
    std.log.info("probe: perf ops={} round_trips={} elapsed_ns={} avg_rtt_ns={} round_trips_per_sec={}\n", .{ ops, round_trips, elapsed_ns, avg_ns, ops_per_sec });

    a.destroy();
    std.log.info("probe: destroyed A\n", .{});
    b.destroy();
    std.log.info("probe: destroyed B\n", .{});
    a.free(allocator);
    b.free(allocator);
}

test "multi-instance e2e: two daemons stay isolated" {
    return runProbe();
}

pub fn main() void {
    runProbe() catch |err| {
        std.log.err("multi-instance probe failed: {any}", .{err});
        std.process.exit(1);
    };
}
