const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const ipc = @import("ipc.zig");
const stats = @import("stats.zig");
const pending_rx = @import("pending_rx.zig");
const shm = @import("shm.zig");

const CloseConnReq = zabi.ipc.CloseConnReq;
const CloseBatchReq = zabi.ipc.CloseBatchReq;

/// 显式延迟断连队列上下文（支持多实例隔离与可重入测试）。
pub const CloseQueueContext = struct {
    pending_closes_mutex: Mutex = .{},
    pending_closes: std.ArrayList(u64) = std.ArrayList(u64).empty,
    pending_close_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    pub fn flush(self: *CloseQueueContext) void {
        if (self.pending_close_count.load(.acquire) == 0) return;

        self.pending_closes_mutex.lock();
        defer self.pending_closes_mutex.unlock();
        if (self.pending_closes.items.len == 0) {
            self.pending_close_count.store(0, .release);
            return;
        }

        var i: usize = 0;

        // P0-PERF: 优先尝试通过 AppControlShm close_entries 无锁批量投递断连请求
        if (shm.default_context.control_shm) |ctrl_shm| {
            var close_entries: [128]zabi.AppCloseEntry = undefined;
            while (i < self.pending_closes.items.len) {
                const remaining = self.pending_closes.items.len - i;
                const batch_size = @min(remaining, close_entries.len);
                for (0..batch_size) |k| {
                    close_entries[k] = .{
                        .conn_id = self.pending_closes.items[i + k],
                        .shard_id = 0,
                        .flags = 0,
                        .pad = [_]u8{0} ** 20,
                    };
                }
                const pushed = ctrl_shm.pushCloseBatch(close_entries[0..batch_size]);
                if (pushed == 0) break;
                i += pushed;
                _ = stats.g_ipc_close_calls.fetchAdd(pushed, .monotonic);
                if (pushed < batch_size) break;
            }
        } else if (shm.default_context.close_ring != null) {
            const pushed = shm.poolClosePushBatch(self.pending_closes.items);
            if (pushed > 0) {
                i += pushed;
                _ = stats.g_ipc_close_calls.fetchAdd(pushed, .monotonic);
            }
        }

        const conn_count = if (ipc.default_ipc.ipc_connection_count > 0) ipc.default_ipc.ipc_connection_count else 1;
        var conn_idx: usize = 0;
        var blocked_count: usize = 0;
        while (i < self.pending_closes.items.len) {
            // P0-PERF 2026-09-08: 批量断连。每次从队列取出至多 CLOSE_BATCH_MAX
            // 个 conn_id，组装单条 CloseBatchReq 单次 sendIpcRecord，替代 FIN 洪峰
            // 下逐连接 close_conn 的 N 次 sendmsg + N 次 UDS 往返（UDS 拥塞根因）。
            // close_conn=5 单发接口仍保留，供旧版/非批处理客户端向后兼容。
            const target_idx = conn_idx % conn_count;
            const target_fd = if (ipc.default_ipc.ipc_connections[target_idx].uds_fd >= 0) ipc.default_ipc.ipc_connections[target_idx].uds_fd else ipc.default_ipc.uds_fd;
            const remaining = self.pending_closes.items.len - i;
            const batch_size: usize = @min(remaining, zabi.ipc.CLOSE_BATCH_MAX);
            var batch = CloseBatchReq{
                .count = @intCast(batch_size),
                .reserved = 0,
                .conn_ids = [_]u64{0} ** zabi.ipc.CLOSE_BATCH_MAX,
            };
            for (0..batch_size) |k| {
                batch.conn_ids[k] = self.pending_closes.items[i + k];
            }
            if (ipc.sendIpcRecord(target_fd, .close_conn_batch, std.mem.asBytes(&batch))) {
                i += batch_size;
                blocked_count = 0;
                conn_idx +%= 1;
                _ = stats.g_ipc_close_calls.fetchAdd(1, .monotonic);
            } else |err| {
                if (err == error.WouldBlock) {
                    blocked_count += 1;
                    conn_idx +%= 1;
                    if (blocked_count >= conn_count) {
                        // 所有 UDS fd 均满，保留当前未发送的批次（不推进 i），待下轮 flush 重试
                        break;
                    }
                    // 尝试下一个 UDS fd 发送同一批次
                } else {
                    // 永久性错误（如 BrokenPipe）：丢弃此批次避免死循环
                    i += batch_size;
                    conn_idx +%= 1;
                }
            }
        }
        if (i > 0) {
            const remaining = self.pending_closes.items.len - i;
            if (remaining > 0) {
                // P1-6: 源区间 items[i..] 与目标区间 items[0..remaining] 在 i < remaining 时重叠。
                // std.mem.copyForwards 从低地址向高地址逐元素拷贝，当 src > dest 时是安全的
                // （写入位置始终落后于读取位置，不会覆盖未读数据）。
                // 不使用 @memcpy 因为它要求源和目标不重叠。
                std.mem.copyForwards(u64, self.pending_closes.items[0..remaining], self.pending_closes.items[i..self.pending_closes.items.len]);
            }
            self.pending_closes.items.len = remaining;
            self.pending_close_count.store(remaining, .release);
        }
    }

    pub fn enqueue(self: *CloseQueueContext, conn_id: u64) void {
        self.pending_closes_mutex.lock();
        const appended = blk: {
            self.pending_closes.append(std.heap.c_allocator, conn_id) catch break :blk false;
            // Publish the count before releasing the same lock used by the
            // consumer. Otherwise a concurrent flush can drain the item and reset
            // the count before this producer increments it, leaving a phantom.
            _ = self.pending_close_count.fetchAdd(1, .release);
            break :blk true;
        };
        self.pending_closes_mutex.unlock();

        if (!appended) {
            // 队列 OOM：绝不能静默丢弃 close，否则 daemon 侧连接/fd 永久泄漏。
            // 退化到单条 UDS close_conn（慢路径，但保证最终一致）。
            const req = CloseConnReq{ .conn_id = conn_id };
            ipc.sendIpcRecord(ipc.default_ipc.uds_fd, .close_conn, std.mem.asBytes(&req)) catch {
                // UDS 也不可用（daemon 失联）：只能计数，等待 daemon 重启后的
                // 全量清理。此处不增加 pending_close_count，保持"计数 == 队列长度"
                // 的不变式，避免 hasControlPlaneWork() 永久假阳性空转。
                _ = stats.g_ipc_close_lost.fetchAdd(1, .monotonic);
            };
            return;
        }
    }
};

pub var default_close_queue: CloseQueueContext = .{};

pub fn flushPendingCloses() void {
    default_close_queue.flush();
}

pub fn enqueuePendingClose(conn_id: u64) void {
    default_close_queue.enqueue(conn_id);
}

test "close_queue: concurrent producers publish queue and count together" {
    const Runner = struct {
        done: std.atomic.Value(bool) = .init(false),
        failures: std.atomic.Value(usize) = .init(0),

        fn produce(self: *@This()) void {
            for (0..10000) |i| enqueuePendingClose(@intCast(i + 1));
            self.done.store(true, .release);
        }

        fn observe(self: *@This()) void {
            while (!self.done.load(.acquire)) {
                default_close_queue.pending_closes_mutex.lock();
                if (default_close_queue.pending_close_count.load(.acquire) != default_close_queue.pending_closes.items.len)
                    _ = self.failures.fetchAdd(1, .monotonic);
                default_close_queue.pending_closes_mutex.unlock();
            }
        }
    };
    default_close_queue.pending_closes_mutex.lock();
    const saved_len = default_close_queue.pending_closes.items.len;
    const saved_count = default_close_queue.pending_close_count.load(.acquire);
    default_close_queue.pending_closes_mutex.unlock();
    try std.testing.expectEqual(saved_len, saved_count);
    var runner: Runner = .{};
    const observer = try std.Thread.spawn(.{}, Runner.observe, .{&runner});
    runner.produce();
    observer.join();
    default_close_queue.pending_closes_mutex.lock();
    const final_len = default_close_queue.pending_closes.items.len;
    const final_count = default_close_queue.pending_close_count.load(.acquire);
    default_close_queue.pending_closes.items.len = saved_len;
    default_close_queue.pending_close_count.store(saved_count, .release);
    default_close_queue.pending_closes_mutex.unlock();
    try std.testing.expectEqual(@as(usize, 0), runner.failures.load(.acquire));
    try std.testing.expectEqual(saved_len + 10000, final_len);
    try std.testing.expectEqual(final_len, final_count);
}

test "close_queue: enqueuePendingClose keeps count and queue length in sync" { // 该测试只验证不变式（计数 == 队列长度），不触发 OOM 分支。
    flushPendingCloses();
    const before = default_close_queue.pending_closes.items.len;
    enqueuePendingClose(0xDEAD_BEEF);
    try std.testing.expectEqual(before + 1, default_close_queue.pending_closes.items.len);
    try std.testing.expectEqual(before + 1, default_close_queue.pending_close_count.load(.acquire));

    // 清理本次测试入队的条目，避免污染同进程内其他测试（flush 会尝试走 UDS，
    // 在单测环境不可用，这里直接回滚队列与计数）。
    default_close_queue.pending_closes_mutex.lock();
    default_close_queue.pending_closes.items.len = before;
    default_close_queue.pending_closes_mutex.unlock();
    default_close_queue.pending_close_count.store(before, .release);
}

// ==== P1-4 盲区确定性单测（2026-10-27 第二轮评估）====

test "close_queue: flushPendingCloses drains the queue and clears count when every transport is dead" {
    const testing = std.testing;
    const saved_uds = ipc.default_ipc.uds_fd;
    const saved_conns = ipc.default_ipc.ipc_connections;
    const saved_ctrl = shm.default_context.control_shm;
    const saved_ring = shm.default_context.close_ring;
    const saved_conn_count = ipc.default_ipc.ipc_connection_count;
    // 全通道不可用：无 control shm、无旧 close ring、UDS fd 已死（EBADF=永久错误分支）。
    ipc.default_ipc.uds_fd = -1;
    ipc.default_ipc.ipc_connections = [_]ipc.IpcConnection{.{}} ** ipc.MAX_IPC_CONNECTIONS;
    ipc.default_ipc.ipc_connection_count = 0;
    shm.default_context.control_shm = null;
    shm.default_context.close_ring = null;
    defer {
        ipc.default_ipc.uds_fd = saved_uds;
        ipc.default_ipc.ipc_connections = saved_conns;
        ipc.default_ipc.ipc_connection_count = saved_conn_count;
        shm.default_context.control_shm = saved_ctrl;
        shm.default_context.close_ring = saved_ring;
    }

    flushPendingCloses(); // 清掉历史残留，建立干净基线
    const before = default_close_queue.pending_close_count.load(.acquire);
    try testing.expectEqual(@as(usize, 0), before);

    enqueuePendingClose(95001);
    enqueuePendingClose(95002);
    try testing.expectEqual(@as(usize, 2), default_close_queue.pending_close_count.load(.acquire));
    try testing.expectEqual(@as(usize, 2), default_close_queue.pending_closes.items.len);

    flushPendingCloses();
    // 永久性错误批次被丢弃推进（防死循环设计），队列与计数必须双双归零，
    // 维持「计数 == 队列长度」不变式，避免 hasControlPlaneWork 永久假阳性。
    try testing.expectEqual(@as(usize, 0), default_close_queue.pending_close_count.load(.acquire));
    try testing.expectEqual(@as(usize, 0), default_close_queue.pending_closes.items.len);
}

test "close_queue: independent CloseQueueContext instances isolate state" {
    var ctx_a: CloseQueueContext = .{};
    defer ctx_a.pending_closes.deinit(std.heap.c_allocator);
    const ctx_b: CloseQueueContext = .{};

    ctx_a.enqueue(12345);
    try std.testing.expectEqual(@as(usize, 1), ctx_a.pending_close_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), ctx_b.pending_close_count.load(.acquire));
}
