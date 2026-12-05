// 通用全局共享状态，包含连接数、请求量、字节数等运行时计数器
// 所有频繁访问的字段均按缓存行对齐（CACHE_LINE_SIZE），避免多核伪共享（False Sharing）导致的性能退化
const std = @import("std");
const ca = @import("cache_align.zig");

// 通用泛化全局状态管理器，通过 WorkerType 泛型支持不同类型的 Worker 引用
pub fn GenericGlobalState(comptime WorkerType: type) type {
    return struct {
        const Self = @This();

        // 生命周期快照，记录连接各阶段的完成计数
        pub const LifecycleSnapshot = struct {
            accept_contexts: u64,
            completion_connected: u64,
            completion_recv_ready: u64,
            completion_send_ready: u64,
            completion_closed: u64,
            completion_err: u64,
            pipeline_steps: u64,
            app_send_attempts: u64,
            app_send_wouldblock: u64,
            response_complete: u64,
            response_single_send: u64,
            response_partial_send: u64,
            close_calls: u64,

            close_completion_closed: u64,
            close_pipeline: u64,
            close_timeout: u64,
            close_error: u64,
            total_request_count_on_close: u64,
            connections_closed_for_avg: u64,

            // APP_PIPELINE: per-stage lifecycle counters
            stage_rx_from_shm: u64,
            stage_http_parse_ok: u64,
            stage_handler_begin: u64,
            stage_handler_end: u64,
            stage_enqueue_tx: u64,
            stage_tx_push_ok: u64,
        };

        // 基础计数器 (带 Cache Line 对齐，防止伪共享)
        draining: std.atomic.Value(bool) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(bool).init(false),
        active_conns: std.atomic.Value(usize) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(usize).init(0),
        total_requests: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        rx_bytes: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        tx_bytes: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        accept_contexts: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        completion_connected: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        completion_recv_ready: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        completion_send_ready: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        completion_closed: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        completion_err: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        pipeline_steps: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        app_send_attempts: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        app_send_wouldblock: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        response_complete: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        response_single_send: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        response_partial_send: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        close_calls: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        close_completion_closed: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        close_pipeline: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        close_timeout: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        close_error: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        connections_created: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        connections_destroyed: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        task_queue_enqueue_failed: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        total_request_count_on_close: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        connections_closed_for_avg: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),

        // APP_PIPELINE: per-stage lifecycle counters
        stage_rx_from_shm: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        stage_http_parse_ok: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        stage_handler_begin: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        stage_handler_end: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        stage_enqueue_tx: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),
        stage_tx_push_ok: std.atomic.Value(u64) align(ca.CACHE_LINE_SIZE) = std.atomic.Value(u64).init(0),

        // 全局 Worker 引用 (用于任务窃取)
        workers: []const *WorkerType = &.{},

        // 错误统计
        error_404_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        error_500_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        timeout_scan_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        timeout_scan_conns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        timeout_scan_closed: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        timeout_scan_ns_total: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        timeout_scan_ns_max: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        // 超时扫描快照 seqlock：写侧串行化并维护奇偶序号，读侧校验前后序号一致，
        // 避免 5 个独立原子分读时出现 calls/conns/closed/ns 互不匹配的撕裂快照。
        timeout_write_lock: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        timeout_seq: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
        /// 有限重试后仍拿不到一致快照的次数（best-effort 兜底计数）。
        timeout_snapshot_fallbacks: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),

        // 运行时快照，汇总当前活跃连接数、总请求数、收发字节数等关键指标
        pub const Snapshot = struct {
            active: usize,
            total: u64,
            rx: u64,
            tx: u64,
            accepts: u64,
            connected: u64,
            recv_ready: u64,
            send_ready: u64,
            closed: u64,
            errs: u64,
            pipeline_steps: u64,
            send_attempts: u64,
            send_wouldblock: u64,
            responses: u64,
            response_single_send: u64,
            response_partial_send: u64,
            closes: u64,
        };

        // 获取运行时快照，原子读取所有计数器
        pub fn getSnapshot(self: *Self) Snapshot {
            return .{
                .active = self.active_conns.load(.monotonic),
                .total = self.total_requests.load(.monotonic),
                .rx = self.rx_bytes.load(.monotonic),
                .tx = self.tx_bytes.load(.monotonic),
                .accepts = self.accept_contexts.load(.monotonic),
                .connected = self.completion_connected.load(.monotonic),
                .recv_ready = self.completion_recv_ready.load(.monotonic),
                .send_ready = self.completion_send_ready.load(.monotonic),
                .closed = self.completion_closed.load(.monotonic),
                .errs = self.completion_err.load(.monotonic),
                .pipeline_steps = self.pipeline_steps.load(.monotonic),
                .send_attempts = self.app_send_attempts.load(.monotonic),
                .send_wouldblock = self.app_send_wouldblock.load(.monotonic),
                .responses = self.response_complete.load(.monotonic),
                .response_single_send = self.response_single_send.load(.monotonic),
                .response_partial_send = self.response_partial_send.load(.monotonic),
                .closes = self.close_calls.load(.monotonic),
            };
        }

        // 获取生命周期快照，记录连接各阶段的完整计数
        pub fn lifecycleSnapshot(self: *Self) LifecycleSnapshot {
            return .{
                .accept_contexts = self.accept_contexts.load(.monotonic),
                .completion_connected = self.completion_connected.load(.monotonic),
                .completion_recv_ready = self.completion_recv_ready.load(.monotonic),
                .completion_send_ready = self.completion_send_ready.load(.monotonic),
                .completion_closed = self.completion_closed.load(.monotonic),
                .completion_err = self.completion_err.load(.monotonic),
                .pipeline_steps = self.pipeline_steps.load(.monotonic),
                .app_send_attempts = self.app_send_attempts.load(.monotonic),
                .app_send_wouldblock = self.app_send_wouldblock.load(.monotonic),
                .response_complete = self.response_complete.load(.monotonic),
                .response_single_send = self.response_single_send.load(.monotonic),
                .response_partial_send = self.response_partial_send.load(.monotonic),
                .close_calls = self.close_calls.load(.monotonic),
                .close_completion_closed = self.close_completion_closed.load(.monotonic),
                .close_pipeline = self.close_pipeline.load(.monotonic),
                .close_timeout = self.close_timeout.load(.monotonic),
                .close_error = self.close_error.load(.monotonic),
                .total_request_count_on_close = self.total_request_count_on_close.load(.monotonic),
                .connections_closed_for_avg = self.connections_closed_for_avg.load(.monotonic),
                .stage_rx_from_shm = self.stage_rx_from_shm.load(.monotonic),
                .stage_http_parse_ok = self.stage_http_parse_ok.load(.monotonic),
                .stage_handler_begin = self.stage_handler_begin.load(.monotonic),
                .stage_handler_end = self.stage_handler_end.load(.monotonic),
                .stage_enqueue_tx = self.stage_enqueue_tx.load(.monotonic),
                .stage_tx_push_ok = self.stage_tx_push_ok.load(.monotonic),
            };
        }

        // 超时扫描快照，记录超时扫描的调用次数、扫描连接数及耗时统计
        pub const TimeoutSnapshot = struct {
            scan_calls: u64,
            scan_conns: u64,
            scan_closed: u64,
            scan_ns_total: u64,
            scan_ns_max: u64,
        };

        const timeout_snapshot_max_retries: usize = 16;

        fn beginTimeoutWrite(self: *Self) void {
            while (self.timeout_write_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
            _ = self.timeout_seq.fetchAdd(1, .seq_cst); // 奇数：写入进行中
        }

        fn endTimeoutWrite(self: *Self) void {
            _ = self.timeout_seq.fetchAdd(1, .release); // 偶数：写入完成
            self.timeout_write_lock.store(false, .release);
        }

        /// 记录一次超时扫描统计（seqlock 保护，保证 5 个字段成组可见）。
        /// 仅在确实发生扫描（scanned > 0 或 closed > 0）时由清理线程调用。
        pub fn recordTimeoutScan(self: *Self, scanned: u64, closed: u64, elapsed_ns: u64) void {
            self.beginTimeoutWrite();
            defer self.endTimeoutWrite();
            _ = self.timeout_scan_calls.fetchAdd(1, .monotonic);
            _ = self.timeout_scan_conns.fetchAdd(scanned, .monotonic);
            _ = self.timeout_scan_closed.fetchAdd(closed, .monotonic);
            _ = self.timeout_scan_ns_total.fetchAdd(elapsed_ns, .monotonic);
            var old = self.timeout_scan_ns_max.load(.monotonic);
            while (elapsed_ns > old) {
                if (self.timeout_scan_ns_max.cmpxchgWeak(old, elapsed_ns, .monotonic, .monotonic)) |curr| {
                    old = curr;
                } else {
                    break;
                }
            }
        }

        fn readTimeoutFields(self: *Self) TimeoutSnapshot {
            // seq_cst 加载：与前后序号读取构成全序，字段读取不会被重排到第二次
            // 序号读取之后（x86 上仍是普通 mov）。
            return .{
                .scan_calls = self.timeout_scan_calls.load(.seq_cst),
                .scan_conns = self.timeout_scan_conns.load(.seq_cst),
                .scan_closed = self.timeout_scan_closed.load(.seq_cst),
                .scan_ns_total = self.timeout_scan_ns_total.load(.seq_cst),
                .scan_ns_max = self.timeout_scan_ns_max.load(.seq_cst),
            };
        }

        /// 获取超时扫描一致性快照（seqlock 序号校验）。
        /// 有限重试避免导出线程在高并发写入下无限自旋；耗尽后返回 best-effort 快照。
        pub fn timeoutSnapshot(self: *Self) TimeoutSnapshot {
            var attempt: usize = 0;
            while (attempt < timeout_snapshot_max_retries) : (attempt += 1) {
                const s1 = self.timeout_seq.load(.seq_cst);
                if (s1 & 1 != 0) continue; // 写入进行中
                const snap = self.readTimeoutFields();
                const s2 = self.timeout_seq.load(.seq_cst);
                if (s1 == s2) return snap;
            }
            _ = self.timeout_snapshot_fallbacks.fetchAdd(1, .monotonic);
            return self.readTimeoutFields();
        }
    };
}
