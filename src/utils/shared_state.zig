const std = @import("std");
const ca = @import("cache_align.zig");

pub fn GenericGlobalState(comptime WorkerType: type) type {
    return struct {
        const Self = @This();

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
        };

        // 基础计数器 (带 Cache Line 对齐，防止伪共享)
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
            };
        }

        pub const TimeoutSnapshot = struct {
            scan_calls: u64,
            scan_conns: u64,
            scan_closed: u64,
            scan_ns_total: u64,
            scan_ns_max: u64,
        };

        pub fn timeoutSnapshot(self: *Self) TimeoutSnapshot {
            return .{
                .scan_calls = self.timeout_scan_calls.load(.monotonic),
                .scan_conns = self.timeout_scan_conns.load(.monotonic),
                .scan_closed = self.timeout_scan_closed.load(.monotonic),
                .scan_ns_total = self.timeout_scan_ns_total.load(.monotonic),
                .scan_ns_max = self.timeout_scan_ns_max.load(.monotonic),
            };
        }
    };
}
