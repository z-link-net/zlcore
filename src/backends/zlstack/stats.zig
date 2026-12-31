//! zlstack 后端统计与诊断计数器。
const std = @import("std");
const swallowed = @import("../../utils/swallowed.zig");

pub const StageStats = struct {
    rx_pkts: u64 = 0,
    tx_pkts: u64 = 0,
    rx_bytes: u64 = 0,
    tx_bytes: u64 = 0,
    rx_drops: u64 = 0,
    tx_drops: u64 = 0,
    app_pipeline_steps: std.atomic.Value(u64) = .init(0),
    app_recv_calls: std.atomic.Value(u64) = .init(0),
    app_recv_ns: std.atomic.Value(u64) = .init(0),
    app_parse_calls: std.atomic.Value(u64) = .init(0),
    app_parse_ok: std.atomic.Value(u64) = .init(0),
    app_parse_ns: std.atomic.Value(u64) = .init(0),
    app_handler_calls: std.atomic.Value(u64) = .init(0),
    app_handler_begin: std.atomic.Value(u64) = .init(0),
    app_handler_end: std.atomic.Value(u64) = .init(0),
    app_handler_ns: std.atomic.Value(u64) = .init(0),
    app_send_attempts: std.atomic.Value(u64) = .init(0),
    app_send_wouldblock: std.atomic.Value(u64) = .init(0),
    app_send_calls: std.atomic.Value(u64) = .init(0),
    app_send_ns: std.atomic.Value(u64) = .init(0),
    completion_send_ready_calls: std.atomic.Value(u64) = .init(0),
};

/// 进程级 StageStats 与 XdpDebugInfo 合并为单实例（守顶层变量棘轮）。
const GlobalState = struct {
    stage_stats: StageStats = .{},
    xdp_debug_info: XdpDebugInfo = .{
        .rx_seen_packets = 0,
        .rx_dropped_sys = 0,
        .poll_calls = 0,
        .poll_sys_calls = 0,
        .poll_sys_time_total_ns = 0,
        .poll_sys_time_max_ns = 0,
    },
};
var global_state: GlobalState = .{};

pub fn globalStageStats() *StageStats {
    return &global_state.stage_stats;
}

pub const SocketStageSnapshot = struct {
    poll_calls: u64,
    poll_sys_calls: u64,
    poll_sys_time_total_ns: u64,
    poll_sys_time_max_ns: u64,
    poll_event_count: u64,
    poll_empty_count: u64,
    poll_wake_eventfd: u64,
    poll_wake_uds: u64,
    poll_wake_rx: u64,
    ctrl_mutex_lock_calls: u64,
    ctrl_mutex_lock_total_ns: u64,
    ctrl_mutex_lock_max_ns: u64,
    send_prepare_calls: u64,
    send_prepare_total_ns: u64,
    send_prepare_max_ns: u64,
    enqueue_tx_calls: u64,
    enqueue_tx_total_ns: u64,
    enqueue_tx_max_ns: u64,
    runtime_flush_calls: u64,
    runtime_flush_total_ns: u64,
    runtime_flush_max_ns: u64,
    ipc_close_calls: u64,
    ipc_close_total_ns: u64,
    ipc_close_max_ns: u64,
    /// close 队列 OOM 且单条 UDS 兜底也失败：close 请求永久丢失（需告警）。
    ipc_close_lost: u64,
    /// 批量发送（sendBatchMulti）中超长请求被 fail-closed 拒绝的次数。
    /// 单条 send 遵循 POSIX 部分写契约，不计入此项。
    tx_truncated: u64,
    /// 单条 send 因 SHM buffer 容量不足只写入前缀的次数（正常流控，非错误）。
    tx_partial_writes: u64,
    /// accept 命中层：AppControlShm 控制环。
    accept_from_control_ring: u64,
    /// 旧版 SHM accept ring 已删除；字段保留为 0，供已发布的 C ABI 观测结构使用。
    accept_from_shm_ring: u64,
    /// accept 命中层：UDS 批量命令。
    accept_from_uds: u64,
    /// pending RX 错误标记与计数失配（计数已为 0 仍被递减）的次数。
    pending_rx_mismatch: u64,
    ipc_send_calls: u64,
    ipc_tx_push_ok: u64,
    ipc_tx_push_fail: u64,
    ipc_tx_eventfd: u64,
    ipc_rx_pop: u64,
    /// 主 UDS 因 daemon 断开而关闭的次数（session_lost 终态触发）。
    ipc_session_lost: u64,
    /// worker 注销本地侧调用次数（与 registerWorker 对账用）。
    worker_unregister_calls: u64,
};

pub var g_poll_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_sys_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_sys_time_total_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_sys_time_max_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_event_count: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_empty_count: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_wake_eventfd: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_wake_uds: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_poll_wake_rx: std.atomic.Value(u64) = .{ .raw = 0 };

pub var g_ctrl_mutex_lock_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_ctrl_mutex_lock_total_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_ctrl_mutex_lock_max_ns: std.atomic.Value(u64) = .{ .raw = 0 };

pub var g_send_prepare_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_send_prepare_total_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_send_prepare_max_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_enqueue_tx_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_enqueue_tx_total_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_enqueue_tx_max_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_runtime_flush_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_runtime_flush_total_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_runtime_flush_max_ns: std.atomic.Value(u64) = .{ .raw = 0 };

pub var g_ipc_close_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_ipc_close_total_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_ipc_close_max_ns: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_ipc_close_lost: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_tx_truncated: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_tx_partial_writes: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_accept_from_control_ring: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_accept_from_uds: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_pending_rx_mismatch: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_ipc_session_lost: std.atomic.Value(u64) = .{ .raw = 0 };
pub var g_worker_unregister_calls: std.atomic.Value(u64) = .{ .raw = 0 };

pub var ipc_send_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_send_badfd: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_push_ok: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_push_fail: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_lent_ok: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_copy_fallback: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_eventfd_write: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_eventfd_skipped: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_rx_pop_count: std.atomic.Value(u64) = .{ .raw = 0 };

// threadlocal 批量计数：ipc_tx_push_ok/ipc_rx_pop_count 与 g_poll_* 同属
// stats.zig 热 cache line，4 个 worker 每次 send/drain 直接 fetchAdd 会产生
// 跨核弹跳；本地累加到 >=64 再一次性发布（诊断指标允许最多滞后 63/worker）。
const TlsCounters = struct {
    tx_push_ok: u64 = 0,
    rx_pop_count: u64 = 0,
};
threadlocal var tl_counters: TlsCounters = .{};

pub inline fn noteTxPushOk(n: u64) void {
    tl_counters.tx_push_ok += n;
    if (tl_counters.tx_push_ok >= 64) {
        _ = ipc_tx_push_ok.fetchAdd(tl_counters.tx_push_ok, .monotonic);
        tl_counters.tx_push_ok = 0;
    }
}

pub inline fn noteRxPopCount(n: u64) void {
    tl_counters.rx_pop_count += n;
    if (tl_counters.rx_pop_count >= 64) {
        _ = ipc_rx_pop_count.fetchAdd(tl_counters.rx_pop_count, .monotonic);
        tl_counters.rx_pop_count = 0;
    }
}

const XdpDebugInfo = extern struct {
    rx_seen_packets: u64,
    rx_dropped_sys: u64,
    poll_calls: u64,
    poll_sys_calls: u64,
    poll_sys_time_total_ns: u64,
    poll_sys_time_max_ns: u64,
};

pub fn ipcDiagStats() struct { calls: u64, badfd: u64, tx_push_ok: u64, tx_push_fail: u64, tx_eventfd: u64, tx_eventfd_skipped: u64, rx_pop: u64 } {
    return .{
        .calls = ipc_send_calls.load(.monotonic),
        .badfd = ipc_send_badfd.load(.monotonic),
        .tx_push_ok = ipc_tx_push_ok.load(.monotonic),
        .tx_push_fail = ipc_tx_push_fail.load(.monotonic),
        .tx_eventfd = ipc_tx_eventfd_write.load(.monotonic),
        .tx_eventfd_skipped = ipc_tx_eventfd_skipped.load(.monotonic),
        .rx_pop = ipc_rx_pop_count.load(.monotonic),
    };
}

pub fn getSocketStageSnapshot() SocketStageSnapshot {
    return .{
        .poll_calls = g_poll_calls.load(.monotonic),
        .poll_sys_calls = g_poll_sys_calls.load(.monotonic),
        .poll_sys_time_total_ns = g_poll_sys_time_total_ns.load(.monotonic),
        .poll_sys_time_max_ns = g_poll_sys_time_max_ns.load(.monotonic),
        .poll_event_count = g_poll_event_count.load(.monotonic),
        .poll_empty_count = g_poll_empty_count.load(.monotonic),
        .poll_wake_eventfd = g_poll_wake_eventfd.load(.monotonic),
        .poll_wake_uds = g_poll_wake_uds.load(.monotonic),
        .poll_wake_rx = g_poll_wake_rx.load(.monotonic),
        .ctrl_mutex_lock_calls = g_ctrl_mutex_lock_calls.load(.monotonic),
        .ctrl_mutex_lock_total_ns = g_ctrl_mutex_lock_total_ns.load(.monotonic),
        .ctrl_mutex_lock_max_ns = g_ctrl_mutex_lock_max_ns.load(.monotonic),
        .send_prepare_calls = g_send_prepare_calls.load(.monotonic),
        .send_prepare_total_ns = g_send_prepare_total_ns.load(.monotonic),
        .send_prepare_max_ns = g_send_prepare_max_ns.load(.monotonic),
        .enqueue_tx_calls = g_enqueue_tx_calls.load(.monotonic),
        .enqueue_tx_total_ns = g_enqueue_tx_total_ns.load(.monotonic),
        .enqueue_tx_max_ns = g_enqueue_tx_max_ns.load(.monotonic),
        .runtime_flush_calls = g_runtime_flush_calls.load(.monotonic),
        .runtime_flush_total_ns = g_runtime_flush_total_ns.load(.monotonic),
        .runtime_flush_max_ns = g_runtime_flush_max_ns.load(.monotonic),
        .ipc_close_calls = g_ipc_close_calls.load(.monotonic),
        .ipc_close_total_ns = g_ipc_close_total_ns.load(.monotonic),
        .ipc_close_max_ns = g_ipc_close_max_ns.load(.monotonic),
        .ipc_close_lost = g_ipc_close_lost.load(.monotonic),
        .tx_truncated = g_tx_truncated.load(.monotonic),
        .tx_partial_writes = g_tx_partial_writes.load(.monotonic),
        .accept_from_control_ring = g_accept_from_control_ring.load(.monotonic),
        .accept_from_shm_ring = 0,
        .accept_from_uds = g_accept_from_uds.load(.monotonic),
        .pending_rx_mismatch = g_pending_rx_mismatch.load(.monotonic),
        .ipc_send_calls = ipc_send_calls.load(.monotonic),
        .ipc_tx_push_ok = ipc_tx_push_ok.load(.monotonic),
        .ipc_tx_push_fail = ipc_tx_push_fail.load(.monotonic),
        .ipc_tx_eventfd = ipc_tx_eventfd_write.load(.monotonic),
        .ipc_rx_pop = ipc_rx_pop_count.load(.monotonic),
        .ipc_session_lost = g_ipc_session_lost.load(.monotonic),
        .worker_unregister_calls = g_worker_unregister_calls.load(.monotonic),
    };
}

pub fn getXdpDebugInfo() ?*anyopaque {
    global_state.xdp_debug_info = .{
        .rx_seen_packets = ipc_rx_pop_count.load(.monotonic),
        .rx_dropped_sys = 0,
        .poll_calls = g_poll_calls.load(.monotonic),
        .poll_sys_calls = g_poll_sys_calls.load(.monotonic),
        .poll_sys_time_total_ns = g_poll_sys_time_total_ns.load(.monotonic),
        .poll_sys_time_max_ns = g_poll_sys_time_max_ns.load(.monotonic),
    };
    return @ptrCast(&global_state.xdp_debug_info);
}

/// 返回所有 zlcore 站点的累计吞错计数。
pub fn swallowedTotal() u64 {
    return swallowed.total();
}

/// 将非零吞错计数器格式化到 `buf` 以供诊断。
pub fn swallowedSummary(buf: []u8) []const u8 {
    return swallowed.formatNonZero(buf);
}
