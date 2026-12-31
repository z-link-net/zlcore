//! 事件轮询与 eventfd 唤醒处理。
const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const stats = @import("stats.zig");
const swallowed = @import("../../utils/swallowed.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const ipc_client = @import("ipc_client.zig");
const event_queue = @import("event_queue.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;
const close_queue = @import("close_queue.zig");
const ffi = @import("ffi.zig");
const socket_traits = @import("../../traits/socket.zig");
const shm = @import("shm.zig");
const transfer = @import("transfer.zig");
const pending_rx = @import("pending_rx.zig");

const SocketEvent = socket_traits.SocketEvent;

/// busy-poll 跳过配额的前置门控：存在任何控制面/环上待办时不得跳过系统调用。
inline fn hasControlPlaneWork() bool {
    if (close_queue.default_close_queue.pending_close_count.load(.acquire) > 0) return true;
    if (pending_rx.default_pending_rx.pending_rx_count.load(.acquire) > 0) return true;
    if (ipc_client.hasPendingAccepts()) return true;
    if (shm.rxRingHasPending()) return true;
    if (shm.udpAnySubRingHasPending()) return true;
    return false;
}

pub fn waitOnIn(zlctx: *ZlstackContext, worker_id: u16, timeout_ms: i32) !usize {
    return waitOnImplIn(zlctx, worker_id, timeout_ms, false);
}

pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    return waitOnIn(default_zlstack_context, worker_id, timeout_ms);
}

/// 多路复用调用方已观察到该 worker 的内核就绪。
pub fn waitOnReadyIn(zlctx: *ZlstackContext, worker_id: u16) !usize {
    return waitOnImplIn(zlctx, worker_id, 0, true);
}

pub fn waitOnReady(worker_id: u16) !usize {
    return waitOnReadyIn(default_zlstack_context, worker_id);
}

/// 在等待/返回边界落盘延迟聚合的 TX eventfd 通知。
/// 信号风暴可能耗尽有界的 eventfd 写重试：仍持有待重试的共享 fd 唤醒时不要睡眠。
/// 线程本地 poll 统计批量提交：g_poll_* 计数全部集中在 stats.zig 同几行
/// cache line，4 个 worker 每次 waitOn/唤醒都做 fetchAdd 会造成跨核弹跳
/// （web profile 中 poll.waitOn 约 3.5%）。改为每 256 次 waitOn 一次性刷新；
/// 诊断指标允许最多滞后 255 次调用/worker。
const PollStatsBatch = struct {
    calls: u64 = 0,
    sys_calls: u64 = 0,
    sys_time_total_ns: u64 = 0,
    sys_time_max_ns: u64 = 0,
    event_count: u64 = 0,
    empty_count: u64 = 0,
    wake_eventfd: u64 = 0,
    wake_uds: u64 = 0,
    wake_rx: u64 = 0,
};
/// 线程本地 poll 状态：统计批量聚合与采样节拍合并为单实例（守顶层变量棘轮）。
const PollTls = struct {
    stats: PollStatsBatch = .{},
    sample_tick: u32 = 0,
};
threadlocal var poll_tls: PollTls = .{};
const POLL_STATS_FLUSH_MASK: u64 = 0xFF;

inline fn flushPollStats() void {
    if (poll_tls.stats.calls != 0) _ = stats.g_poll_calls.fetchAdd(poll_tls.stats.calls, .monotonic);
    if (poll_tls.stats.sys_calls != 0) _ = stats.g_poll_sys_calls.fetchAdd(poll_tls.stats.sys_calls, .monotonic);
    if (poll_tls.stats.sys_time_total_ns != 0) _ = stats.g_poll_sys_time_total_ns.fetchAdd(poll_tls.stats.sys_time_total_ns, .monotonic);
    if (poll_tls.stats.sys_time_max_ns != 0) {
        var cur_max = stats.g_poll_sys_time_max_ns.load(.monotonic);
        while (poll_tls.stats.sys_time_max_ns > cur_max) {
            if (stats.g_poll_sys_time_max_ns.cmpxchgWeak(cur_max, poll_tls.stats.sys_time_max_ns, .monotonic, .monotonic)) |actual| {
                cur_max = actual;
            } else break;
        }
    }
    if (poll_tls.stats.event_count != 0) _ = stats.g_poll_event_count.fetchAdd(poll_tls.stats.event_count, .monotonic);
    if (poll_tls.stats.empty_count != 0) _ = stats.g_poll_empty_count.fetchAdd(poll_tls.stats.empty_count, .monotonic);
    if (poll_tls.stats.wake_eventfd != 0) _ = stats.g_poll_wake_eventfd.fetchAdd(poll_tls.stats.wake_eventfd, .monotonic);
    if (poll_tls.stats.wake_uds != 0) _ = stats.g_poll_wake_uds.fetchAdd(poll_tls.stats.wake_uds, .monotonic);
    if (poll_tls.stats.wake_rx != 0) _ = stats.g_poll_wake_rx.fetchAdd(poll_tls.stats.wake_rx, .monotonic);
    poll_tls.stats = .{};
}

inline fn flushPendingTxNotifyBoundary(zlctx: *ZlstackContext) !void {
    if (!transfer.hasPendingTxNotify()) return;
    transfer.flushPendingTxNotify();
    if (transfer.hasPendingTxNotifyIn(zlctx.conn_ctx)) return error.WouldBlock;
}

fn waitOnImplIn(zlctx: *ZlstackContext, worker_id: u16, timeout_ms: i32, kernel_ready: bool) !usize {
    try ipc_client.initRuntimeWithContext(zlctx);
    // P0-PERF: TX eventfd 通知按批量聚合，不再每次 waitOn 入口无条件 write。
    // busy 快路径（仍有 RX/本地事件）每 16 轮兜底 flush 一次以限定延迟；
    // 无即时工作时在进入 epoll_wait/空闲返回前必定 flush（见下方边界）。
    const tlr = struct {
        threadlocal var tx_batch_tick: u32 = 0;
    };
    tlr.tx_batch_tick +%= 1;
    const tx_flush_periodic = (tlr.tx_batch_tick & 15) == 0;
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];
    ws.wait_mutex.lock();
    defer ws.wait_mutex.unlock();

    poll_tls.stats.calls += 1;
    if ((poll_tls.stats.calls & POLL_STATS_FLUSH_MASK) == 0) flushPollStats();
    poll_tls.sample_tick +%= 1;

    // P0-PERF: 快速路径 1：优先从共享内存 RX 环批量拉取就绪事件（最大化批处理吞吐量，0 系统调用）
    // 传入当前 worker_id，对自己属下的连接 0 次唤醒系统调用，外部 worker 批量去重唤醒
    var fast_drained: usize = 0;
    var control_retry = false;
    if (shm.rxRingHasPendingIn(zlctx.shm_ctx)) {
        const drained = event_queue.drainRxOwnForWaitIn(zlctx, worker_id);
        fast_drained = drained.consumed;
        control_retry = drained.control_retry;
    }
    if (shm.udpWorkerSubRingHasPendingIn(zlctx.shm_ctx, worker_id)) {
        fast_drained += 1;
    }
    if (fast_drained > 0) {
        ws.busy_empty_streak = 0;
        ws.busy_skip_quota = 0;
        zlctx.close_queue_ctx.flush();
        if (tx_flush_periodic) try flushPendingTxNotifyBoundary(zlctx);
        return fast_drained;
    }

    // P0-PERF: 快速路径 2：本地事件队列或 accept 位图有待处理项时直接无锁返回。
    // accept_ready 不再广播进每个 worker 队列，而是 per-listener 位图 + 单 worker
    // 领取；这里把待领取数量并入就绪判断，保证被 eventfd 唤醒的 worker 会走到 reap。
    const pending_accepts = event_queue.pendingAcceptCount();
    const local_ready = if (ws.event_queue.items.len > ws.event_head) ws.event_queue.items.len - ws.event_head else 0;
    if (local_ready > 0 or pending_accepts > 0) {
        ws.busy_empty_streak = 0;
        ws.busy_skip_quota = 0;
        zlctx.close_queue_ctx.flush();
        if (tx_flush_periodic) try flushPendingTxNotifyBoundary(zlctx);
        return local_ready + pending_accepts;
    }

    // 无即时 RX/本地工作：进入 epoll_wait 或空闲返回前落盘累积的 TX eventfd 通知。
    try flushPendingTxNotifyBoundary(zlctx);

    // 优化项 14：busy-poll 系统调用自适应消除
    // 只有在距离上一次建连活动超过 2000ms（进入稳态长连接传输）时，才启动系统调用跳过配额。
    // 在建连活跃期（最近 2 秒有新连接），100% 执行真实 epoll_wait(0)，保证 8,000 并发长连接瞬时 0 延迟建立。
    var is_steady_state = false;
    if (timeout_ms == 0) {
        const last_act = zlctx.runtime_ctx.last_accept_ms.load(.acquire);
        if (last_act == 0) {
            is_steady_state = true;
        } else {
            const now_ms = runtime.monotonicNowMs();
            is_steady_state = (now_ms - last_act) > 2000;
        }
    }

    const should_syscall = blk: {
        if (timeout_ms != 0 or kernel_ready) break :blk true;
        if (!is_steady_state) {
            ws.busy_empty_streak = 0;
            ws.busy_skip_quota = 0;
            break :blk true;
        }
        // 控制面门控：close 队列 / pending RX 回放 / accept 待取 / RX 环有数据时
        // 必须进一次 epoll_wait（含 0 超时），否则稳态下最多连跳 7 轮会把
        // UDS 控制事件（断连、握手、accept）整体推迟一个轮次。
        if (hasControlPlaneWork()) {
            ws.busy_skip_quota = 0;
            break :blk true;
        }
        if (ws.busy_skip_quota > 0) {
            ws.busy_skip_quota -= 1;
            break :blk false;
        }
        break :blk true;
    };

    // P1-PERF 2026-09-08 (Task4): need_wakeup 闭环。
    // daemon 投递 desc 前检查此标志：app 忙于轮询（未置位）时跳过
    // write(eventfd)，消除高吞吐下每次投递的一次内核 write。
    // 睡眠协议（标准 need_wakeup 双检）：
    //   1. timeout>0（即将阻塞）才置位，wait(0) 预检不置位，避免瞬时标记；
    //   2. 置位后双检 RX 环与本地事件队列，有待处理数据则跳过 epoll_wait 直接处理；
    //   3. epoll_wait 返回后立即清除标志，恢复 daemon 跳过 eventfd 写。
    var sleeping_marked = false;
    if (timeout_ms != 0) {
        ws.busy_empty_streak = 0;
        ws.busy_skip_quota = 0;
        shm.markAppSleepingFor(worker_id);
        sleeping_marked = true;

        const cur_local = if (ws.event_queue.items.len > ws.event_head) ws.event_queue.items.len - ws.event_head else 0;
        const my_udp_has_pending = shm.udpWorkerSubRingHasPendingIn(zlctx.shm_ctx, worker_id);
        const rx_pending = shm.rxRingHasPendingIn(zlctx.shm_ctx);
        if (cur_local > 0 or rx_pending or my_udp_has_pending) {
            const drained: event_queue.RxDrain = if (rx_pending) event_queue.drainRxOwnForWaitIn(zlctx, worker_id) else .{};
            control_retry = control_retry or drained.control_retry;
            zlctx.close_queue_ctx.flush();
            const after_local = if (ws.event_queue.items.len > ws.event_head) ws.event_queue.items.len - ws.event_head else 0;
            if (drained.consumed > 0 or after_local > 0 or my_udp_has_pending) {
                // 真正拿到了属于当前 Worker 的数据或事件，取消睡眠标记并返回就绪数量
                sleeping_marked = false;
                shm.clearAppSleepingFor(worker_id);
                return if (drained.consumed > 0) drained.consumed else if (after_local > 0) after_local else 1;
            }
            // 环上可能为其它 Worker 属下的未分配帧或空闲差值，当前 Worker 未取到任何事件，继续进入 epoll_wait 睡眠
        }
    }

    // P1-PERF: 使用每 worker 独立 epoll（未初始化时回退共享 backend epoll）。
    const epoll_fd = if (ws.epoll_fd >= 0) ws.epoll_fd else zlctx.ipc_ctx.backend_epoll_fd;
    if (epoll_fd < 0) {
        if (sleeping_marked) shm.clearAppSleepingFor(worker_id);
        return error.EpollWaitFailed;
    }

    var ev_count: usize = 0;
    var saw_posix_ready = false;
    if (should_syscall) {
        // P0-PERF 2026-09-01: clock_gettime 采样化。perf 实测每次 waitOn 前后
        // 两次 clock_gettime 占 ~5.6% CPU（vDSO 虽有 ~20-30ns，但高频 busy-poll
        // 下放大明显）。仅在每 256 次 poll 中采样一次计时，其余迭代跳过 syscall。
        const do_poll_profile = (poll_tls.sample_tick & 0xFF) == 0;
        var poll_start: u64 = 0;
        if (do_poll_profile) {
            var ts_start: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_start);
            poll_start = @as(u64, @intCast(ts_start.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_start.nsec));
        }
        // 保留的描述符可能不再有生产者通知。
        const wait_ms = if (control_retry and (timeout_ms < 0 or timeout_ms > 1)) @as(i32, 1) else timeout_ms;
        const rc = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_wait,
            @intCast(epoll_fd),
            @intFromPtr(&ws.events),
            ws.events.len,
            @as(usize, @bitCast(@as(isize, wait_ms))),
        );
        if (sleeping_marked) {
            shm.clearAppSleepingFor(worker_id);
            sleeping_marked = false;
        }
        if (do_poll_profile) {
            var ts_end: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_end);
            const poll_end: u64 = @as(u64, @intCast(ts_end.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_end.nsec));
            if (poll_end >= poll_start) {
                const elapsed_ns = poll_end - poll_start;
                poll_tls.stats.sys_calls += 1;
                poll_tls.stats.sys_time_total_ns +%= elapsed_ns;
                if (elapsed_ns > poll_tls.stats.sys_time_max_ns) poll_tls.stats.sys_time_max_ns = elapsed_ns;
            }
        }
        const err = std.os.linux.errno(rc);
        if (err == .INTR) {
            ev_count = 0;
        } else if (err != .SUCCESS) {
            return error.EpollWaitFailed;
        } else {
            ev_count = @intCast(rc);
        }
        poll_tls.stats.event_count += @intCast(ev_count);
        if (ev_count == 0) {
            poll_tls.stats.empty_count += 1;
            if (timeout_ms == 0) {
                ws.busy_empty_streak +%= 1;
                if (ws.busy_empty_streak >= 4) {
                    ws.busy_skip_quota = 7;
                } else if (ws.busy_empty_streak >= 2) {
                    ws.busy_skip_quota = 3;
                } else {
                    ws.busy_skip_quota = 1;
                }
            }
        } else {
            ws.busy_empty_streak = 0;
            ws.busy_skip_quota = 0;
        }
    }
    var count: usize = 0;
    for (ws.events[0..ev_count]) |event| {
        if (event.data.u64 == worker_epoll.EPOLL_POSIX_TAG) {
            // Plan v2.2: 嵌套 POSIX epoll 就绪！跳过 drainEventfd（防止对 epoll fd 触发 read 报错 EINVAL）
            // 计为就绪事件退出睡眠，由 Worker 统一在 reapOnBatch 中收割 posix_socket 事件
            count += 1;
            saw_posix_ready = true;
            continue;
        }
        const fd = event.data.fd;
        if (fd == (if (ws.queue_eventfd >= 0) ws.queue_eventfd else zlctx.ipc_ctx.queue_eventfd)) {
            poll_tls.stats.wake_eventfd += 1;
            ipc.drainEventfd(fd);
        } else if (ipc_client.isUdsFd(fd)) {
            poll_tls.stats.wake_uds += 1;
            // P0-PERF: 移除 control_mutex — pumpIpc 只在 zlctx.ipc_ctx.uds_fd 上做非阻塞
            // recvmsg；在途命令槽位是 std.atomic.Value + CAS 占用，这里的
            // acquire-load 窥视不需要 mutex 保护。
            // 原 double-checked locking 导致 avg=604us max=2.97s 的 mutex 争用。
            // 槽位被占用时跳过本轮 pump：响应归属由持有者线程自行收敛。
            if (ipc_client.peekInFlight() == null) {
                _ = ipc_client.pumpIpcIn(zlctx) catch |err| {
                    if (err == error.Eof or err == error.ReceiveFailed) {
                        std.log.warn("pumpIpc: connection lost (err={any}), closing UDS", .{err});
                        ipc_client.closeIpcConnection();
                    }
                    return err;
                };
            }
        } else if (fd == zlctx.ipc_ctx.app_rx_eventfd or fd == zlctx.ipc_ctx.appRxWorkerEventfd(worker_id)) {
            poll_tls.stats.wake_rx += 1;
            ipc.drainEventfd(fd);
            if (ipc_client.hasPendingAccepts()) {
                event_queue.enqueueLocalEventIn(zlctx, worker_id, .{
                    .typ = .accept_ready,
                    .listener_id = ipc_client.peekPendingAcceptListenerId(),
                }) catch {
                    swallowed.note(.event_enqueue);
                };
            }
            // P0-UDP: 唤醒持有就绪 UDP 数据包的目标 Shard Worker
            const w_count: usize = if (shm.tl_worker_count > 0)
                @as(usize, shm.tl_worker_count)
            else if (zlctx.runtime_ctx.worker_count > 0)
                zlctx.runtime_ctx.worker_count
            else
                1;
            const shard_count = shm.shardCountIn(zlctx.shm_ctx);
            for (0..shard_count) |s| {
                if (shm.udpSubRingHasPendingIn(zlctx.shm_ctx, s)) {
                    const target_w: u16 = @intCast(s % w_count);

                    if (target_w == worker_id) {
                        count += 1;
                    } else {
                        event_queue.wakeWorkerIn(zlctx, target_w);
                    }
                }
            }
        } else {
            poll_tls.stats.wake_rx += 1;
            ipc.drainEventfd(fd);
        }
    }

    // P0-PERF: drainRxRing 内部是 while(true) 循环取空整个共享 RX ring，
    // 因此只需在事件循环结束后调用一次即可，循环内逐事件调用是冗余的
    // （多事件时对同一 ring 重复 pop，加剧多 worker CAS 争用）。
    if (shm.rxRingHasPendingIn(zlctx.shm_ctx)) {
        count += event_queue.drainRxOwnForWaitIn(zlctx, worker_id).consumed;
    }
    if (shm.udpWorkerSubRingHasPendingIn(zlctx.shm_ctx, worker_id)) {
        count += 1;
    }
    ws.mutex.lock();
    const local_len = ws.event_queue.items.len;
    ws.mutex.unlock();

    zlctx.close_queue_ctx.flush();
    if (pending_rx.default_pending_rx.pending_rx_count.load(.acquire) > 0) {
        pending_rx.cleanupPendingRxIn(&pending_rx.default_pending_rx);
    }

    if (local_len > 0) {
        _ = stats.globalStageStats().completion_send_ready_calls.fetchAdd(@intCast(local_len), .monotonic);
    }

    // Plan v2.2 Scheme A: 若底层 ws.epoll_fd 醒来，立即驱动非阻塞 POSIX epoll 填充 tl_events
    const posix = @import("../../impl/posix/socket.zig");
    if (posix.shouldWaitOnZero(saw_posix_ready)) {
        _ = posix.waitOn(worker_id, 0) catch 0;
    }

    return count + local_len;
}

pub fn driveOnceIn(zlctx: *ZlstackContext) !usize {
    zlctx.close_queue_ctx.flush();
    if (zlctx.pending_rx_ctx.pending_rx_count.load(.acquire) > 0) {
        pending_rx.cleanupPendingRxIn(&zlctx.pending_rx_ctx);
    }
    if (runtime.isReadyIn(zlctx.runtime_ctx)) return 0;
    if (ffi.runtimeReady()) {
        return ffi.driveOnce();
    }
    return 0;
}

pub fn driveOnce() !usize {
    return driveOnceIn(default_zlstack_context);
}

pub fn driveAndPublishIn(zlctx: *ZlstackContext) !usize {
    zlctx.close_queue_ctx.flush();
    if (runtime.isReadyIn(zlctx.runtime_ctx)) return 0;
    if (ffi.runtimeReady()) {
        return ffi.driveOnce();
    }
    return 0;
}

pub fn driveAndPublish() !usize {
    return driveAndPublishIn(default_zlstack_context);
}

pub fn driveAndPublishOnIn(zlctx: *ZlstackContext, worker_id: u16) !usize {
    _ = worker_id;
    zlctx.close_queue_ctx.flush();
    if (runtime.isReadyIn(zlctx.runtime_ctx)) return 0;
    if (ffi.runtimeReady()) {
        return ffi.driveOnce();
    }
    return 0;
}

pub fn driveAndPublishOn(worker_id: u16) !usize {
    return driveAndPublishOnIn(default_zlstack_context, worker_id);
}

pub fn reapOnIn(zlctx: *ZlstackContext, worker_id: u16) ?SocketEvent {
    if (event_queue.dequeueLocalEventIn(zlctx, worker_id)) |event| return event;
    const posix = @import("../../impl/posix/socket.zig");
    if (posix.reapOn(worker_id)) |event| return event;
    // 在现代 IPC 模式下，事件全部由 SHM RX ring 和 UDS 控制面推送至本地队列；
    // 快速短路，消除热路径上穿透旧 direct in-process 轮询的冗余 FFI 与状态探测。
    if (runtime.isReadyIn(zlctx.runtime_ctx)) return null;
    if (!ffi.runtimeReady()) return null;
    const c_ev = ffi.reapOn(worker_id);
    if (c_ev.conn_id == 0 and c_ev.listener_id == 0) return null;
    const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
    if (conn.isIpcOwnedIn(zlctx.conn_ctx, handle)) return null;
    return SocketEvent{
        .typ = c_ev.typ,
        .conn_id = c_ev.conn_id,
        .listener_id = c_ev.listener_id,
        .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
        .data_len = @intCast(c_ev.data_len),
    };
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    return reapOnIn(default_zlstack_context, worker_id);
}

pub fn reapOnBatchIn(zlctx: *ZlstackContext, worker_id: u16, out: []SocketEvent) usize {
    var count = event_queue.dequeueLocalEventBatchIn(zlctx, worker_id, out);
    if (count < out.len) {
        const posix = @import("../../impl/posix/socket.zig");
        count += posix.reapOnBatch(worker_id, out[count..]);
    }
    if (count == out.len or runtime.isReadyIn(zlctx.runtime_ctx) or !ffi.runtimeReady()) return count;
    return reapOnBatchFfiFallback(worker_id, out, count);
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    return reapOnBatchIn(default_zlstack_context, worker_id, out);
}

fn reapOnBatchFfiFallback(worker_id: u16, out: []SocketEvent, count_in: usize) usize {
    var count = count_in;
    var c_scratch: [64]ffi.C_SocketEvent = undefined;
    const c_count = ffi.reapOnBatch(worker_id, &c_scratch, @min(out.len, c_scratch.len));
    for (c_scratch[0..c_count]) |c_ev| {
        if (count == out.len) break;
        const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
        if (conn.isIpcOwned(handle)) continue;
        out[count] = .{
            .typ = c_ev.typ,
            .conn_id = c_ev.conn_id,
            .listener_id = c_ev.listener_id,
            .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
            .data_len = @intCast(c_ev.data_len),
        };
        count += 1;
    }
    return count;
}

test "poll: poll public entry points keep their signatures" { // 仅做类型层校验：函数体引用了 daemon 侧导出的符号，测试二进制不链接
    // 这些符号，取地址会在链接期失败，因此这里只用 @TypeOf 守卫声明漂移。
    _ = @TypeOf(waitOn);
    _ = @TypeOf(driveOnce);
    _ = @TypeOf(driveAndPublish);
    _ = @TypeOf(driveAndPublishOn);
    _ = @TypeOf(reapOn);
    _ = @TypeOf(reapOnBatch);
}

// ============================================================================
// P1-4 盲区确定性单测（2026-10-27 第二轮评估）
// ============================================================================

test "poll: hasControlPlaneWork blocks busy-skip for every pending source" {
    const testing = std.testing;
    // 干净基线：可计数源清零、环引用摘除（其他测试的 global 保存/恢复机制保证无残留）。
    const saved_ctrl = shm.default_context.control_shm;
    const saved_header = shm.default_context.pool_header;
    shm.default_context.control_shm = null;
    shm.default_context.pool_header = null; // rxRingHasPending / udpAnySubRingHasPending 均为 false
    const saved_close = close_queue.default_close_queue.pending_close_count.swap(0, .acq_rel);
    const saved_prx = pending_rx.default_pending_rx.pending_rx_count.swap(0, .acq_rel);
    defer {
        _ = close_queue.default_close_queue.pending_close_count.swap(saved_close, .release);
        _ = pending_rx.default_pending_rx.pending_rx_count.swap(saved_prx, .release);
        shm.default_context.control_shm = saved_ctrl;
        shm.default_context.pool_header = saved_header;
    }

    try testing.expect(!hasControlPlaneWork());

    // 单调性：任意一个 pending 源非空都必须解除跳过配额。
    _ = close_queue.default_close_queue.pending_close_count.swap(1, .release);
    try testing.expect(hasControlPlaneWork());
    _ = close_queue.default_close_queue.pending_close_count.swap(0, .release);
    try testing.expect(!hasControlPlaneWork());

    _ = pending_rx.default_pending_rx.pending_rx_count.swap(1, .release);
    try testing.expect(hasControlPlaneWork());
    _ = pending_rx.default_pending_rx.pending_rx_count.swap(0, .release);
    try testing.expect(!hasControlPlaneWork());

    // accept 深度（hasPendingAccepts → AppControlShm.getAcceptDepth）
    var ctrl: zabi.AppControlShm = undefined;
    ctrl.init();
    var entry = std.mem.zeroes(zabi.AppAcceptEntry);
    entry.conn_id = 96001;
    _ = ctrl.pushAcceptBatch(&[_]zabi.AppAcceptEntry{entry});
    shm.default_context.control_shm = &ctrl;
    try testing.expect(hasControlPlaneWork());
    shm.default_context.control_shm = null;
    try testing.expect(!hasControlPlaneWork());
}
