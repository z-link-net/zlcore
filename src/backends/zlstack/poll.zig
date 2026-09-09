const std = @import("std");
const ipc = @import("ipc.zig");
const stats = @import("stats.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const ipc_client = @import("ipc_client.zig");
const event_queue = @import("event_queue.zig");
const close_queue = @import("close_queue.zig");
const ffi = @import("ffi.zig");
const socket_traits = @import("../../traits/socket.zig");
const shm = @import("shm.zig");

const SocketEvent = socket_traits.SocketEvent;

var v6_last_log_ms: i64 = 0;

pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    ipc_client.initRuntime();
    const actual_id = runtime.getActualWorkerId(worker_id);
    const ws = &worker_epoll.g_worker_states[actual_id % worker_epoll.g_worker_states.len];
    ws.wait_mutex.lock();
    defer ws.wait_mutex.unlock();

    _ = stats.g_poll_calls.fetchAdd(1, .monotonic);

    // P1-PERF 2026-09-08 (Task4): need_wakeup 闭环。
    // daemon 投递 desc 前检查此标志：app 忙于轮询（未置位）时跳过
    // write(eventfd)，消除高吞吐下每次投递的一次内核 write。
    // 睡眠协议（标准 need_wakeup 双检）：
    //   1. timeout>0（即将阻塞）才置位，wait(0) 预检不置位，避免瞬时标记；
    //   2. 置位后双检 RX 环，环上有已 commit 数据则跳过 epoll_wait 直接
    //      drain（消除丢唤醒窗口）；
    //   3. epoll_wait 返回后立即清除标志，恢复 daemon 跳过 eventfd 写。
    var sleeping_marked = false;
    if (timeout_ms != 0) {
        shm.markAppSleeping();
        sleeping_marked = true;
        if (shm.rxRingHasPending()) {
            // 环上已有未消费数据，不进入内核睡眠，直接走下方 drain 路径。
            sleeping_marked = false;
            shm.clearAppSleeping();
            _ = event_queue.drainRxRing();
            close_queue.flushPendingCloses();
            return 0;
        }
    }

    // P1-PERF: 使用每 worker 独立 epoll（未初始化时回退共享 backend epoll）。
    const epoll_fd = if (ws.epoll_fd >= 0) ws.epoll_fd else ipc.backend_epoll_fd;
    if (epoll_fd < 0) return error.EpollWaitFailed;
    // P0-PERF 2026-09-01: clock_gettime 采样化。perf 实测每次 waitOn 前后
    // 两次 clock_gettime 占 ~5.6% CPU（vDSO 虽有 ~20-30ns，但高频 busy-poll
    // 下放大明显）。仅在每 256 次 poll 中采样一次计时，其余迭代跳过 syscall。
    const poll_call_snapshot = stats.g_poll_calls.load(.monotonic);
    const do_poll_profile = (poll_call_snapshot & 0xFF) == 0;
    var poll_start: u64 = 0;
    if (do_poll_profile) {
        var ts_start: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_start);
        poll_start = @as(u64, @intCast(ts_start.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_start.nsec));
    }
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_wait,
        @intCast(epoll_fd),
        @intFromPtr(&ws.events),
        ws.events.len,
        @as(usize, @bitCast(@as(isize, timeout_ms))),
    );
    if (sleeping_marked) {
        shm.clearAppSleeping();
        sleeping_marked = false;
    }
    if (do_poll_profile) {
        var ts_end: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_end);
        const poll_end: u64 = @as(u64, @intCast(ts_end.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_end.nsec));
        if (poll_end >= poll_start) {
            const elapsed_ns = poll_end - poll_start;
            _ = stats.g_poll_sys_calls.fetchAdd(1, .monotonic);
            _ = stats.g_poll_sys_time_total_ns.fetchAdd(elapsed_ns, .monotonic);
            var cur_max = stats.g_poll_sys_time_max_ns.load(.monotonic);
            while (elapsed_ns > cur_max) {
                if (stats.g_poll_sys_time_max_ns.cmpxchgWeak(cur_max, elapsed_ns, .monotonic, .monotonic)) |actual| {
                    cur_max = actual;
                } else {
                    break;
                }
            }
        }
    }
    if (std.os.linux.errno(rc) != .SUCCESS) return error.EpollWaitFailed;
    const ev_count: usize = @intCast(rc);
    _ = stats.g_poll_event_count.fetchAdd(@intCast(ev_count), .monotonic);
    if (ev_count == 0) {
        _ = stats.g_poll_empty_count.fetchAdd(1, .monotonic);
    }
    var count: usize = 0;
    for (ws.events[0..ev_count]) |event| {
        const fd = event.data.fd;
        if (fd == (if (ws.queue_eventfd >= 0) ws.queue_eventfd else ipc.queue_eventfd)) {
            _ = stats.g_poll_wake_eventfd.fetchAdd(1, .monotonic);
            ipc.drainEventfd(fd);
        } else if (ipc_client.isUdsFd(fd)) {
            _ = stats.g_poll_wake_uds.fetchAdd(1, .monotonic);
            // P0-PERF: 移除 control_mutex — pumpIpc 只在 ipc.uds_fd 上做非阻塞
            // recvmsg，in_flight_command 是原子指针读取，不需要 mutex 保护。
            // 原 double-checked locking 导致 avg=604us max=2.97s 的 mutex 争用。
            if (ipc_client.in_flight_command == null) {
                _ = ipc_client.pumpIpc() catch |err| {
                    if (err == error.Eof or err == error.ReceiveFailed) {
                        std.log.warn("pumpIpc: connection lost (err={any}), closing UDS", .{err});
                        ipc_client.closeIpcConnection();
                    }
                    return err;
                };
            }
        } else {
            _ = stats.g_poll_wake_rx.fetchAdd(1, .monotonic);
            ipc.drainEventfd(fd);
        }
    }

    // P0-PERF: drainRxRing 内部是 while(true) 循环取空整个共享 RX ring，
    // 因此只需在事件循环结束后调用一次即可，循环内逐事件调用是冗余的
    // （多事件时对同一 ring 重复 pop，加剧多 worker CAS 争用）。
    count += event_queue.drainRxRing();
    ws.mutex.lock();
    const local_len = ws.event_queue.items.len;
    ws.mutex.unlock();

    close_queue.flushPendingCloses();

    if (local_len > 0) {
        _ = stats.globalStageStats().completion_send_ready_calls.fetchAdd(@intCast(local_len), .monotonic);
    }

    {
        const tick = stats.ipc_rx_pop_count.load(.monotonic);
        var now_ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &now_ts);
        const now_ms: i64 = @as(i64, @intCast(now_ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(now_ts.nsec)), 1_000_000);
        const should_log = (tick > 0 and tick % 128 == 0) or
            (now_ms - v6_last_log_ms > 5000);
        if (should_log) {
            v6_last_log_ms = now_ms;
            const d = stats.ipcDiagStats();
            const ss = stats.getSocketStageSnapshot();
            const ctrl_avg_ns: u64 = if (ss.ctrl_mutex_lock_calls > 0) ss.ctrl_mutex_lock_total_ns / ss.ctrl_mutex_lock_calls else 0;
            const sp_avg_ns: u64 = if (ss.send_prepare_calls > 0) ss.send_prepare_total_ns / ss.send_prepare_calls else 0;
            const eq_avg_ns: u64 = if (ss.enqueue_tx_calls > 0) ss.enqueue_tx_total_ns / ss.enqueue_tx_calls else 0;
            const rf_avg_ns: u64 = if (ss.runtime_flush_calls > 0) ss.runtime_flush_total_ns / ss.runtime_flush_calls else 0;
            const ipc_close_avg_ns: u64 = if (ss.ipc_close_calls > 0) ss.ipc_close_total_ns / ss.ipc_close_calls else 0;
            const poll_avg_events: u64 = if (ss.poll_calls > 0) ss.poll_event_count / ss.poll_calls else 0;
            std.log.warn("IPC_DIAG worker={} | send_calls={} badfd={} tx_push_ok={} tx_push_fail={} tx_eventfd={} rx_pop={}", .{
                worker_id, d.calls, d.badfd, d.tx_push_ok, d.tx_push_fail, d.tx_eventfd, d.rx_pop,
            });
            std.log.warn("V6_STAGE worker={} | ctrl_mutex: n={} avg={d}us max={d}us | send_prepare: n={} avg={d}us max={d}us | enqueue_tx: n={} avg={d}us max={d}us | runtime_flush: n={} avg={d}us max={d}us | ipc_close: n={} avg={d}us max={d}us", .{
                worker_id,
                ss.ctrl_mutex_lock_calls,
                @as(f64, @floatFromInt(ctrl_avg_ns)) / 1000.0,
                @as(f64, @floatFromInt(ss.ctrl_mutex_lock_max_ns)) / 1000.0,
                ss.send_prepare_calls,
                @as(f64, @floatFromInt(sp_avg_ns)) / 1000.0,
                @as(f64, @floatFromInt(ss.send_prepare_max_ns)) / 1000.0,
                ss.enqueue_tx_calls,
                @as(f64, @floatFromInt(eq_avg_ns)) / 1000.0,
                @as(f64, @floatFromInt(ss.enqueue_tx_max_ns)) / 1000.0,
                ss.runtime_flush_calls,
                @as(f64, @floatFromInt(rf_avg_ns)) / 1000.0,
                @as(f64, @floatFromInt(ss.runtime_flush_max_ns)) / 1000.0,
                ss.ipc_close_calls,
                @as(f64, @floatFromInt(ipc_close_avg_ns)) / 1000.0,
                @as(f64, @floatFromInt(ss.ipc_close_max_ns)) / 1000.0,
            });
            std.log.warn("V6_POLL worker={} | poll_calls={} events={} avg_ev={d} empty={} wake_efd={} wake_uds={} wake_rx={}", .{
                worker_id, ss.poll_calls, ss.poll_event_count, poll_avg_events, ss.poll_empty_count, ss.poll_wake_eventfd, ss.poll_wake_uds, ss.poll_wake_rx,
            });
        }
    }

    return count + local_len;
}

pub fn driveOnce() !usize {
    close_queue.flushPendingCloses();
    return ffi.zlstack_drive_once();
}

pub fn driveAndPublish() !usize {
    close_queue.flushPendingCloses();
    return ffi.zlstack_drive_once();
}

pub fn driveAndPublishOn(worker_id: u16) !usize {
    _ = worker_id;
    close_queue.flushPendingCloses();
    return ffi.zlstack_drive_once();
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    if (event_queue.dequeueLocalEvent(worker_id)) |event| return event;
    if (!ffi.__zlstack_runtime_ready()) return null;
    const c_ev = ffi.zlstack_reap_on(worker_id);
    if (c_ev.conn_id == 0 and c_ev.listener_id == 0) return null;
    const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
    if (conn.isIpcOwned(handle)) return null;
    return SocketEvent{
        .typ = c_ev.typ,
        .conn_id = c_ev.conn_id,
        .listener_id = c_ev.listener_id,
        .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
        .data_len = @intCast(c_ev.data_len),
    };
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    var count: usize = 0;
    while (count < out.len) {
        out[count] = event_queue.dequeueLocalEvent(worker_id) orelse break;
        count += 1;
    }
    if (count == out.len or !ffi.__zlstack_runtime_ready()) return count;
    var c_scratch: [64]ffi.C_SocketEvent = undefined;
    const c_count = ffi.zlstack_reap_on_batch(worker_id, &c_scratch, @min(out.len, c_scratch.len));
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
