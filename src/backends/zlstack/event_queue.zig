const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const pending_rx = @import("pending_rx.zig");
const socket_traits = @import("../../traits/socket.zig");

const SocketEvent = socket_traits.SocketEvent;
const EventType = zabi.EventType;
const AsyncEvent = zabi.ipc.AsyncEvent;
const ShmDescriptor = zabi.ipc.ShmDescriptor;

pub fn enqueueLocalEvent(worker_id: u16, event: SocketEvent) !void {
    const actual_id = runtime.getActualWorkerId(worker_id);
    const ws = &worker_epoll.g_worker_states[actual_id % worker_epoll.g_worker_states.len];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    try ws.event_queue.append(std.heap.c_allocator, event);
    // P1-PERF: 定向唤醒目标 worker（每 worker 独立 queue_eventfd），
    // 替代写共享 ipc.queue_eventfd 唤醒全部 worker（惊群）。
    const target_efd = if (ws.queue_eventfd >= 0) ws.queue_eventfd else ipc.queue_eventfd;
    if (target_efd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(target_efd, @ptrCast(&one), @sizeOf(u64));
    }
}

/// P0-3 CPU-OPT 2026-09-03: 唤醒目标 worker 的 epoll_wait（写其 queue_eventfd）。
/// worker 空闲时阻塞在 socket.waitOn 的 epoll_wait 上（内核睡眠），decouple 层
/// 跨 worker 投递事件（incoming_event_queues）时需借此唤醒，替代原 futex WAKE。
pub fn wakeWorker(worker_id: u16) void {
    const actual_id = runtime.getActualWorkerId(worker_id);
    const ws = &worker_epoll.g_worker_states[actual_id % worker_epoll.g_worker_states.len];
    const target_efd = if (ws.queue_eventfd >= 0) ws.queue_eventfd else ipc.queue_eventfd;
    if (target_efd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(target_efd, @ptrCast(&one), @sizeOf(u64));
    }
}

pub fn dequeueLocalEvent(worker_id: u16) ?SocketEvent {
    const actual_id = runtime.getActualWorkerId(worker_id);
    const ws = &worker_epoll.g_worker_states[actual_id % worker_epoll.g_worker_states.len];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    // P0-PERF: 使用 head 索引替代 orderedRemove(0)。
    if (ws.event_head >= ws.event_queue.items.len) {
        ws.event_head = 0;
        ws.event_queue.clearRetainingCapacity();
        return null;
    }
    const ev = ws.event_queue.items[ws.event_head];
    ws.event_head += 1;
    // Compact: 当已消费超过一半时，将剩余元素移到前面
    if (ws.event_head >= ws.event_queue.items.len / 2 and ws.event_head > 0) {
        const remaining = ws.event_queue.items.len - ws.event_head;
        if (remaining > 0) {
            std.mem.copyForwards(SocketEvent, ws.event_queue.items[0..remaining], ws.event_queue.items[ws.event_head..ws.event_queue.items.len]);
        }
        ws.event_queue.items.len = remaining;
        ws.event_head = 0;
    }
    return ev;
}

pub fn queueAsyncEvent(record: *const ipc.IpcRecord) !void {
    if (record.payload_len != @sizeOf(AsyncEvent) or record.fd_count != 0) return error.InvalidAsyncEvent;
    const event: *align(1) const AsyncEvent = @ptrCast(record.payload[0..@sizeOf(AsyncEvent)].ptr);
    if (!std.mem.allEqual(u8, &event.reserved, 0) or event.event_type != .accept_ready or event.handle == 0) return error.InvalidAsyncEvent;
    // P0-3 2026-09-02: accept_ready 是共享的全局信号（per-listener 布尔合并），
    // 不是 per-conn 事件。原 round-robin 分发到单一 owner 存在映射错位：
    // owner = mixed % g_worker_count，而 decouple 消费侧 shard = worker_id %
    // zlstack_shards_count，两者不同源（且 many_to_many 下有 q_count 偏移），
    // 导致大量 accept_ready 入队到无 worker 消费的槽位（实测 1006 事件仅 303
    // 送达，丢 70%）。改为广播到所有 worker：任一 worker 的 reapOn 都能消费，
    // 彻底消除错位丢失。accept_ready 事件本身极轻量（listener_id 布尔信号），
    // 广播成本可忽略。
    var worker_id: usize = 0;
    while (worker_id < @min(worker_epoll.g_worker_states.len, @max(runtime.g_worker_count, 16))) : (worker_id += 1) {
        enqueueLocalEvent(@intCast(worker_id), .{
            .typ = .accept_ready,
            .listener_id = event.handle,
        }) catch {};
    }
}

pub fn testQueueShmEvent(worker_id: u16, event: SocketEvent) !void {
    worker_epoll.initTestWorkers();
    try enqueueLocalEvent(worker_id, event);
}

pub fn drainRxRing() usize {
    if (@as(runtime.InitState, @enumFromInt(runtime.init_state.load(.acquire))) != .ready) return 0;

    const FLAG_CONNECTED = ShmDescriptor.FLAG_CONNECTED;
    const FLAG_SEND_READY = ShmDescriptor.FLAG_SEND_READY;

    var count: usize = 0;
    var pop_buf: [64]ShmDescriptor = undefined;

    while (true) {
        const popped = shm.poolRxPopBatch(&pop_buf);
        if (popped == 0) break;
        _ = stats.ipc_rx_pop_count.fetchAdd(popped, .monotonic);
        count += popped;

        for (pop_buf[0..popped]) |desc| {
            if (desc.len == 0 and (desc.flags & FLAG_CONNECTED != 0 or desc.flags & FLAG_SEND_READY != 0)) {
                const event_type: EventType = if (desc.flags & FLAG_CONNECTED != 0) .connected else .send_ready;
                enqueueLocalEvent(conn.eventQueueProjection(desc.conn_id), .{
                    .typ = event_type,
                    .conn_id = desc.conn_id,
                    .listener_id = null,
                    .data = null,
                    .data_len = 0,
                }) catch {};
                continue;
            }

            const conn_opt = conn.getConn(desc.conn_id);

            if (conn_opt) |c| {
                c.mutex.lock();

                var event_type: EventType = .recv_ready;
                var is_close_event = false;
                if (desc.len == 0) {
                    if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                        event_type = .closed;
                        c.state = .closing;
                        is_close_event = true;
                    } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                        event_type = .reset;
                        c.state = .closed;
                        is_close_event = true;
                    } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                        event_type = .err;
                        c.state = .closed;
                        is_close_event = true;
                    }
                }

                if (!is_close_event) {
                    c.rx_descs.ensureTotalCapacity(std.heap.c_allocator, c.rx_descs.items.len + 1) catch {};
                    c.rx_descs.appendAssumeCapacity(desc);
                }
                // P0-PERF: 持有 conn.mutex 时直接捕获 owner_worker_id，投递事件前
                // 不再二次 getConn(eventQueueProjection) —— 消除每包第二次 shard
                // mutex + conn.mutex 锁获取（8 worker 共享 RX ring 时的高频竞争点）。
                // 与 eventQueueProjection 在 conn 存在时等价（都返回 conn.owner_worker_id）。
                const owner_worker = c.owner_worker_id;
                c.mutex.unlock();

                enqueueLocalEvent(owner_worker, .{
                    .typ = event_type,
                    .conn_id = desc.conn_id,
                    .listener_id = null,
                    .data = null,
                    .data_len = 0,
                }) catch {};
            } else {
                pending_rx.appendPendingRx(desc.conn_id, desc);
            }
        }
    }
    return count;
}
