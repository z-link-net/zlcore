//! 每连接事件队列，缓存待投递的发送/接收事件。
const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const swallowed = @import("../../utils/swallowed.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;
const pending_rx = @import("pending_rx.zig");
const socket_traits = @import("../../traits/socket.zig");

const SocketEvent = socket_traits.SocketEvent;
const EventType = zabi.EventType;
const AsyncEvent = zabi.ipc.AsyncEvent;
const ShmDescriptor = zabi.ipc.ShmDescriptor;

pub var g_rx_queue_oom_count = std.atomic.Value(u64).init(0);
pub var g_rx_error_fallback_count = std.atomic.Value(u64).init(0);

/// accept_ready 的 per-listener 原子位图容量（位图一字 64 位，够单 App 的监听器量）。
const MAX_PENDING_ACCEPT_LISTENERS = 64;

/// 每个 bit 对应一个 listener_id；listener_id 一旦登记在槽位内即常驻
/// （监听器是长生命周期对象），位图只翻转 armed 位，不做删除，避免 ABA。
var g_pending_accept_slots: [MAX_PENDING_ACCEPT_LISTENERS]std.atomic.Value(u64) =
    [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** MAX_PENDING_ACCEPT_LISTENERS;
/// 待领取 accept 的位图：1 表示该 listener 有待 accept，尚未被任何 worker 领取。
var g_pending_accept_mask: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
var g_pending_accept_claim_rr: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_pending_accept_wake_rr: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
/// 位图槽位耗尽的次数（仅用于观测；耗尽时回退旧广播路径，accept 不会丢）。
pub var g_pending_accept_overflow: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

inline fn pendingAcceptHash(listener_id: u64) usize {
    const mixed = listener_id *% 0x9E37_79B9_7F4A_7C15;
    return @intCast((mixed >> 58) & (MAX_PENDING_ACCEPT_LISTENERS - 1));
}

/// 返回 listener 对应的位图槽位下标；槽位耗尽时返回 null。
fn pendingAcceptSlotIndex(listener_id: u64) ?usize {
    const start = pendingAcceptHash(listener_id);
    var probe: usize = 0;
    while (probe < MAX_PENDING_ACCEPT_LISTENERS) : (probe += 1) {
        const idx = (start + probe) % MAX_PENDING_ACCEPT_LISTENERS;
        const slot = &g_pending_accept_slots[idx];
        const current = slot.load(.acquire);
        if (current == listener_id) return idx;
        if (current != 0) continue;
        if (slot.cmpxchgStrong(0, listener_id, .acq_rel, .acquire)) |observed| {
            if (observed == listener_id) return idx;
            continue;
        }
        return idx;
    }
    return null;
}

fn wakeOneWorkerIn(zlctx: *ZlstackContext) void {
    // 至少 1 个 worker：未注册时 wakeWorkerDirectIn 会回落到主控制面 eventfd。
    const workers = @max(zlctx.runtime_ctx.registered_worker_count.load(.acquire), @max(zlctx.runtime_ctx.worker_count, 1));
    const target: u16 = @intCast(g_pending_accept_wake_rr.fetchAdd(1, .monotonic) % @as(u32, @intCast(workers)));
    wakeWorkerDirectIn(zlctx, target);
}

/// 标记某 listener 有 pending accept。
/// 同一 listener 连续到达时按位合并（幂等），只有 0→1 翻转才唤醒一个 worker。
pub fn markPendingAcceptIn(zlctx: *ZlstackContext, listener_id: u64) void {
    if (listener_id == 0) return;
    const idx = pendingAcceptSlotIndex(listener_id) orelse {
        _ = g_pending_accept_overflow.fetchAdd(1, .monotonic);
        swallowed.note(.event_enqueue);
        // 槽位耗尽：回退旧的广播路径，保证 accept 不丢（只在极端监听器数量下发生）。
        broadcastAcceptReadyIn(zlctx, listener_id);
        return;
    };
    const bit = @as(u64, 1) << @intCast(idx);
    const previous = g_pending_accept_mask.fetchOr(bit, .acq_rel);
    if ((previous & bit) == 0) wakeOneWorkerIn(zlctx);
}

/// 单个 worker 领取一个 pending accept；同一 listener 的同一轮待处理只投递一次。
fn claimPendingAcceptIn() ?u64 {
    // 冲突出让：位图里同一轮通常只有 1~2 位；被其他 worker 抢先摘走时
    // 直接返回 null 交给赢家处理，不在热路径上反复自旋。
    var attempt: usize = 0;
    while (attempt < 4) : (attempt += 1) {
        const mask = g_pending_accept_mask.load(.acquire);
        if (mask == 0) return null;
        const start: usize = @intCast(g_pending_accept_claim_rr.fetchAdd(1, .monotonic) % MAX_PENDING_ACCEPT_LISTENERS);
        var scan: usize = 0;
        while (scan < MAX_PENDING_ACCEPT_LISTENERS) : (scan += 1) {
            const idx = (start + scan) % MAX_PENDING_ACCEPT_LISTENERS;
            const bit = @as(u64, 1) << @intCast(idx);
            if ((mask & bit) == 0) continue;
            const observed = g_pending_accept_mask.fetchAnd(~bit, .acq_rel);
            if ((observed & bit) == 0) break; // 已被其他 worker 领取，重新取快照
            const listener_id = g_pending_accept_slots[idx].load(.acquire);
            if (listener_id != 0) return listener_id;
            break;
        }
    }
    return null;
}

/// 当前尚未被领取的 accept listener 数量（一次原子读 + popcount，热路径可用）。
pub fn pendingAcceptCount() usize {
    return @popCount(g_pending_accept_mask.load(.acquire));
}

/// 测试用：清空位图与槽位登记，避免跨用例串扰。
pub fn testResetPendingAccepts() void {
    g_pending_accept_mask.store(0, .release);
    for (&g_pending_accept_slots) |*slot| slot.store(0, .release);
}

/// 旧广播路径，仅作为位图槽位耗尽时的兜底。
fn broadcastAcceptReadyIn(zlctx: *ZlstackContext, listener_id: u64) void {
    var worker_id: usize = 0;
    while (worker_id < @min(zlctx.worker_ctx.states.len, @max(zlctx.runtime_ctx.worker_count, 16))) : (worker_id += 1) {
        enqueueLocalEventIn(zlctx, @intCast(worker_id), .{
            .typ = .accept_ready,
            .listener_id = listener_id,
        }) catch {
            swallowed.note(.event_enqueue);
        };
    }
}

/// 追加一个描述符，或在 OOM 时终止连接。
/// 返回 false 时调用方仍持有所有权，必须释放 `desc`。
fn appendRxDescriptor(c: *conn.Connection, desc: ShmDescriptor, allocator: std.mem.Allocator) bool {
    if (c.rx_failed) return false;
    c.rx_descs.append(allocator, desc) catch {
        _ = g_rx_queue_oom_count.fetchAdd(1, .monotonic);
        c.rx_failed = true;
        c.setState(.closed);
        return false;
    };
    return true;
}

fn releaseRejectedRxDescriptor(desc: ShmDescriptor, ctx: ?*anyopaque, release_buffer: *const fn (?*anyopaque, u32) void) void {
    if (desc.len > 0) release_buffer(ctx, desc.buf_index);
}

fn releaseShmBuffer(_: ?*anyopaque, buf_index: u32) void {
    shm.shmReleaseBuffer(buf_index);
}

pub fn enqueueLocalEventNoWakeIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent) !void {
    return enqueueLocalEventNoWakeWithAllocatorIn(zlctx, worker_id, event, std.heap.c_allocator);
}

pub fn enqueueLocalEventNoWake(worker_id: u16, event: SocketEvent) !void {
    return enqueueLocalEventNoWakeIn(default_zlstack_context, worker_id, event);
}

fn enqueueLocalEventNoWakeWithAllocatorIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) !void {
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    try ws.event_queue.append(allocator, event);
}

pub fn enqueueLocalEventNoWakeWithAllocator(worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) !void {
    return enqueueLocalEventNoWakeWithAllocatorIn(default_zlstack_context, worker_id, event, allocator);
}

pub fn wakeWorkerDirectIn(zlctx: *ZlstackContext, worker_id: u16) void {
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];
    const target_efd = if (ws.queue_eventfd >= 0) ws.queue_eventfd else zlctx.ipc_ctx.queue_eventfd;
    if (target_efd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(target_efd, @ptrCast(&one), @sizeOf(u64));
    }
}

pub fn wakeWorkerDirect(worker_id: u16) void {
    wakeWorkerDirectIn(default_zlstack_context, worker_id);
}

pub fn enqueueLocalEventIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent) !void {
    try enqueueLocalEventNoWakeIn(zlctx, worker_id, event);
    wakeWorkerDirectIn(zlctx, worker_id);
}

pub fn enqueueLocalEvent(worker_id: u16, event: SocketEvent) !void {
    return enqueueLocalEventIn(default_zlstack_context, worker_id, event);
}

/// P0-3 CPU-OPT 2026-09-03: 唤醒目标 worker 的 epoll_wait（写其 queue_eventfd）。
pub fn wakeWorkerIn(zlctx: *ZlstackContext, worker_id: u16) void {
    wakeWorkerDirectIn(zlctx, worker_id);
}

pub fn wakeWorker(worker_id: u16) void {
    wakeWorkerIn(default_zlstack_context, worker_id);
}

pub fn dequeueLocalEventBatchIn(zlctx: *ZlstackContext, worker_id: u16, out: []SocketEvent) usize {
    if (out.len == 0) return 0;
    const actual_id = runtime.getActualWorkerIdIn(zlctx.runtime_ctx, worker_id);
    const ws = &zlctx.worker_ctx.states[actual_id % zlctx.worker_ctx.states.len];

    // Fast path: 无锁探测队列是否为空，且无 pending rx errors / pending accept 时
    // 直接返回 0，消除空转互斥锁开销。
    if (@as(*const volatile usize, &ws.event_head).* >= @as(*const volatile usize, &ws.event_queue.items.len).*) {
        if (zlctx.conn_ctx.pending_rx_errors.load(.monotonic) == 0 and pendingAcceptCount() == 0) return 0;
    }

    var n: usize = 0;
    {
        ws.mutex.lock();
        defer ws.mutex.unlock();

        if (ws.event_head >= ws.event_queue.items.len) {
            ws.event_head = 0;
            ws.event_queue.clearRetainingCapacity();
            if (conn.takePendingRxErrorIn(zlctx.conn_ctx, actual_id)) |failed_id| {
                out[0] = .{ .typ = .err, .conn_id = failed_id };
                n = 1;
            }
        } else {
            const available = ws.event_queue.items.len - ws.event_head;
            n = @min(available, out.len);
            @memcpy(out[0..n], ws.event_queue.items[ws.event_head .. ws.event_head + n]);
            ws.event_head += n;

            // Compact: 当已消费超过一半时，将剩余元素移到前面
            if (ws.event_head >= ws.event_queue.items.len / 2 and ws.event_head > 0) {
                const remaining = ws.event_queue.items.len - ws.event_head;
                if (remaining > 0) {
                    std.mem.copyForwards(SocketEvent, ws.event_queue.items[0..remaining], ws.event_queue.items[ws.event_head..ws.event_queue.items.len]);
                }
                ws.event_queue.items.len = remaining;
                ws.event_head = 0;
            }
        }
    }

    // 位图领取：每个 armed 位只会被一个 worker 通过 fetchAnd 摘走，
    // 因此同一 listener 的一轮 accept 信号恰好投递给一个 worker。
    while (n < out.len) {
        const listener_id = claimPendingAcceptIn() orelse break;
        out[n] = .{ .typ = .accept_ready, .listener_id = listener_id };
        n += 1;
    }
    return n;
}

pub fn dequeueLocalEventBatch(worker_id: u16, out: []SocketEvent) usize {
    return dequeueLocalEventBatchIn(default_zlstack_context, worker_id, out);
}

pub fn dequeueLocalEventIn(zlctx: *ZlstackContext, worker_id: u16) ?SocketEvent {
    var ev: [1]SocketEvent = undefined;
    if (dequeueLocalEventBatchIn(zlctx, worker_id, &ev) > 0) return ev[0];
    return null;
}

pub fn dequeueLocalEvent(worker_id: u16) ?SocketEvent {
    return dequeueLocalEventIn(default_zlstack_context, worker_id);
}

pub fn queueAsyncEventIn(zlctx: *ZlstackContext, record: *const ipc.IpcRecord) !void {
    if (record.payload_len != @sizeOf(AsyncEvent) or record.fd_count != 0) return error.InvalidAsyncEvent;
    const event: *align(1) const AsyncEvent = @ptrCast(record.payload[0..@sizeOf(AsyncEvent)].ptr);
    if (!std.mem.allEqual(u8, &event.reserved, 0) or event.event_type != .accept_ready or event.handle == 0) return error.InvalidAsyncEvent;
    // accept_ready 是 per-listener 的布尔信号，不是 per-conn 事件。
    // 早期实现把它广播到 max(worker_count,16) 个 worker 队列：任一 worker 都能
    // 消费，但每个 accept 要付出 8~16 次入队 + eventfd 写；App worker 越多，
    // acceptBatch 竞争越激烈（实测 worker 2/4/8 时 QPS 41.9k/25.0k/30.0k）。
    // 现改为 per-listener 原子位图 + 单 worker 领取：同一 listener 的待处理
    // 按位合并，0→1 只唤醒一个 worker，领取者用原子 fetchAnd 清除该位，
    // 保证同一轮信号恰好投递给一个 worker，其余 worker 不参与竞争。
    markPendingAcceptIn(zlctx, event.handle);
}

pub fn queueAsyncEvent(record: *const ipc.IpcRecord) !void {
    return queueAsyncEventIn(default_zlstack_context, record);
}

pub fn testQueueShmEvent(worker_id: u16, event: SocketEvent) !void {
    worker_epoll.initTestWorkers();
    try enqueueLocalEvent(worker_id, event);
}

pub fn drainRxRingIn(zlctx: *ZlstackContext) usize {
    return drainRxRingForWorkerIn(zlctx, null);
}

pub fn drainRxRing() usize {
    return drainRxRingIn(default_zlstack_context);
}

pub fn drainRxRingForWorkerIn(zlctx: *ZlstackContext, caller_worker_id: ?u16) usize {
    return drainRxRingForWorkerWithAllocatorsIn(zlctx, caller_worker_id, std.heap.c_allocator, std.heap.c_allocator);
}

pub fn drainRxRingForWorker(caller_worker_id: ?u16) usize {
    return drainRxRingForWorkerIn(default_zlstack_context, caller_worker_id);
}

/// 即使分配事件也失败，RX 投递仍必须可观测。
/// 保留已排队数据，然后用每连接标记报告失败。
pub fn publishRxEventIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    const queued = enqueueRxEventNoWakeIn(zlctx, worker_id, event, allocator);
    wakeWorkerDirectIn(zlctx, worker_id);
    return queued;
}

pub fn publishRxEvent(worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    return publishRxEventIn(default_zlstack_context, worker_id, event, allocator);
}

fn enqueueRxEventNoWakeIn(zlctx: *ZlstackContext, worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    enqueueLocalEventNoWakeWithAllocatorIn(zlctx, worker_id, event, allocator) catch {
        if (event.conn_id) |id| {
            if (conn.getConnIn(zlctx.conn_ctx, id)) |c| {
                c.mutex.lock();
                c.rx_failed = true;
                c.setState(.closed);
                c.mutex.unlock();
            }
            if (conn.markPendingRxErrorIn(zlctx.conn_ctx, id, worker_id))
                _ = g_rx_error_fallback_count.fetchAdd(1, .monotonic);
        }
        wakeWorkerDirectIn(zlctx, worker_id);
        return false;
    };
    return true;
}

pub fn enqueueRxEventNoWake(worker_id: u16, event: SocketEvent, allocator: std.mem.Allocator) bool {
    return enqueueRxEventNoWakeIn(default_zlstack_context, worker_id, event, allocator);
}

const RxConsumer = struct {
    zlctx: *ZlstackContext,
    caller_worker_id: ?u16,
    rx_allocator: std.mem.Allocator,
    event_allocator: std.mem.Allocator,
    conn_ctx: *conn.ConnTableContext,
    pending_rx_ctx: *pending_rx.PendingRxContext,
    wake_mask: u128 = 0,
    // 只读写 [0..recent_count) 前缀；避免每次 drain 初始化时 memset 512B。
    recent_conns: [64]u64 = undefined,
    recent_count: usize = 0,
    control_retry: bool = false,

    fn consume(self: *@This(), desc: ShmDescriptor) bool {
        if (desc.len == 0 and (desc.flags & (ShmDescriptor.FLAG_CONNECTED | ShmDescriptor.FLAG_SEND_READY) != 0)) {
            const event_type: EventType = if (desc.flags & ShmDescriptor.FLAG_CONNECTED != 0) .connected else .send_ready;
            const target_worker = conn.eventQueueProjectionIn(self.conn_ctx, desc.conn_id);
            enqueueLocalEventNoWakeWithAllocatorIn(self.zlctx, target_worker, .{ .typ = event_type, .conn_id = desc.conn_id }, self.event_allocator) catch {
                // 将描述符留在该分片队首，直到
                // 事件取得所有权。后续事件不能越过它。
                self.control_retry = true;
                return false;
            };
            self.noteWake(target_worker);
            return true;
        }

        var c = conn.getConnCachedIn(self.conn_ctx, desc.conn_id);
        if (c == null) {
            const res = pending_rx.tryAppendPendingRxIn(self.pending_rx_ctx, desc.conn_id, desc);
            switch (res) {
                .queued => return true,
                .blocked => return false,
                // 首次查找之后注册可能已经完成。
                .registered => c = conn.getConnCachedIn(self.conn_ctx, desc.conn_id),
            }
            if (c == null) return false;
        }
        // 在追加更新的 RX 数据前先完成注册前的前缀。
        pending_rx.replayPendingRxForConnIn(self.pending_rx_ctx, desc.conn_id);
        const current = c.?;
        current.mutex.lock();
        if (current.rx_failed) {
            current.mutex.unlock();
            releaseRejectedRxDescriptor(desc, null, releaseShmBuffer);
            return true;
        }
        var event_type: EventType = .recv_ready;
        var is_close_event = false;
        var release_desc = false;
        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                event_type = .closed;
                current.setState(.closing);
                is_close_event = true;
            } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                event_type = .reset;
                current.setState(.closed);
                is_close_event = true;
            } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                event_type = .err;
                current.setState(.closed);
                is_close_event = true;
            }
        }
        if (!is_close_event and !appendRxDescriptor(current, desc, self.rx_allocator)) {
            event_type = .err;
            release_desc = desc.len > 0;
            if (!@import("builtin").is_test) {
                std.log.warn("RX descriptor queue OOM; terminating conn_id={} and preserving queued prefix", .{desc.conn_id});
            }
        }
        const owner_worker = current.owner_worker_id;
        current.mutex.unlock();
        if (release_desc) releaseRejectedRxDescriptor(desc, null, releaseShmBuffer);

        var already_enqueued = false;
        if (event_type == .recv_ready) {
            for (self.recent_conns[0..self.recent_count]) |id| {
                if (id == desc.conn_id) {
                    already_enqueued = true;
                    break;
                }
            }
            if (!already_enqueued and self.recent_count < self.recent_conns.len) {
                self.recent_conns[self.recent_count] = desc.conn_id;
                self.recent_count += 1;
            }
        }

        if (!already_enqueued) {
            _ = enqueueRxEventNoWakeIn(self.zlctx, owner_worker, .{ .typ = event_type, .conn_id = desc.conn_id }, self.event_allocator);
            self.noteWake(owner_worker);
        }
        return true;
    }

    fn noteWake(self: *@This(), worker: u16) void {
        if (self.caller_worker_id == null or worker != self.caller_worker_id.?)
            self.wake_mask |= @as(u128, 1) << @intCast(worker % 128);
    }
};

fn drainRxRingForWorkerWithAllocatorsIn(zlctx: *ZlstackContext, caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) usize {
    return drainRxRingDetailedIn(zlctx, caller_worker_id, rx_allocator, event_allocator).consumed;
}

pub fn drainRxRingForWorkerWithAllocators(caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) usize {
    return drainRxRingForWorkerWithAllocatorsIn(default_zlstack_context, caller_worker_id, rx_allocator, event_allocator);
}

pub const RxDrain = struct { consumed: usize = 0, control_retry: bool = false };

pub fn drainRxForWaitIn(zlctx: *ZlstackContext, worker_id: u16) RxDrain {
    return drainRxRingDetailedIn(zlctx, worker_id, std.heap.c_allocator, std.heap.c_allocator);
}

pub fn drainRxForWait(worker_id: u16) RxDrain {
    return drainRxForWaitIn(default_zlstack_context, worker_id);
}

/// 轮询等待路径专用：仅消费本 worker 归属的 RX 子环（不跨环窃取），
/// 配合 accept 时的 owner=shard 对齐消除跨 worker queue_eventfd 唤醒。
pub fn drainRxOwnForWaitIn(zlctx: *ZlstackContext, worker_id: u16) RxDrain {
    return drainRxRingDetailedModeIn(zlctx, worker_id, std.heap.c_allocator, std.heap.c_allocator, true);
}

fn drainRxRingDetailedIn(zlctx: *ZlstackContext, caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) RxDrain {
    return drainRxRingDetailedModeIn(zlctx, caller_worker_id, rx_allocator, event_allocator, false);
}

fn drainRxRingDetailedModeIn(zlctx: *ZlstackContext, caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator, own_only: bool) RxDrain {
    if (@as(runtime.InitState, @enumFromInt(zlctx.runtime_ctx.init_state.load(.acquire))) != .ready) return .{};
    // 显式逐字段初始化（不用结构体字面量默认值）:LLVM 在字面量含
    // `recent_conns = undefined` 时会把它与相邻 `recent_count = 0` 的零写
    // 合并为整段 520B memset,每次 drain 都清零一遍大数组（profile 中 web
    // 侧 memset 占 5.7%）。逐字段赋值后跳过 recent_conns 初始化。
    var consumer: RxConsumer = undefined;
    consumer.zlctx = zlctx;
    consumer.caller_worker_id = caller_worker_id;
    consumer.rx_allocator = rx_allocator;
    consumer.event_allocator = event_allocator;
    consumer.conn_ctx = zlctx.conn_ctx;
    consumer.pending_rx_ctx = zlctx.pending_rx_ctx;
    consumer.wake_mask = 0;
    consumer.recent_count = 0;
    consumer.control_retry = false;
    var count: usize = 0;
    while (true) {
        const consumed = if (own_only)
            shm.poolRxConsumeOwnForWorkerIn(zlctx.shm_ctx, caller_worker_id, &consumer, RxConsumer.consume)
        else
            shm.poolRxConsumeForWorkerIn(zlctx.shm_ctx, caller_worker_id, &consumer, RxConsumer.consume);
        if (consumed == 0) break;
        stats.noteRxPopCount(consumed);
        count += consumed;
        for (0..128) |bit| {
            if (consumer.wake_mask & (@as(u128, 1) << @intCast(bit)) != 0)
                wakeWorkerDirectIn(zlctx, @intCast(bit));
        }
        consumer.wake_mask = 0;
        consumer.recent_count = 0;
    }
    return .{ .consumed = count, .control_retry = consumer.control_retry };
}

pub fn drainRxRingDetailed(caller_worker_id: ?u16, rx_allocator: std.mem.Allocator, event_allocator: std.mem.Allocator) RxDrain {
    return drainRxRingDetailedIn(default_zlstack_context, caller_worker_id, rx_allocator, event_allocator);
}

test "event_queue: RX queue OOM preserves prefix and rejects later descriptors" {
    const testing = std.testing;
    var c = conn.Connection{
        .conn_id = 12,
        .state = .connected,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .rx_descs = .empty,
        .mutex = .{},
    };
    defer c.rx_descs.deinit(testing.allocator);

    const prefix = ShmDescriptor{ .conn_id = 12, .buf_index = 4, .offset = 0, .len = 32, .flags = 0 };
    const single_capacity = try testing.allocator.alloc(ShmDescriptor, 1);
    single_capacity[0] = prefix;
    c.rx_descs = std.ArrayList(ShmDescriptor).fromOwnedSlice(single_capacity);
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    const incoming = ShmDescriptor{ .conn_id = 12, .buf_index = 5, .offset = 0, .len = 48, .flags = 0 };
    try testing.expect(!appendRxDescriptor(&c, incoming, failing.allocator()));
    try testing.expect(c.rx_failed);
    try testing.expectEqual(conn.ConnState.closed, c.getState());
    try testing.expectEqual(@as(usize, 1), c.rx_descs.items.len);
    try testing.expectEqual(prefix.buf_index, c.rx_descs.items[0].buf_index);
    var release_count: usize = 0;
    const spy = struct {
        fn release(ctx: ?*anyopaque, _: u32) void {
            const count: *usize = @ptrCast(@alignCast(ctx.?));
            count.* += 1;
        }
    };
    releaseRejectedRxDescriptor(incoming, @ptrCast(&release_count), spy.release);

    const later = ShmDescriptor{ .conn_id = 12, .buf_index = 6, .offset = 0, .len = 64, .flags = 0 };
    try testing.expect(!appendRxDescriptor(&c, later, testing.allocator));
    releaseRejectedRxDescriptor(later, @ptrCast(&release_count), spy.release);
    try testing.expectEqual(@as(usize, 1), c.rx_descs.items.len);
    try testing.expectEqual(@as(usize, 2), release_count);
    releaseRejectedRxDescriptor(.{ .conn_id = 12, .buf_index = 7, .offset = 0, .len = 0, .flags = 0 }, @ptrCast(&release_count), spy.release);
    try testing.expectEqual(@as(usize, 2), release_count);
}

test "event_queue: ERR allocation fallback has one slot per live connection without a fixed queue limit" {
    worker_epoll.initTestWorkers();
    var connections: [130]conn.Connection = undefined;
    var inserted: usize = 0;
    defer for (connections[0..inserted]) |*c| {
        _ = conn.removeConn(c.conn_id);
    };
    var failing = std.testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    for (&connections, 0..) |*c, index| {
        const id: u64 = 0x10000 + index;
        c.* = .{ .conn_id = id, .state = .closed, .rx_failed = true, .rx_eventfd = -1, .tx_eventfd = -1, .rx_descs = .empty, .mutex = .{} };
        try conn.putConn(id, c);
        inserted += 1;
        try std.testing.expectError(error.OutOfMemory, enqueueLocalEventNoWakeWithAllocator(0, .{ .typ = .err, .conn_id = id }, failing.allocator()));
        try std.testing.expect(conn.markPendingRxError(id, 0));
        try std.testing.expect(!conn.markPendingRxError(id, 0));
    }
    var seen = [_]bool{false} ** connections.len;
    for (0..connections.len) |_| {
        const event = dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
        try std.testing.expectEqual(EventType.err, event.typ);
        const index = event.conn_id.? - 0x10000;
        try std.testing.expect(index < seen.len);
        try std.testing.expect(!seen[index]);
        seen[index] = true;
    }
    try std.testing.expect(dequeueLocalEvent(0) == null);
    // 关闭未投递的失败会在池复用前清除其标记。
    try std.testing.expect(conn.markPendingRxError(connections[0].conn_id, 0));
    _ = conn.removeConn(connections[0].conn_id);
    try std.testing.expect(dequeueLocalEvent(0) == null);
}

test "event_queue: real SHM ring drain returns rejected OOM descriptors exactly once" {
    const testing = std.testing;
    const path = "/dev/shm/zlcore_rx_oom_ring_test";
    var pool = try zabi.shm_pool.ShmPool.createOrOpen(path, 8, 64, 16, true);
    defer {
        pool.unlink();
        pool.close();
    }
    const saved = .{
        shm.default_context.pool_header,
        shm.default_context.rx_ring,
        shm.default_context.ref_counts,
        shm.default_context.free_stack,
        shm.default_context.rx_sub_rings,
        shm.default_context.udp_rx_sub_rings,
        shm.default_context.shard_count,
    };
    const saved_state = runtime.default_runtime.init_state.load(.acquire);
    defer {
        shm.default_context.pool_header = saved[0];
        shm.default_context.rx_ring = saved[1];
        shm.default_context.ref_counts = saved[2];
        shm.default_context.free_stack = saved[3];
        shm.default_context.rx_sub_rings = saved[4];
        shm.default_context.udp_rx_sub_rings = saved[5];
        shm.default_context.shard_count = saved[6];
        runtime.default_runtime.init_state.store(saved_state, .release);
    }
    shm.default_context.pool_header = pool.header;
    shm.default_context.rx_ring = pool.rx_ring.ptr;
    shm.default_context.ref_counts = pool.ref_counts.ptr;
    shm.default_context.free_stack = pool.free_stack.ptr;
    shm.default_context.rx_sub_rings = pool.rx_sub_rings.ptr;
    shm.default_context.udp_rx_sub_rings = pool.udp_rx_sub_rings.ptr;
    shm.default_context.shard_count = pool.header.shard_count;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    worker_epoll.initTestWorkers();
    const id: u64 = 0xAABB;
    var c = conn.Connection{ .conn_id = id, .state = .connected, .rx_eventfd = -1, .tx_eventfd = -1, .rx_descs = .empty, .mutex = .{} };
    const storage = try std.heap.c_allocator.alloc(ShmDescriptor, 1);
    storage[0] = .{ .conn_id = id, .buf_index = 1, .offset = 0, .len = 8, .flags = 0 };
    c.rx_descs = .fromOwnedSlice(storage);
    defer c.rx_descs.deinit(std.heap.c_allocator);
    try conn.putConnCached(id, &c);
    defer _ = conn.removeConnCached(id);
    // 第二次保留引用使归还不进入客户端本地
    // magazine，从而由实际共享引用计数证明每条记录只释放一次。
    for (1..4) |index| pool.ref_counts[index].store(2, .release);
    for (2..4) |index| try testing.expect(pool.rxPushShard(0, .{
        .conn_id = id,
        .buf_index = @intCast(index),
        .offset = 0,
        .len = 8,
        .flags = 0,
    }));
    var failing = testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    const before = g_rx_queue_oom_count.load(.monotonic);
    try testing.expectEqual(@as(usize, 2), drainRxRingForWorkerWithAllocators(0, failing.allocator(), failing.allocator()));
    try testing.expectEqual(before + 1, g_rx_queue_oom_count.load(.monotonic));
    try testing.expect(c.rx_failed);
    try testing.expectEqual(@as(usize, 1), c.rx_descs.items.len);
    try testing.expectEqual(@as(u32, 2), pool.ref_counts[1].load(.acquire));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[2].load(.acquire));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[3].load(.acquire));
    const event = dequeueLocalEvent(0) orelse return error.ExpectedErrorEvent;
    try testing.expectEqual(EventType.err, event.typ);
    try testing.expectEqual(@as(?u64, id), event.conn_id);
    try testing.expect(dequeueLocalEvent(0) == null);
    try testing.expectEqual(@as(usize, 0), drainRxRingForWorkerWithAllocators(0, failing.allocator(), failing.allocator()));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[2].load(.acquire));
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[3].load(.acquire));
    releaseShmBuffer(null, c.rx_descs.items[0].buf_index);
    try testing.expectEqual(@as(u32, 1), pool.ref_counts[1].load(.acquire));
}

// ============================================================================
// P1-4 盲区确定性单测（2026-10-27 第二轮评估）
// ============================================================================

test "event_queue: local event queue round-trips FIFO and resets cursor after full drain" {
    const testing = std.testing;
    const w: u16 = 0;
    const actual = runtime.getActualWorkerIdIn(&runtime.default_runtime, w);
    const ws = &worker_epoll.g_worker_states[actual % worker_epoll.g_worker_states.len];

    // 清空残留（含上一轮可能留下的 pending ERR 标记，避免兜底路径污染首条断言）。
    _ = conn.takePendingRxError(actual);
    while (dequeueLocalEvent(w) != null) {}

    try enqueueLocalEventNoWake(w, .{ .typ = .recv_ready, .conn_id = 97001 });
    try enqueueLocalEventNoWake(w, .{ .typ = .send_ready, .conn_id = 97002 });

    const e1 = dequeueLocalEvent(w) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(EventType.recv_ready, e1.typ);
    try testing.expectEqual(@as(u64, 97001), e1.conn_id.?);
    const e2 = dequeueLocalEvent(w) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 97002), e2.conn_id.?);

    // 队列排空：head 追平 len → 触发 clearRetainingCapacity 压实并复位游标，
    // 随后走 takePendingRxError 兜底（未标记 → null）。
    try testing.expectEqual(@as(?SocketEvent, null), dequeueLocalEvent(w));
    try testing.expectEqual(@as(usize, 0), ws.event_head);
    try testing.expectEqual(@as(usize, 0), ws.event_queue.items.len);

    // 压实后仍可继续收放（游标复位没有破坏队列复用）。
    try enqueueLocalEventNoWake(w, .{ .typ = .closed, .conn_id = 97003 });
    const e3 = dequeueLocalEvent(w) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 97003), e3.conn_id.?);
    _ = conn.takePendingRxError(actual);
    while (dequeueLocalEvent(w) != null) {}
}

test "event_queue: SHM control edges retain the ring suffix and retry in order" {
    const testing = std.testing;
    var path_buffer: [96]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buffer, "/dev/shm/zlcore_control_edge_retry_{d}", .{std.os.linux.getpid()});
    var pool = try zabi.shm_pool.ShmPool.createOrOpen(path, 8, 64, 16, true);
    defer {
        pool.unlink();
        pool.close();
    }
    const saved_header = shm.default_context.pool_header;
    const saved_ring = shm.default_context.rx_ring;
    const saved_rx_sub_rings = shm.default_context.rx_sub_rings;
    const saved_udp_sub_rings = shm.default_context.udp_rx_sub_rings;
    const saved_shard_count = shm.default_context.shard_count;
    const saved_state = runtime.default_runtime.init_state.load(.acquire);
    defer {
        shm.default_context.pool_header = saved_header;
        shm.default_context.rx_ring = saved_ring;
        shm.default_context.rx_sub_rings = saved_rx_sub_rings;
        shm.default_context.udp_rx_sub_rings = saved_udp_sub_rings;
        shm.default_context.shard_count = saved_shard_count;
        runtime.default_runtime.init_state.store(saved_state, .release);
    }
    shm.default_context.pool_header = pool.header;
    shm.default_context.rx_ring = pool.rx_ring.ptr;
    shm.default_context.rx_sub_rings = pool.rx_sub_rings.ptr;
    shm.default_context.udp_rx_sub_rings = pool.udp_rx_sub_rings.ptr;
    shm.default_context.shard_count = pool.header.shard_count;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    worker_epoll.initTestWorkers();

    const id: u64 = 0xAABB;
    const worker = conn.eventQueueProjection(id);
    const actual = runtime.getActualWorkerIdIn(&runtime.default_runtime, worker);
    const ws = &worker_epoll.g_worker_states[actual % worker_epoll.g_worker_states.len];
    defer ws.event_queue.deinit(std.heap.c_allocator);
    for ([_]u32{ ShmDescriptor.FLAG_CONNECTED, ShmDescriptor.FLAG_SEND_READY }) |flag| {
        try testing.expect(pool.rxPushShard(0, .{ .conn_id = id, .buf_index = 0, .offset = 0, .len = 0, .flags = flag }));
    }
    var failing = testing.FailingAllocator.init(std.heap.c_allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    const blocked = drainRxRingDetailed(worker, std.heap.c_allocator, failing.allocator());
    try testing.expectEqual(@as(usize, 0), blocked.consumed);
    try testing.expect(blocked.control_retry);
    try testing.expect(shm.rxRingHasPending());
    try testing.expect(dequeueLocalEvent(worker) == null);
    const retried = drainRxForWait(worker);
    try testing.expectEqual(@as(usize, 2), retried.consumed);
    try testing.expect(!retried.control_retry);
    try testing.expectEqual(EventType.connected, (dequeueLocalEvent(worker) orelse return error.ExpectedConnected).typ);
    try testing.expectEqual(EventType.send_ready, (dequeueLocalEvent(worker) orelse return error.ExpectedSendReady).typ);
    try testing.expect(dequeueLocalEvent(worker) == null);
    try testing.expect(!shm.rxRingHasPending());
}
