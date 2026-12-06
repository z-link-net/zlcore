// ipc_client_accept.zig — 从 ipc_client.zig 拆分出的连接接受与批量 accept 数据路径。

const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const pending_rx = @import("pending_rx.zig");
const close_queue = @import("close_queue.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const parent = @import("ipc_client.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;

const AcceptConnReq = zabi.ipc.AcceptConnReq;
const AcceptConnResp = zabi.ipc.AcceptConnResp;
const AcceptBatchReq = zabi.ipc.AcceptBatchReq;
const AcceptBatchResp = zabi.ipc.AcceptBatchResp;

pub fn invalidateAcceptConnectionIn(zlctx: *ZlstackContext, c: *ipc.IpcConnection) void {
    // The main UDS connection owns registration, bind, connect, and async
    // events. Only retire a dedicated accept connection here; losing it must
    // never tear down the App or the physical IO plane.
    if (c == &zlctx.ipc_ctx.ipc_connections[0]) return;
    const fd = c.uds_fd;
    if (fd >= 0) {
        ipc.connEpollDel(c, fd);
        _ = std.os.linux.close(fd);
    }
    if (c.backend_epoll_fd >= 0) _ = std.os.linux.close(c.backend_epoll_fd);
    if (c.queue_eventfd >= 0) _ = std.os.linux.close(c.queue_eventfd);
    c.uds_fd = -1;
    c.ipc_connected = false;
    c.backend_epoll_fd = -1;
    c.queue_eventfd = -1;
}

pub fn invalidateAcceptConnection(c: *ipc.IpcConnection) void {
    invalidateAcceptConnectionIn(default_zlstack_context, c);
}

/// Pick the best IpcConnection for an accept_conn IPC call.
/// Uses round-robin across available connections (all have per-conn epoll).
/// Connections index 1..N have their own backend_epoll_fd; index 0 is main.
fn pickAcceptConnIn(zlctx: *ZlstackContext) *ipc.IpcConnection {
    const count = zlctx.ipc_ctx.ipc_connection_count;
    if (count <= 1) return &zlctx.ipc_ctx.ipc_connections[0];
    // Pick exclusively from dedicated accept connections 1..(count-1).
    // Connection 0 is reserved for main waitOn epoll & control transactions.
    const dedicated_count = count - 1;
    const start = zlctx.ipc_ctx.accept_conn_rr.fetchAdd(1, .monotonic) % @as(u32, @intCast(dedicated_count));
    for (0..dedicated_count) |offset| {
        const idx = 1 + ((@as(usize, @intCast(start)) + offset) % dedicated_count);
        const c = &zlctx.ipc_ctx.ipc_connections[idx];
        if (c.ipc_connected and c.uds_fd >= 0 and c.backend_epoll_fd >= 0) return c;
    }
    // A transiently lost accept pool is recoverable through the main UDS
    // connection. The next process initialization can repopulate the pool.
    return &zlctx.ipc_ctx.ipc_connections[0];
}

fn pickAcceptConn() *ipc.IpcConnection {
    return pickAcceptConnIn(default_zlstack_context);
}

fn issueAcceptConnIn(zlctx: *ZlstackContext, req: AcceptConnReq, rx_fd_out: *i32, tx_fd_out: *i32) !AcceptConnResp {
    var c = pickAcceptConnIn(zlctx);
    return parent.issueIpcCommandOnConnIn(zlctx, c, AcceptConnResp, .accept_conn, req, rx_fd_out, tx_fd_out) catch |err| {
        if (c != &zlctx.ipc_ctx.ipc_connections[0]) {
            invalidateAcceptConnectionIn(zlctx, c);
            c = &zlctx.ipc_ctx.ipc_connections[0];
            return parent.issueIpcCommandOnConnIn(zlctx, c, AcceptConnResp, .accept_conn, req, rx_fd_out, tx_fd_out) catch return err;
        }
        return err;
    };
}

fn issueAcceptConn(req: AcceptConnReq, rx_fd_out: *i32, tx_fd_out: *i32) !AcceptConnResp {
    return issueAcceptConnIn(default_zlstack_context, req, rx_fd_out, tx_fd_out);
}

pub fn acceptIn(zlctx: *ZlstackContext, listener_id: u64) !u64 {
    return acceptOnIn(zlctx, listener_id, conn.eventQueueProjectionIn(zlctx.conn_ctx, listener_id));
}

pub fn accept(listener_id: u64) !u64 {
    return acceptIn(default_zlstack_context, listener_id);
}

pub fn acceptOnIn(zlctx: *ZlstackContext, listener_id: u64, _worker_id: u16) !u64 {
    _ = _worker_id;
    // P0-PERF: Use per-connection parallel IPC path for accept_conn.
    // Instead of acquiring the global control_mutex and serializing on uds_fd,
    // pick an IpcConnection via round-robin — each has its own mutex,
    // allowing up to ipc_connection_count (≤4) concurrent accept() calls.
    if (zlctx.ipc_ctx.ipc_connection_count == 0 or zlctx.ipc_ctx.uds_fd == -1) return error.NotConnected;
    const req = AcceptConnReq{ .listener_id = listener_id };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try issueAcceptConnIn(zlctx, req, &rx_fd, &tx_fd);
    errdefer {
        ipc.epollDelIn(zlctx.ipc_ctx, rx_fd);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
    }
    if (resp.status != 0) return parent.mapIpcError(resp.status);

    // P0-PERF: 用全局 atomic 计数器做 round-robin 分配 owner worker。
    // 原 hash(conn_id) 方案在 opaque token 顺序递增时只命中 2 个 bucket
    // （WORKER_PATH_DIAG: 70% 流量集中在 worker 0/3）。
    // accept 低频（1000 conns ≈ 20k accept/s），atomic CAS 开销可忽略。
    var mixed = zlctx.runtime_ctx.conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
    mixed ^= mixed >> 17;
    mixed ^= mixed >> 31;
    const total_workers = @max(zlctx.runtime_ctx.registered_worker_count.load(.acquire), @max(zlctx.runtime_ctx.worker_count, 1));
    const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(total_workers)));

    const c = conn.allocConnIn(zlctx.conn_ctx) catch {
        zlctx.close_queue_ctx.enqueue(resp.conn_id);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
        rx_fd = -1;
        tx_fd = -1;
        return error.OutOfMemory;
    };
    c.conn_id = resp.conn_id;
    c.setState(.connected);
    c.rx_eventfd = rx_fd;
    c.tx_eventfd = tx_fd;
    c.partial_desc = null;
    c.mutex = .{};
    c.ipc_owned = true;
    c.owner_worker_id = conn_owner;

    if (rx_fd < 0 or tx_fd < 0) {
        std.log.warn("ZLCORE accept: missing eventfds for conn_id={} rx_fd={} tx_fd={}", .{ resp.conn_id, rx_fd, tx_fd });
    } else {
        worker_epoll.connEpollAddOwnerIn(zlctx.worker_ctx, conn_owner, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
            _ = std.os.linux.close(rx_fd);
            _ = std.os.linux.close(tx_fd);
            rx_fd = -1;
            tx_fd = -1;
            c.rx_eventfd = -1;
            c.tx_eventfd = -1;
            conn.releaseConnIn(zlctx.conn_ctx, c);
            zlctx.close_queue_ctx.enqueue(resp.conn_id);
            return err;
        };
    }
    conn.putConnCachedIn(zlctx.conn_ctx, resp.conn_id, c) catch |err| {
        if (rx_fd >= 0) {
            worker_epoll.connEpollDelOwnerIn(zlctx.worker_ctx, conn_owner, rx_fd);
            _ = std.os.linux.close(rx_fd);
        }
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
        rx_fd = -1;
        tx_fd = -1;
        c.rx_eventfd = -1;
        c.tx_eventfd = -1;
        conn.releaseConnIn(zlctx.conn_ctx, c);
        zlctx.close_queue_ctx.enqueue(resp.conn_id);
        return err;
    };
    rx_fd = -1;
    tx_fd = -1;
    if (pending_rx.hasPendingRxIn(zlctx.pending_rx_ctx, resp.conn_id)) {
        pending_rx.replayPendingRxForConnIn(zlctx.pending_rx_ctx, resp.conn_id);
    }
    runtime.recordAcceptActivityIn(zlctx.runtime_ctx);
    return resp.conn_id;
}

pub fn acceptOn(listener_id: u64, _worker_id: u16) !u64 {
    return acceptOnIn(default_zlstack_context, listener_id, _worker_id);
}

pub inline fn hasPendingAcceptsIn(zlctx: *ZlstackContext) bool {
    if (zlctx.shm_ctx.control_shm) |ctrl| {
        return ctrl.getAcceptDepth() > 0;
    }
    return false;
}

pub inline fn hasPendingAccepts() bool {
    return hasPendingAcceptsIn(default_zlstack_context);
}

pub inline fn peekPendingAcceptListenerIdIn(zlctx: *ZlstackContext) ?u64 {
    if (zlctx.shm_ctx.control_shm) |ctrl| {
        return ctrl.peekAcceptListenerId();
    }
    return null;
}

pub inline fn peekPendingAcceptListenerId() ?u64 {
    return peekPendingAcceptListenerIdIn(default_zlstack_context);
}

/// 安装一条已从 SHM accept 环弹出的连接到本地连接缓存（新旧两条 accept
/// 路径共用）。所有失败路径统一以 enqueuePendingClose 补偿：daemon 侧连接
/// 已弹出且不会有人再本地承载，不投递 close 就会成为无人清理的孤儿连接。
/// 返回安装是否成功；调用方只把成功的 conn_id 压实写入 out_conns 并计入返回值。
inline fn installShmAcceptedConnIn(zlctx: *ZlstackContext, conn_id: u64, queue_id: u16) bool {
    var mixed = zlctx.runtime_ctx.conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
    mixed ^= mixed >> 17;
    mixed ^= mixed >> 31;
    const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(@max(zlctx.runtime_ctx.worker_count, 1))));

    const c = conn.allocConnIn(zlctx.conn_ctx) catch {
        // OOM: 环上已弹出的 daemon 侧连接无法本地承载，异步 close 回收。
        zlctx.close_queue_ctx.enqueue(conn_id);
        return false;
    };
    c.conn_id = conn_id;
    c.setState(.connected);
    c.rx_eventfd = -1;
    c.tx_eventfd = zlctx.ipc_ctx.app_tx_eventfd;
    c.partial_desc = null;
    c.mutex = .{};
    c.ipc_owned = true;
    c.owner_worker_id = conn_owner;
    c.queue_id = @intCast(queue_id);
    conn.putConnCachedIn(zlctx.conn_ctx, conn_id, c) catch {
        conn.releaseConnIn(zlctx.conn_ctx, c);
        // 此前只 releaseConn：本地不再持有该连接，daemon 侧连接成为无主孤儿。
        zlctx.close_queue_ctx.enqueue(conn_id);
        return false;
    };
    if (pending_rx.hasPendingRxIn(zlctx.pending_rx_ctx, conn_id)) {
        pending_rx.replayPendingRxForConnIn(zlctx.pending_rx_ctx, conn_id);
    }
    return true;
}

pub fn acceptBatchIn(zlctx: *ZlstackContext, listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    return acceptBatchImplIn(zlctx, listener_id, max_count, out_conns, true);
}

pub fn acceptBatch(listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    return acceptBatchIn(default_zlstack_context, listener_id, max_count, out_conns);
}

/// The Poller deadline covers readiness waiting, so its SHM path cannot
/// enter a synchronous UDS accept when a wake hint has no queued connection.
pub fn acceptBatchLocalIn(zlctx: *ZlstackContext, listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    return acceptBatchImplIn(zlctx, listener_id, max_count, out_conns, false);
}

pub fn acceptBatchLocal(listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    return acceptBatchLocalIn(default_zlstack_context, listener_id, max_count, out_conns);
}

fn acceptBatchImplIn(zlctx: *ZlstackContext, listener_id: u64, max_count: usize, out_conns: []u64, allow_ipc: bool) !usize {
    zlctx.ipc_ctx.accept_batch_mutex.lock();
    defer zlctx.ipc_ctx.accept_batch_mutex.unlock();

    if (zlctx.ipc_ctx.ipc_connection_count == 0 or zlctx.ipc_ctx.uds_fd == -1) return error.NotConnected;
    const want: u32 = @intCast(@min(max_count, zabi.ipc.ACCEPT_BATCH_MAX));

    // 方案 01: 优先尝试从 AppControlShm 无锁弹出就绪连接（完全绕开 UDS IPC）
    if (zlctx.shm_ctx.control_shm) |ctrl| {
        var entries: [zabi.ipc.ACCEPT_BATCH_MAX]zabi.AppAcceptEntry = undefined;
        const depth_before = ctrl.getAcceptDepth();
        // Keep the shared FIFO head routed to its owning listener. A batch
        // notification is only a wake hint; the ring entry is authoritative.
        const popped = ctrl.popAcceptBatchForListener(listener_id, entries[0..want]);
        if (popped == 0 and depth_before > 0) return error.ListenerMismatch;
        if (popped > 0) {
            var installed: usize = 0;
            for (entries[0..popped]) |e| {
                // 只有安装成功才写入 out_conns：失败槽位已被补偿 close，
                // 绝不进入返回值（此前返回 popped 会把失败连接上报为成功）。
                if (installShmAcceptedConnIn(zlctx, e.conn_id, e.queue_id)) {
                    out_conns[installed] = e.conn_id;
                    installed += 1;
                }
            }
            if (installed > 0) {
                _ = stats.g_accept_from_control_ring.fetchAdd(installed, .monotonic);
                runtime.recordAcceptActivityIn(zlctx.runtime_ctx);
                return installed;
            }
            // 全部安装失败（补偿 close 已投递）：落入后续路径取新连接，而非返回幽灵计数。
        }
    }

    // P0-PERF: 其次尝试从旧版 SHM Accept Ring 无锁弹出就绪连接
    if (zlctx.ipc_ctx.app_rx_eventfd >= 0 and zlctx.shm_ctx.accept_ring != null) {
        var slots: [zabi.ipc.ACCEPT_BATCH_MAX]shm.ShmAcceptSlot = undefined;
        const popped = shm.poolAcceptPopBatch(slots[0..want]);
        if (popped > 0) {
            var installed: usize = 0;
            for (slots[0..popped]) |s| {
                if (installShmAcceptedConnIn(zlctx, s.conn_id, s.queue_id)) {
                    out_conns[installed] = s.conn_id;
                    installed += 1;
                }
            }
            if (installed > 0) {
                _ = stats.g_accept_from_shm_ring.fetchAdd(installed, .monotonic);
                runtime.recordAcceptActivityIn(zlctx.runtime_ctx);
                return installed;
            }
            // 全部安装失败：继续走 UDS 命令路径。
        }
    }

    if (!allow_ipc) return 0;
    const req = AcceptBatchReq{ .listener_id = listener_id, .max_count = want };
    var record = try issueAcceptBatchIn(zlctx, req);
    defer record.closeFds();
    if (record.payload_len != @sizeOf(AcceptBatchResp)) return error.InvalidResponse;
    const resp: *align(1) const AcceptBatchResp = @ptrCast(record.payload[0..@sizeOf(AcceptBatchResp)].ptr);
    if (resp.status != 0) return parent.mapIpcError(resp.status);
    const count: usize = @min(@as(usize, resp.count), @min(want, zabi.ipc.ACCEPT_BATCH_MAX));
    const is_shared_channel = (record.fd_count == 0 and zlctx.ipc_ctx.app_rx_eventfd >= 0);
    if (!is_shared_channel and record.fd_count != 2 * count) return error.InvalidResponse;

    var installed: usize = 0;
    errdefer {
        // 部分成功：释放已建立但尚未返回的连接，保持资源守恒。
        while (installed > 0) {
            installed -= 1;
            if (conn.getConnIn(zlctx.conn_ctx, out_conns[installed])) |c| {
                c.mutex.lock();
                if (c.rx_eventfd >= 0) {
                    worker_epoll.connEpollDelOwnerIn(zlctx.worker_ctx, c.owner_worker_id, c.rx_eventfd);
                    _ = std.os.linux.close(c.rx_eventfd);
                }
                if (c.tx_eventfd >= 0 and c.tx_eventfd != zlctx.ipc_ctx.app_tx_eventfd) _ = std.os.linux.close(c.tx_eventfd);
                c.mutex.unlock();
                _ = conn.removeConnCachedIn(zlctx.conn_ctx, out_conns[installed]);
                conn.releaseConnIn(zlctx.conn_ctx, c);
            }
        }
    }
    for (0..count) |i| {
        const conn_id = resp.conn_ids[i];
        var rx_fd: i32 = -1;
        var tx_fd: i32 = zlctx.ipc_ctx.app_tx_eventfd;
        if (!is_shared_channel) {
            rx_fd = record.fds[2 * i];
            tx_fd = record.fds[2 * i + 1];
            record.fds[2 * i] = -1;
            record.fds[2 * i + 1] = -1;
        }
        out_conns[i] = conn_id;

        var mixed = zlctx.runtime_ctx.conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
        mixed ^= mixed >> 17;
        mixed ^= mixed >> 31;
        const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(@max(zlctx.runtime_ctx.worker_count, 1))));

        const c = conn.allocConnIn(zlctx.conn_ctx) catch |err| {
            // OOM: daemon 侧该连接已建立（eventfds 已送达本进程），通过 close
            // 队列异步回收（record.closeFds() 由 defer 兜底清理未安装的 fd）。
            // 保持失败前缀语义：返回错误后调用方下轮重试。
            zlctx.close_queue_ctx.enqueue(conn_id);
            return err;
        };
        var conn_installed = false;
        errdefer if (!conn_installed) {
            conn.releaseConnIn(zlctx.conn_ctx, c);
        };
        c.conn_id = conn_id;
        c.setState(.connected);
        c.rx_eventfd = rx_fd;
        c.tx_eventfd = tx_fd;
        c.partial_desc = null;
        c.mutex = .{};
        c.ipc_owned = true;
        c.owner_worker_id = conn_owner;
        c.queue_id = resp.queue_ids[i];
        if (!is_shared_channel) {
            if (rx_fd < 0 or tx_fd < 0) {
                std.log.warn("ZLCORE acceptBatch: missing eventfds for conn_id={} rx_fd={} tx_fd={}", .{ conn_id, rx_fd, tx_fd });
            } else {
                worker_epoll.connEpollAddOwnerIn(zlctx.worker_ctx, conn_owner, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
                    _ = std.os.linux.close(rx_fd);
                    _ = std.os.linux.close(tx_fd);
                    rx_fd = -1;
                    tx_fd = -1;
                    return err;
                };
            }
        }
        try conn.putConnCachedIn(zlctx.conn_ctx, conn_id, c);
        conn_installed = true;
        rx_fd = -1;
        tx_fd = -1;
        installed += 1;
        if (pending_rx.hasPendingRxIn(zlctx.pending_rx_ctx, conn_id)) {
            pending_rx.replayPendingRxForConnIn(zlctx.pending_rx_ctx, conn_id);
        }
    }
    if (count > 0) {
        _ = stats.g_accept_from_uds.fetchAdd(count, .monotonic);
        runtime.recordAcceptActivityIn(zlctx.runtime_ctx);
    }
    return count;
}

/// 在指定 accept 连接上执行一次批量 accept IPC，返回原始 IpcRecord（调用方负责 closeFds）。
fn issueAcceptBatchIn(zlctx: *ZlstackContext, req: AcceptBatchReq) !ipc.IpcRecord {
    var c = pickAcceptConnIn(zlctx);
    return issueAcceptBatchOnConnIn(zlctx, c, req) catch |err| {
        // P0-PERF 2026-09-01: 锁被其他 worker 持有（并发 accept 池忙）时
        // 快速失败，不自旋。daemon 在 batch 处理后若仍有 pending 会 re-notify，
        // app 下轮 waitOn 会再次尝试，不会丢连接。
        if (err == error.WouldBlock) return err;
        if (c != &zlctx.ipc_ctx.ipc_connections[0]) {
            invalidateAcceptConnectionIn(zlctx, c);
            c = &zlctx.ipc_ctx.ipc_connections[0];
            return issueAcceptBatchOnConnIn(zlctx, c, req) catch return err;
        }
        return err;
    };
}

fn issueAcceptBatchOnConnIn(zlctx: *ZlstackContext, c: *ipc.IpcConnection, req: AcceptBatchReq) !ipc.IpcRecord {
    if (!zlctx.ipc_ctx.ipc_connected or c.uds_fd < 0) return error.NotConnected;
    if (c.backend_epoll_fd < 0 or c.uds_fd == zlctx.ipc_ctx.uds_fd) {
        return issueAcceptBatchMainIn(zlctx, req);
    }
    // P0-PERF 2026-09-01: tryLock 而非阻塞 lock。8 worker 抢 3-4 个 accept
    // IPC 连接锁时，阻塞自旋曾占 ~48% CPU（perf 实测 Mutex.lock）。批量 accept
    // 一次取多个连接，单 worker 即可排空 listener，其他 worker 快速失败即可。
    if (!c.mutex.tryLock()) return error.WouldBlock;
    defer c.mutex.unlock();

    var pending = parent.PendingCommand{ .expected_type = .accept_conn_batch };
    ipc.sendIpcRecord(c.uds_fd, .accept_conn_batch, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueAcceptBatchOnConn: UDS send failed err={any}; invalidating accept connection", .{err});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnectionIn(zlctx, c);
        }
        return err;
    };
    parent.waitForIpcResponseOnConn(c, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueAcceptBatchOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnectionIn(zlctx, c);
        }
        return err;
    };
    const record = pending.takeResponse() orelse return error.MissingResponse;
    return record;
}

/// 主 UDS 连接上的批量 accept（并发 accept 池不可用时的兜底路径）。
fn issueAcceptBatchMainIn(zlctx: *ZlstackContext, req: AcceptBatchReq) !ipc.IpcRecord {
    if (!zlctx.ipc_ctx.ipc_connected or !parent.isUdsFdIn(zlctx.ipc_ctx, zlctx.ipc_ctx.uds_fd)) return error.NotConnected;
    var pending = parent.PendingCommand{ .expected_type = .accept_conn_batch };
    // P0-fix: 槽位被占用是"控制面繁忙"，不是"未连接"；错误类型混淆会让
    // 上层把瞬态竞争当断连处理。
    if (!parent.claimInFlightIn(zlctx.ipc_ctx, &pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        parent.releaseInFlightIn(zlctx.ipc_ctx);
    }
    ipc.sendIpcRecord(zlctx.ipc_ctx.uds_fd, .accept_conn_batch, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.err("issueAcceptBatchMain: UDS send failed err={any}; closing session (daemon likely restarted)", .{err});
            parent.closeIpcConnectionIn(zlctx);
        }
        return err;
    };
    parent.waitForIpcResponseIn(zlctx, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueAcceptBatchMain: received EOF, closing UDS connection", .{});
            parent.closeIpcConnectionIn(zlctx);
        }
        return err;
    };
    const record = pending.takeResponse() orelse return error.MissingResponse;
    return record;
}
