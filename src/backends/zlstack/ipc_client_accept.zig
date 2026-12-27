//! 从 ipc_client.zig 拆分出的连接接受与批量 accept 数据路径。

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
const event_queue = @import("event_queue.zig");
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
    // 主 UDS 连接负责注册、绑定、连接与异步
    // 事件。此处只退役专用 accept 连接；丢失它绝不能
    // 拆除 App 或物理 IO 面。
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

/// 为 accept_conn IPC 调用挑选最合适的 IpcConnection。
/// 在可用连接间轮询（均拥有每连接 epoll）。
/// 索引 1..N 的连接拥有自己的 backend_epoll_fd；索引 0 为主连接。
fn pickAcceptConnIn(zlctx: *ZlstackContext) *ipc.IpcConnection {
    const count = zlctx.ipc_ctx.ipc_connection_count;
    if (count <= 1) return &zlctx.ipc_ctx.ipc_connections[0];
    // 只从专用 accept 连接 1..(count-1) 中挑选。
    // 连接 0 保留给主 waitOn epoll 与控制事务。
    const dedicated_count = count - 1;
    const start = zlctx.ipc_ctx.accept_conn_rr.fetchAdd(1, .monotonic) % @as(u32, @intCast(dedicated_count));
    for (0..dedicated_count) |offset| {
        const idx = 1 + ((@as(usize, @intCast(start)) + offset) % dedicated_count);
        const c = &zlctx.ipc_ctx.ipc_connections[idx];
        if (c.ipc_connected and c.uds_fd >= 0 and c.backend_epoll_fd >= 0) return c;
    }
    // 暂时丢失的 accept 池可通过主 UDS 连接恢复。
    // 下次进程初始化可重新填充该池。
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
    return acceptOnIn(zlctx, listener_id, conn.eventQueueProjectionIn(zlctx.conn_ctx, listener_id)) catch |err| {
        // 单连接 accept 同样走位图领取：被锁竞争顶回时重新挂起，避免丢信号。
        if (err == error.WouldBlock and hasPendingAcceptsIn(zlctx)) {
            event_queue.markPendingAcceptIn(zlctx, listener_id);
        }
        return err;
    };
}

pub fn accept(listener_id: u64) !u64 {
    return acceptIn(default_zlstack_context, listener_id);
}

pub fn acceptOnIn(zlctx: *ZlstackContext, listener_id: u64, _worker_id: u16) !u64 {
    _ = _worker_id;
    // P0-PERF: accept_conn 使用每连接并行 IPC 路径。
    // 不再获取全局 control_mutex 并在 uds_fd 上串行化，
    // 而是通过轮询挑选 IpcConnection——各自拥有互斥锁，
    // 允许最多 ipc_connection_count（≤4）个并发 accept() 调用。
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
    // legacy accept_conn 响应不携带 AppShard；非不透明物理句柄可直接解码，
    // 不透明 App 句柄回退 shard 0（SHM accept 环路径携带权威 entry.shard_id）。
    const shard_count_on = shm.shardCountIn(zlctx.shm_ctx);
    const decoded_shard = zabi.Handle.decodeShard(resp.conn_id);
    c.shard_id = if (shard_count_on > 0 and decoded_shard < shard_count_on) decoded_shard else 0;
    if (zlctx.ipc_ctx.peer_passthrough_supported.load(.acquire)) {
        c.setPeerFromAbi(resp.peer_family, resp.peer_ip4, resp.peer_port, resp.peer_ip6, resp.generation);
    }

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
    if (event_queue.pendingAcceptCount() > 0) return true;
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
inline fn installShmAcceptedConnIn(zlctx: *ZlstackContext, entry: zabi.shm_control.AppAcceptEntry) bool {
    const conn_id = entry.conn_id;
    const queue_id = entry.queue_id;
    const total_workers_u64: u64 = @max(zlctx.runtime_ctx.registered_worker_count.load(.acquire), @max(zlctx.runtime_ctx.worker_count, 1));
    const total_workers: u16 = @intCast(total_workers_u64);
    const shard_count = shm.shardCountIn(zlctx.shm_ctx);
    const conn_owner: u16 = blk: {
        // 连接归属与 daemon 的 app shard（= SHM RX 子环编号）对齐：
        // worker 数 ≤ shard 数时令 owner = shard_id % worker_count，使该连接的
        // RX 描述符落在 owner 自己的子环/本地事件队列上，避免跨 worker
        // queue_eventfd 唤醒与事件转交（实测约 47k/s 的 eventfd 写）。
        // worker 多于 shard 时保留 round-robin 维持负载均衡。
        if (shard_count > 0 and total_workers_u64 <= shard_count) {
            break :blk @intCast(@as(usize, entry.shard_id) % @as(usize, total_workers));
        }
        var mixed = zlctx.runtime_ctx.conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
        mixed ^= mixed >> 17;
        mixed ^= mixed >> 31;
        break :blk @intCast(mixed % total_workers_u64);
    };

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
    c.shard_id = entry.shard_id;
    c.queue_id = @intCast(queue_id);
    if (zlctx.ipc_ctx.peer_passthrough_supported.load(.acquire)) {
        switch (entry.remote_addr.family) {
            .inet => if (entry.remote_addr.addr.v4 != 0)
                c.setPeerFromAbi(2, entry.remote_addr.addr.v4, entry.remote_addr.port, [_]u8{0} ** 16, entry.peerGeneration()),
            .inet6 => c.setPeerFromAbi(10, 0, entry.remote_addr.port, entry.remote_addr.addr.v6, entry.peerGeneration()),
            else => {},
        }
    }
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

/// Poller 截止时间覆盖就绪等待，因此其 SHM 路径不会
/// 在唤醒提示无排队连接时进入同步 UDS accept。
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
        // 保持共享 FIFO 队首路由到其所属监听器。批量
        // 通知只是唤醒提示；环条目才是权威。
        const popped = ctrl.popAcceptBatchForListener(listener_id, entries[0..want]);
        if (popped == 0 and depth_before > 0) {
            // 队首属于其他 listener：把该 listener 重新挂到 accept 位图，
            // 避免当前 worker 对同一个队首反复空转，同时不让 backlog 滞留。
            if (peekPendingAcceptListenerIdIn(zlctx)) |head_listener| {
                if (head_listener != listener_id) event_queue.markPendingAcceptIn(zlctx, head_listener);
            }
            return error.ListenerMismatch;
        }
        if (popped > 0) {
            var installed: usize = 0;
            for (entries[0..popped]) |e| {
                // 只有安装成功才写入 out_conns：失败槽位已被补偿 close，
                // 绝不进入返回值（此前返回 popped 会把失败连接上报为成功）。
                if (installShmAcceptedConnIn(zlctx, e)) {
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

    if (!allow_ipc) return 0;
    const req = AcceptBatchReq{ .listener_id = listener_id, .max_count = want };
    var record = issueAcceptBatchIn(zlctx, req) catch |err| {
        // accept 池忙 / 连接重建等瞬时失败：位图已在领取时清除，若环上仍有
        // 待取连接必须重新挂起，否则要等下一次 accept_ready 才能恢复。
        if (hasPendingAcceptsIn(zlctx)) event_queue.markPendingAcceptIn(zlctx, listener_id);
        return err;
    };
    defer record.closeFds();
    var resp_storage: AcceptBatchResp = undefined;
    if (record.payload_len == @sizeOf(AcceptBatchResp)) {
        resp_storage = @as(*align(1) const AcceptBatchResp, @ptrCast(record.payload[0..@sizeOf(AcceptBatchResp)].ptr)).*;
    } else if (record.payload_len == zabi.ipc.ACCEPT_BATCH_RESP_LEGACY_SIZE) {
        resp_storage = std.mem.zeroes(AcceptBatchResp);
        @memcpy(std.mem.asBytes(&resp_storage)[0..record.payload_len], record.payload[0..record.payload_len]);
    } else return error.InvalidResponse;
    const resp: *const AcceptBatchResp = &resp_storage;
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

        const total_workers_u64: u64 = @max(zlctx.runtime_ctx.registered_worker_count.load(.acquire), @max(zlctx.runtime_ctx.worker_count, 1));
        const shard_count = shm.shardCountIn(zlctx.shm_ctx);
        const conn_owner: u16 = blk: {
            if (shard_count > 0 and total_workers_u64 <= shard_count) {
                break :blk @intCast(@as(usize, resp.queue_ids[i]) % @as(usize, total_workers_u64));
            }
            var mixed = zlctx.runtime_ctx.conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
            mixed ^= mixed >> 17;
            mixed ^= mixed >> 31;
            break :blk @intCast(mixed % total_workers_u64);
        };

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
        const shard_count_hint = shm.shardCountIn(zlctx.shm_ctx);
        const queue_count_hint = @max(zlctx.runtime_ctx.queue_count, 1);
        const decoded_shard = zabi.Handle.decodeShard(conn_id);
        c.shard_id = if (shard_count_hint > 0 and decoded_shard < shard_count_hint)
            decoded_shard
        else if (shard_count_hint > 0 and shard_count_hint <= queue_count_hint)
            @as(u16, @intCast(@as(usize, resp.queue_ids[i]) % @as(usize, queue_count_hint)))
        else
            0;
        if (zlctx.ipc_ctx.peer_passthrough_supported.load(.acquire)) {
            const family: u16 = if (resp.peer_ip4[i] != 0) 2 else if (std.mem.eql(u8, &[_]u8{0} ** 16, &resp.peer_ip6[i])) 0 else 10;
            c.setPeerFromAbi(family, resp.peer_ip4[i], resp.peer_port[i], resp.peer_ip6[i], resp.generation[i]);
        }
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
    } else if (hasPendingAcceptsIn(zlctx)) {
        // 领取后环里仍有待取连接（例如本轮被其他 worker 抢先弹出）：
        // 重新挂起该 listener，交给下一个 worker 领取，避免信号丢失。
        event_queue.markPendingAcceptIn(zlctx, listener_id);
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
