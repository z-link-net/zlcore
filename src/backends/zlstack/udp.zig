//! UDP socket 表、绑定与数据报收发。
const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const runtime = @import("runtime.zig");
const ipc = @import("ipc.zig");
const ipc_client = @import("ipc_client.zig");
const udp_lease = @import("udp_lease.zig");
const transfer = @import("transfer.zig");
const shard_direct_tx = @import("shard_direct_tx.zig");
const stats = @import("stats.zig");
const swallowed = @import("../../utils/swallowed.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const BindPortReq = zabi.ipc.BindPortReq;
const BindPortResp = zabi.ipc.BindPortResp;

pub const UdpHandle = u64;
pub const UdpRecv = struct {
    n: usize,
    conn_id: UdpHandle,
    remote_ip: u32 = 0,
    remote_port: u16 = 0,
    remote_ip6: [16]u8 = [_]u8{0} ** 16,
    is_ipv6: bool = false,
};

// ============================================================================
// UDP 热路径日志限流
// ============================================================================
// lib.zig 故意把日志级别设为 err，err 日志不会被过滤；池耗尽（WouldBlock）
// 属于饱和场景下的常态，逐条打印 stderr 会反过来加重瓶颈。这里统一采用
// 「首条 + 每 1024 条一次」的采样策略，保留可观测性但不产生洪泛。
const LOG_SAMPLE_MASK: u64 = 1023;

pub fn sampleHotLog(counter: *std.atomic.Value(u64)) bool {
    const n = counter.fetchAdd(1, .monotonic);
    return n == 0 or (n & LOG_SAMPLE_MASK) == 0;
}

pub const UdpSocket = struct {
    handle: UdpHandle,
    local_port: u16,
    /// 原子状态：udpSendTo 快路径无锁读，udpClose 并发写。
    /// std.atomic.Value 不接受 enum，用 u8 承载 ConnState。
    state: std.atomic.Value(u8),
    rx_eventfd: i32,
    /// 原子：udpClose 并发置 -1，udpSendTo 无锁读。
    tx_eventfd: std.atomic.Value(i32),
    /// 引用计数：map 持有一份，热路径使用方 acquire/release。
    /// udpClose 先从 map 摘除再 drop map 引用，最后一个释放者 destroy，
    /// 消除「get() 返回裸指针 + 另一线程 destroy」的 UAF 窗口。
    refs: std.atomic.Value(u32),
    mutex: Mutex,

    pub fn create(handle: UdpHandle, port: u16) !*UdpSocket {
        const sock = try std.heap.c_allocator.create(UdpSocket);
        sock.* = .{
            .handle = handle,
            .local_port = port,
            .state = std.atomic.Value(u8).init(@intFromEnum(conn.ConnState.bound)),
            .rx_eventfd = -1,
            .tx_eventfd = std.atomic.Value(i32).init(-1),
            .refs = std.atomic.Value(u32).init(1), // map 持有的那份引用
            .mutex = .{},
        };
        return sock;
    }
};

const UDP_CACHE_SIZE = 64;
const UDP_CACHE_MASK = UDP_CACHE_SIZE - 1;
const UdpCacheEntry = struct {
    handle: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    sock: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

/// 显式 UDP socket 表与热路径缓存上下文（支持多实例隔离与可重入测试）。
pub const UdpTableContext = struct {
    not_found_logs: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    closed_logs: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    pool_exhausted_logs: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    buffers_null_logs: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    tx_full_logs: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    sockets: std.AutoHashMap(UdpHandle, *UdpSocket) = std.AutoHashMap(UdpHandle, *UdpSocket).init(std.heap.c_allocator),
    mutex: Mutex = .{},
    // 由 runtime.default_runtime.control_mutex 保护。异步 close 成功并不表示
    // daemon 已消费它，因此后续 bind 不得在 close 仍可能挂起时
    // 重新安装完全相同的句柄。
    recently_closed: [65536]UdpHandle = @splat(0),
    cache: [UDP_CACHE_SIZE]UdpCacheEntry = [_]UdpCacheEntry{.{}} ** UDP_CACHE_SIZE,
    /// 隔离 UDP 表实例的依赖句柄。
    shm_ctx: *shm.ShmContext = &shm.default_context,
    ipc_ctx: *ipc.IpcContext = &ipc.default_ipc,
    runtime_ctx: *runtime.RuntimeContext = &runtime.default_runtime,
    lease_ctx: *udp_lease.UdpLeaseContext = &udp_lease.default_lease_context,
    conn_ctx: *conn.ConnTableContext = &conn.default_conn_table,
};

pub var default_udp_table: UdpTableContext = .{};

inline fn sockState(sock: *const UdpSocket) conn.ConnState {
    return @enumFromInt(sock.state.load(.acquire));
}

pub inline fn udpCacheIdx(handle: u64) usize {
    return @intCast(handle & UDP_CACHE_MASK);
}

/// 持锁获取 map 引用，使 close 无法释放它。
pub fn acquireSockIn(table: *UdpTableContext, handle: UdpHandle) ?*UdpSocket {
    if (handle == 0) return null;
    table.mutex.lock();
    defer table.mutex.unlock();
    const sock = table.sockets.get(handle) orelse return null;
    if (sockState(sock) == .closed) return null;
    _ = sock.refs.fetchAdd(1, .monotonic);
    return sock;
}

pub fn releaseSock(sock: *UdpSocket) void {
    if (sock.refs.fetchSub(1, .acq_rel) == 1) {
        std.heap.c_allocator.destroy(sock);
    }
}

/// IPC 已分离且没有调用方正在使用 socket 表。
pub fn closeQuiescedSocketsIn(table: *UdpTableContext) void {
    for (&table.cache) |*entry| {
        entry.handle.store(0, .monotonic);
        entry.sock.store(0, .monotonic);
    }
    var entries = table.sockets.valueIterator();
    while (entries.next()) |entry| {
        const socket = entry.*;
        const rx = socket.rx_eventfd;
        const tx = socket.tx_eventfd.load(.monotonic);
        if (rx >= 0 and rx != table.ipc_ctx.app_rx_eventfd and rx != table.ipc_ctx.app_tx_eventfd and !table.ipc_ctx.isAppRxWorkerEventfd(rx)) _ = std.os.linux.close(rx);
        if (tx >= 0 and tx != rx and tx != table.ipc_ctx.app_rx_eventfd and tx != table.ipc_ctx.app_tx_eventfd and !table.ipc_ctx.isAppRxWorkerEventfd(tx)) _ = std.os.linux.close(tx);
        releaseSock(socket);
    }
    table.sockets.clearAndFree();
}

pub fn closeQuiescedSockets() void {
    closeQuiescedSocketsIn(&default_udp_table);
}

/// 回滚 daemon 侧 listener：本地承载失败时不能留下孤儿端口。
/// 调用方需持有 control_mutex（udpOpen 已持有）。
fn rollbackDaemonListener(ipc_ctx: *ipc.IpcContext, listener_id: u64) void {
    const req = zabi.ipc.CloseConnReq{ .conn_id = listener_id };
    _ = ipc_client.issueIpcCommand(ipc_ctx.uds_fd, zabi.ipc.CloseConnResp, .close_conn, req, null, null) catch {
        // 回滚失败会留下 daemon 侧孤儿端口，必须留痕。
        swallowed.note(.ipc_best_effort);
    };
}

/// 重复的 daemon bind 可能返回既有的应用级监听器句柄。
/// 不得替换 map 已拥有的 socket 与连接对象。
pub fn alreadyOpenIn(table: *UdpTableContext, handle: UdpHandle, port: u16) !bool {
    table.mutex.lock();
    defer table.mutex.unlock();
    const existing = table.sockets.get(handle) orelse return false;
    if (existing.local_port != port or sockState(existing) == .closed) return error.BadFd;
    return true;
}

/// 调用方持有 control_mutex，使该检查与 udpClose 串行化。
pub fn rejectPendingRebindIn(table: *UdpTableContext, port: u16, handle: UdpHandle) !void {
    if (handle != 0 and table.recently_closed[port] == handle) return error.WouldBlock;
}

pub fn udpOpenIn(table: *UdpTableContext, local_port: u16) !UdpHandle {
    try ipc_client.initRuntime();

    runtime.lockControlMutexIn(table.runtime_ctx, "udpOpen");
    defer table.runtime_ctx.control_mutex.unlock();

    // 多 worker 语义：不做进程级同端口短路复用。每个 worker 线程独立发起 bind IPC，
    // 才能在 daemon 侧形成 per-worker listener target，由 ingress router 按
    // flowHash 做流级粘性分发（需 daemon so_reuseport=true）；否则全部流量
    // 固定在首个 bind 者（worker 0）的 sub-ring 分片上，HTTP/3 多 worker 退化为单 worker。
    // 同一端口重复 open 的去重由 daemon 侧 AppRuntime.openUdp 的 udp_shard_handles 表保障。

    const req = BindPortReq{ .port = local_port };
    const resp = try ipc_client.issueIpcCommand(table.ipc_ctx.uds_fd, BindPortResp, .bind_udp_port, req, null, null);

    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);

    const listener_id = resp.listener_id;
    try rejectPendingRebindIn(table, local_port, listener_id);
    if (try alreadyOpenIn(table, listener_id, local_port)) return listener_id;

    const handle = try installUdpSocketIn(table, listener_id, local_port);
    table.recently_closed[local_port] = 0;
    return handle;
}

pub const AutoUdp = struct { handle: UdpHandle, port: u16 };

/// 向具备能力的 daemon 请求新的独占临时 UDP 端口。
pub fn udpOpenAutoIn(table: *UdpTableContext) !AutoUdp {
    try ipc_client.initRuntime();
    if (!ipc_client.supportsUdpAuto()) return error.Unsupported;
    runtime.lockControlMutexIn(table.runtime_ctx, "udpOpenAuto");
    defer table.runtime_ctx.control_mutex.unlock();
    const resp = try ipc_client.issueIpcCommand(table.ipc_ctx.uds_fd, zabi.ipc.BindUdpAutoResp, .bind_udp_auto, zabi.ipc.BindUdpAutoReq{}, null, null);
    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);
    if (resp.listener_id == 0 or resp.port < 49152 or resp.reserved != 0) {
        if (resp.listener_id != 0) {
            table.mutex.lock();
            const known = table.sockets.contains(resp.listener_id);
            table.mutex.unlock();
            if (!known) rollbackDaemonListener(table.ipc_ctx, resp.listener_id);
        }
        return error.InvalidResponse;
    }
    try rejectPendingRebindIn(table, resp.port, resp.listener_id);
    if (try alreadyOpenIn(table, resp.listener_id, resp.port)) return error.InvalidResponse;
    const handle = try installUdpSocketIn(table, resp.listener_id, resp.port);
    table.recently_closed[resp.port] = 0;
    return .{ .handle = handle, .port = resp.port };
}

/// 在持有 control_mutex 时调用；若本地对象无法安装，
/// 回滚会关闭 daemon 监听器。
pub fn alreadyOpen(handle: UdpHandle, port: u16) !bool {
    return alreadyOpenIn(&default_udp_table, handle, port);
}

pub fn rejectPendingRebind(port: u16, handle: UdpHandle) !void {
    return rejectPendingRebindIn(&default_udp_table, port, handle);
}

pub fn udpOpen(local_port: u16) !UdpHandle {
    return udpOpenIn(&default_udp_table, local_port);
}

pub fn udpOpenAuto() !AutoUdp {
    return udpOpenAutoIn(&default_udp_table);
}

pub fn installUdpSocketIn(table: *UdpTableContext, listener_id: u64, local_port: u16) !UdpHandle {
    // 失败路径必须成对回收 {本地 sock, map 条目, daemon listener, conn 对象}，
    // 否则会出现孤儿端口 / 泄漏 / 半初始化状态。
    const sock = UdpSocket.create(listener_id, local_port) catch |err| {
        rollbackDaemonListener(table.ipc_ctx, listener_id);
        return err;
    };

    {
        table.mutex.lock();
        const put_result = table.sockets.put(listener_id, sock);
        table.mutex.unlock();
        if (put_result) |_| {} else |err| {
            releaseSock(sock);
            rollbackDaemonListener(table.ipc_ctx, listener_id);
            return err;
        }
    }

    const c = conn.allocConnIn(table.conn_ctx) catch |err| {
        table.mutex.lock();
        _ = table.sockets.remove(listener_id);
        table.mutex.unlock();
        releaseSock(sock);
        rollbackDaemonListener(table.ipc_ctx, listener_id);
        return err;
    };
    c.conn_id = listener_id;
    c.setState(.bound);
    c.rx_eventfd = -1;
    c.tx_eventfd = -1;
    c.partial_desc = null;
    c.mutex = .{};
    c.ipc_owned = true;
    conn.putConnCachedIn(table.conn_ctx, listener_id, c) catch |err| {
        conn.releaseConnIn(table.conn_ctx, c);
        table.mutex.lock();
        _ = table.sockets.remove(listener_id);
        table.mutex.unlock();
        releaseSock(sock);
        rollbackDaemonListener(table.ipc_ctx, listener_id);
        return err;
    };

    return listener_id;
}

pub fn installUdpSocket(listener_id: u64, local_port: u16) !UdpHandle {
    return installUdpSocketIn(&default_udp_table, listener_id, local_port);
}

pub fn udpCloseIn(table: *UdpTableContext, handle: UdpHandle) !void {
    runtime.lockControlMutexIn(table.runtime_ctx, "udpClose");
    defer table.runtime_ctx.control_mutex.unlock();
    // 立即失效无锁缓存条目
    const idx = udpCacheIdx(handle);
    const entry = &table.cache[idx];
    if (entry.handle.load(.acquire) == handle) {
        entry.handle.store(0, .release);
        entry.sock.store(0, .monotonic);
    }

    table.mutex.lock();
    const kv = table.sockets.fetchRemove(handle) orelse {
        table.mutex.unlock();
        return;
    };
    table.mutex.unlock();

    const sock = kv.value;
    table.recently_closed[sock.local_port] = handle;
    // 先从 map 摘除（新使用者拿不到指针），再把状态置终态阻断存量使用者的快路径。
    sock.state.store(@intFromEnum(conn.ConnState.closed), .release);

    sock.mutex.lock();
    const rx_fd = sock.rx_eventfd;
    const tx_fd = sock.tx_eventfd.swap(-1, .acq_rel);
    sock.rx_eventfd = -1;
    sock.mutex.unlock();

    // 关闭 fd 前先落盘本线程挂起的 TX 通知：避免 fd 号被复用后，
    // 延迟 flush 把 eventfd 计数写到无关 fd 上。
    // 另一线程的发送者可能已把共享 fd 留在了自己的通知批次中。
    // 在所有已准入发送完成后唤醒 daemon；
    // 仅冲刷本线程批次无法发布发送者的批次。
    if (table.ipc_ctx.app_tx_eventfd >= 0) transfer.notifyTxFd(table.ipc_ctx.app_tx_eventfd);
    transfer.flushPendingTxNotify();

    if (rx_fd >= 0) {
        _ = std.os.linux.close(rx_fd);
    }
    if (tx_fd >= 0 and tx_fd != table.ipc_ctx.app_tx_eventfd) {
        _ = std.os.linux.close(tx_fd);
    }

    transfer.close(handle) catch |err| {
        swallowed.note(.ipc_best_effort);
        std.log.warn("udpClose: local close could not be queued handle={} err={}", .{ handle, err });
    };

    // drop map 引用；并发中的 send/recv 仍持有引用，最后一个释放者负责 destroy。
    releaseSock(sock);
}

pub fn udpClose(handle: UdpHandle) !void {
    return udpCloseIn(&default_udp_table, handle);
}

pub fn udpSendToIn(table: *UdpTableContext, handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const sock = acquireSockIn(table, handle) orelse {
        if (sampleHotLog(&table.not_found_logs)) {
            // 不读 table.sockets.count()：该字段受 table.mutex 保护，采样日志在锁外，
            // 无同步读取是 data race（仅诊断价值，不值得为它加锁）。
            std.log.err("[UDP_SENDTO_ERR] handle=0x{x} not found in table.sockets (sampled 1/1024)", .{handle});
        }
        return error.BadFd;
    };
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    const state = sockState(sock);
    if (state != .bound) {
        if (sampleHotLog(&table.closed_logs)) {
            std.log.err("[UDP_SENDTO_ERR] handle=0x{x} state not bound: {any} (sampled 1/1024)", .{ handle, state });
        }
        return error.ConnectionClosed;
    }

    // UDP 发送必须提交完整数据报，否则拒绝。
    if (table.shm_ctx.buffers != null and buf.len > table.shm_ctx.buffer_size) return error.MessageTooLong;

    const encoded_conn_id: u64 = @as(u64, dst_ip) << 32 | @as(u64, dst_port) << 16 | (@as(u64, sock.local_port) & 0xFFFF);

    const buf_ptr_idx = table.shm_ctx.allocBufferWithWatermark(false) orelse {
        if (sampleHotLog(&table.pool_exhausted_logs)) {
            std.log.err("[UDP_SENDTO_ERR] shmAllocBufferWithWatermark failed (WouldBlock, sampled 1/1024)", .{});
        }
        return error.WouldBlock;
    };
    const buffers = table.shm_ctx.buffers orelse {
        // 已分配的 buffer 必须归还，否则池会单调泄漏至彻底耗尽。
        table.shm_ctx.releaseBuffer(buf_ptr_idx);
        if (sampleHotLog(&table.buffers_null_logs)) {
            std.log.err("[UDP_SENDTO_ERR] g_buffers is null! (sampled 1/1024)", .{});
        }
        return error.WouldBlock;
    };
    const slice = buffers[buf_ptr_idx * table.shm_ctx.buffer_size .. buf_ptr_idx * table.shm_ctx.buffer_size + table.shm_ctx.buffer_size];
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = encoded_conn_id,
        .buf_index = buf_ptr_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = ShmDescriptor.FLAG_UDP,
    };

    if (shard_direct_tx.isAttached(table.shm_ctx)) {
        const route = shard_direct_tx.routeFor(table.shm_ctx, 0) orelse {
            table.shm_ctx.releaseBuffer(buf_ptr_idx);
            return error.BadFd;
        };
        if (!shard_direct_tx.pushCopy(table.shm_ctx, route, desc.conn_id, desc.buf_index, desc.offset, desc.len, @intCast(desc.flags))) {
            table.shm_ctx.releaseBuffer(buf_ptr_idx);
            if (sampleHotLog(&table.tx_full_logs)) {
                std.log.err("[UDP_SENDTO_ERR] shard_direct push returned false (WouldBlock, sampled 1/1024)", .{});
            }
            return error.WouldBlock;
        }
        shard_direct_tx.wakeShardIfSleeping(table.shm_ctx, 0);
    } else {
        const push_res = table.shm_ctx.txPushWithStatus(desc);
        if (!push_res.ok) {
            table.shm_ctx.releaseBuffer(buf_ptr_idx);
            if (sampleHotLog(&table.tx_full_logs)) {
                std.log.err("[UDP_SENDTO_ERR] txPush returned false (WouldBlock, sampled 1/1024)", .{});
            }
            return error.WouldBlock;
        }
    }

    // 原子读取 tx_eventfd：并发 close 已置 -1 时退回 app 级共享 eventfd，
    // 保证 daemon 仍能被唤醒消费本描述符（daemon 负责丢弃已关闭连接的数据）。
    const sock_tx_fd = sock.tx_eventfd.load(.acquire);
    const tx_fd = if (sock_tx_fd >= 0) sock_tx_fd else table.ipc_ctx.app_tx_eventfd;
    if (tx_fd >= 0) {
        transfer.notifyTxFd(tx_fd);
        // 私有 fd 可能被另一线程关闭；在释放 socket 锁前
        // 先冲刷它。共享 app fd 会在已准入发送者
        // 完成后由 udpClose 显式唤醒。
        if (tx_fd != table.ipc_ctx.app_tx_eventfd) transfer.flushPendingTxNotify();
    }

    return write_len;
}

/// UDP 批量极速下发（P0-PERF: 一次原子无锁获取 socket、单次批量写入 TX ring，单次批量 eventfd 通知）
pub fn udpAllocTxBufferIn(table: *UdpTableContext) ?[]u8 {
    const buffers = table.shm_ctx.buffers orelse return null;
    const buf_size = table.shm_ctx.buffer_size;
    const idx = table.shm_ctx.allocBufferWithWatermark(false) orelse return null;
    return buffers[idx * buf_size .. (idx + 1) * buf_size];
}

pub fn udpReleaseTxBufferIn(table: *UdpTableContext, slice: []u8) void {
    const buffers = table.shm_ctx.buffers orelse return;
    const buf_size = table.shm_ctx.buffer_size;
    if (buf_size == 0 or slice.len != buf_size) return;
    const buf_start = @intFromPtr(buffers);
    const total_len = table.shm_ctx.buffer_count * buf_size;
    const ptr = @intFromPtr(slice.ptr);
    if (ptr >= buf_start and ptr < buf_start + total_len and (ptr - buf_start) % buf_size == 0) {
        const idx: u32 = @intCast((ptr - buf_start) / buf_size);
        table.shm_ctx.releaseBuffer(idx);
    }
}

pub fn udpSendBatchIn(table: *UdpTableContext, handle: UdpHandle, msgs: anytype) usize {
    if (msgs.len == 0) return 0;
    const sock = acquireSockIn(table, handle) orelse return 0;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    const state = sockState(sock);
    if (state != .bound) return 0;

    const buffers = table.shm_ctx.buffers orelse return 0;
    const buf_size = table.shm_ctx.buffer_size;
    if (buf_size == 0 or table.shm_ctx.buffer_count < 2) return 0;
    const buf_start = @intFromPtr(buffers);
    const total_len = table.shm_ctx.buffer_count * buf_size;
    const buf_end = buf_start + total_len;

    var descs: [64]ShmDescriptor = undefined;
    var is_internal_alloc: [64]bool = undefined;
    const batch_count = @min(msgs.len, 64);
    var valid_count: usize = 0;

    for (msgs[0..batch_count]) |m| {
        const dst = if (comptime @hasField(@TypeOf(m), "dst_addr")) m.dst_addr else m.dst;
        if (dst.family != .ipv4) break;
        const data_ptr = @intFromPtr(m.data.ptr);
        const is_shm = (data_ptr >= buf_start and data_ptr < buf_end);

        const dlen: usize = if (comptime @hasField(@TypeOf(m), "len")) m.len else m.data.len;
        if (dlen > m.data.len or dlen > buf_size) break;
        if (is_shm and (data_ptr - buf_start) % buf_size != 0) break;
        var buf_ptr_idx: u32 = undefined;
        var write_len = dlen;
        if (is_shm) {
            buf_ptr_idx = @intCast((data_ptr - buf_start) / buf_size);
            // 槽位 0 保留，绝不转移给 daemon。
            if (buf_ptr_idx == 0) break;
            for (descs[0..valid_count]) |prior| {
                if (prior.buf_index == buf_ptr_idx) return finishUdpBatchIn(table, sock, descs[0..valid_count], is_internal_alloc[0..valid_count]);
            }
            write_len = @min(buf_size, dlen);
            is_internal_alloc[valid_count] = false;
        } else {
            buf_ptr_idx = table.shm_ctx.allocBufferWithWatermark(false) orelse break;
            const slice = buffers[buf_ptr_idx * buf_size .. (buf_ptr_idx + 1) * buf_size];
            write_len = @min(slice.len, dlen);
            @memcpy(slice[0..write_len], m.data[0..write_len]);
            is_internal_alloc[valid_count] = true;
        }

        const encoded_conn_id: u64 = @as(u64, dst.ip) << 32 | @as(u64, dst.port) << 16 | (@as(u64, sock.local_port) & 0xFFFF);
        descs[valid_count] = ShmDescriptor{
            .conn_id = encoded_conn_id,
            .buf_index = buf_ptr_idx,
            .offset = 0,
            .len = @intCast(write_len),
            .flags = ShmDescriptor.FLAG_UDP,
        };
        valid_count += 1;
    }

    return finishUdpBatchIn(table, sock, descs[0..valid_count], is_internal_alloc[0..valid_count]);
}

fn finishUdpBatchIn(table: *UdpTableContext, sock: *UdpSocket, descs: []const ShmDescriptor, is_internal_alloc: []const bool) usize {
    if (descs.len == 0) return 0;

    var pushed: usize = 0;
    if (shard_direct_tx.isAttached(table.shm_ctx)) {
        // P3: UDP copy TX 统一投递到 shard 0 的 per-worker lane，由 shard 0
        // 直接消费并按流解析目标协议分片。未知路由 fail-closed。
        if (shard_direct_tx.routeFor(table.shm_ctx, 0)) |route| {
            for (descs, is_internal_alloc) |d, _| {
                if (!shard_direct_tx.pushCopy(table.shm_ctx, route, d.conn_id, d.buf_index, d.offset, d.len, @intCast(d.flags))) {
                    for (descs[pushed..], is_internal_alloc[pushed..]) |rest, rest_internal| {
                        if (rest_internal) table.shm_ctx.releaseBuffer(rest.buf_index);
                    }
                    break;
                }
                pushed += 1;
            }
            if (pushed > 0) shard_direct_tx.wakeShardIfSleeping(table.shm_ctx, 0);
        } else {
            for (descs, is_internal_alloc) |desc, internal| {
                if (internal) table.shm_ctx.releaseBuffer(desc.buf_index);
            }
        }
    } else {
        pushed = table.shm_ctx.txPushBatch(descs);
        if (pushed < descs.len) {
            // 关键防护（P0.1 租约守恒）：仅释放本函数内部临时申请的描述符。
            // 调用方预租借（is_shm == true）的缓冲区所有权在调用方，由其统一通过 releaseTxBuffer 释放，
            // 杜绝双重释放 (double-free) 导致 SHM 空闲链表损坏。
            for (descs[pushed..], is_internal_alloc[pushed..]) |d, internal| {
                if (internal) {
                    table.shm_ctx.releaseBuffer(d.buf_index);
                }
            }
        }
    }

    if (pushed > 0) {
        const sock_tx_fd = sock.tx_eventfd.load(.acquire);
        const tx_fd = if (sock_tx_fd >= 0) sock_tx_fd else table.ipc_ctx.app_tx_eventfd;
        if (tx_fd >= 0) {
            transfer.notifyTxFd(tx_fd);
            if (tx_fd != table.ipc_ctx.app_tx_eventfd) transfer.flushPendingTxNotify();
        }
    }

    return pushed;
}

pub const udpSendTransmitBatch = udpSendBatch;

pub fn udpRecvIn(table: *UdpTableContext, handle: UdpHandle, out: []u8) !UdpRecv {
    const sock = acquireSockIn(table, handle) orelse return error.BadFd;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return error.ConnectionClosed;

    const buffers = table.shm_ctx.buffers orelse return error.WouldBlock;
    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    if (try shm.poolUdpRxForPortReservedIn(table.shm_ctx, table.lease_ctx, sock.local_port, &udp_desc)) {
        const read_len = @min(out.len, udp_desc.data_len);
        const base_idx = @as(usize, udp_desc.slot_id) * table.shm_ctx.buffer_size + udp_desc.data_offset;
        const slice = buffers[base_idx .. base_idx + udp_desc.data_len];
        @memcpy(out[0..read_len], slice[0..read_len]);
        try @import("udp_lease.zig").releaseReservedIn(&@import("udp_lease.zig").default_lease_context, udp_desc.slot_id);
        return .{
            .n = read_len,
            .conn_id = handle,
            .remote_ip = udp_desc.src_ip,
            .remote_port = udp_desc.src_port,
        };
    }

    return error.WouldBlock;
}

pub fn udpSendTo6(handle: UdpHandle, dst_ip6: [16]u8, dst_port: u16, buf: []const u8) !usize {
    _ = handle;
    _ = dst_ip6;
    _ = dst_port;
    _ = buf;
    return error.WouldBlock;
}

pub fn udpRecv6(handle: UdpHandle, out: []u8) !UdpRecv {
    _ = handle;
    _ = out;
    return error.WouldBlock;
}

pub fn recvZcIn(table: *UdpTableContext, handle: UdpHandle) !conn.ZcBuffer {
    const sock = acquireSockIn(table, handle) orelse return error.BadFd;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return error.ConnectionClosed;

    const buffers = table.shm_ctx.buffers orelse return error.WouldBlock;
    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    var lease: ?*anyopaque = null;
    if (try shm.poolUdpRxForPortLeasedIn(table.shm_ctx, table.lease_ctx, sock.local_port, &udp_desc, &lease)) {
        const base_idx = @as(usize, udp_desc.slot_id) * table.shm_ctx.buffer_size + udp_desc.data_offset;
        const slice = buffers[base_idx .. base_idx + udp_desc.data_len];
        return conn.ZcBuffer{
            .data = slice,
            .handle = lease.?,
        };
    }

    return error.WouldBlock;
}

pub fn recvUdpZcIn(table: *UdpTableContext, handle: UdpHandle) !@import("../../traits/socket.zig").UdpDatagramView {
    const sock = acquireSockIn(table, handle) orelse return error.BadFd;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return error.ConnectionClosed;
    const buffers = table.shm_ctx.buffers orelse return error.WouldBlock;
    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    var lease: ?*anyopaque = null;
    if (try shm.poolUdpRxForPortLeasedIn(table.shm_ctx, table.lease_ctx, sock.local_port, &udp_desc, &lease)) {
        const base_idx = @as(usize, udp_desc.slot_id) * table.shm_ctx.buffer_size + udp_desc.data_offset;
        const slice = buffers[base_idx .. base_idx + udp_desc.data_len];
        return .{
            .data = slice,
            .remote_ip = udp_desc.src_ip,
            .remote_port = udp_desc.src_port,
            .local_port = udp_desc.dst_port,
            .lease_handle = lease.?,
            .gso_size = udp_desc.gso_size,
        };
    }

    return error.WouldBlock;
}

/// UDP 批量零拷贝接收（P0-PERF: 一次无锁/原子获取 socket，批量提取描述符并映射缓冲区视图）
pub fn recvUdpBatchZcIn(table: *UdpTableContext, handle: UdpHandle, out: []@import("../../traits/socket.zig").UdpDatagramView) usize {
    if (out.len == 0) return 0;
    const sock = acquireSockIn(table, handle) orelse return 0;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return 0;
    const buffers = table.shm_ctx.buffers orelse return 0;
    const buf_size = table.shm_ctx.buffer_size;

    var descs: [64]zabi.shm_pool.ShmUdpDesc = undefined;
    var leases: [64]?*anyopaque = [_]?*anyopaque{null} ** 64;
    const max_batch = @min(out.len, 64);
    var popped: usize = 0;
    while (popped < max_batch) {
        const ready = shm.poolUdpRxForPortLeasedIn(table.shm_ctx, table.lease_ctx, sock.local_port, &descs[popped], &leases[popped]) catch break;
        if (!ready) break;
        popped += 1;
    }
    if (popped == 0) return 0;

    for (0..popped) |i| {
        const d = &descs[i];
        const base_idx = @as(usize, d.slot_id) * buf_size + d.data_offset;
        out[i] = .{
            .data = buffers[base_idx .. base_idx + d.data_len],
            .remote_ip = d.src_ip,
            .remote_port = d.src_port,
            .local_port = d.dst_port,
            .lease_handle = leases[i].?,
            .gso_size = d.gso_size,
        };
    }
    return popped;
}

/// 就绪判断使用与接收相同的 worker 亲和性与目的地选择。
pub fn udpHasPendingIn(table: *UdpTableContext, handle: UdpHandle) bool {
    const sock = acquireSockIn(table, handle) orelse return false;
    defer releaseSock(sock);
    return shm.poolUdpRxForPortIn(table.shm_ctx, sock.local_port, null) catch false;
}

pub fn acquireSock(handle: UdpHandle) ?*UdpSocket {
    return acquireSockIn(&default_udp_table, handle);
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    return udpSendToIn(&default_udp_table, handle, dst_ip, dst_port, buf);
}

pub fn udpAllocTxBuffer() ?[]u8 {
    return udpAllocTxBufferIn(&default_udp_table);
}

pub fn udpReleaseTxBuffer(slice: []u8) void {
    udpReleaseTxBufferIn(&default_udp_table, slice);
}

pub fn udpSendBatch(handle: UdpHandle, msgs: anytype) usize {
    return udpSendBatchIn(&default_udp_table, handle, msgs);
}

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    return udpRecvIn(&default_udp_table, handle, out);
}

pub fn recvZc(handle: UdpHandle) !conn.ZcBuffer {
    return recvZcIn(&default_udp_table, handle);
}

pub fn recvUdpZc(handle: UdpHandle) !@import("../../traits/socket.zig").UdpDatagramView {
    return recvUdpZcIn(&default_udp_table, handle);
}

pub fn recvUdpBatchZc(handle: UdpHandle, out: []@import("../../traits/socket.zig").UdpDatagramView) usize {
    return recvUdpBatchZcIn(&default_udp_table, handle, out);
}

pub fn udpHasPending(handle: UdpHandle) bool {
    return udpHasPendingIn(&default_udp_table, handle);
}

comptime {
    if (@import("builtin").is_test) _ = @import("udp_test.zig");
}
