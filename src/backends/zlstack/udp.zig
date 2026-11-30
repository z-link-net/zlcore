const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const runtime = @import("runtime.zig");
const ipc = @import("ipc.zig");
const ipc_client = @import("ipc_client.zig");
const transfer = @import("transfer.zig");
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

fn sampleHotLog(counter: *std.atomic.Value(u64)) bool {
    const n = counter.fetchAdd(1, .monotonic);
    return n == 0 or (n & LOG_SAMPLE_MASK) == 0;
}

// P1-3: 全局可变状态——UDP socket 池。
// 线程安全：udp_mutex 保护 udp_sockets map 的访问。
// 统计计数器使用 std.atomic.Value，无序锁保护。
// 注意：这些全局变量意味着同一进程只能有一个 zlstack 后端实例。
// 如需多实例支持，应将这些状态封装到 UdpContext struct 中并通过 API 传递。
var udp_not_found_logs = std.atomic.Value(u64).init(0);
var udp_closed_logs = std.atomic.Value(u64).init(0);
var udp_pool_exhausted_logs = std.atomic.Value(u64).init(0);
var udp_buffers_null_logs = std.atomic.Value(u64).init(0);
var udp_tx_full_logs = std.atomic.Value(u64).init(0);

const UdpSocket = struct {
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

var udp_sockets = std.AutoHashMap(UdpHandle, *UdpSocket).init(std.heap.c_allocator);
var udp_mutex = Mutex{};
// Protected by runtime.control_mutex. A successful async close does not mean
// the daemon has consumed it, so a subsequent bind must not reinstall the
// exact same handle while its close can still be pending.
var recently_closed_udp: [65536]UdpHandle = @splat(0);

inline fn sockState(sock: *const UdpSocket) conn.ConnState {
    return @enumFromInt(sock.state.load(.acquire));
}

// ============================================================================
// UDP Socket 无锁直接映射缓存（P0-PERF: 消除多 Worker 并发抢占 udp_mutex 导致的锁乒乓）
// ============================================================================
const UDP_CACHE_SIZE = 64;
const UDP_CACHE_MASK = UDP_CACHE_SIZE - 1;
const UdpCacheEntry = struct {
    handle: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    sock: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};
var g_udp_cache: [UDP_CACHE_SIZE]UdpCacheEntry = [_]UdpCacheEntry{.{}} ** UDP_CACHE_SIZE;

inline fn udpCacheIdx(handle: u64) usize {
    return @intCast(handle & UDP_CACHE_MASK);
}

/// Acquire the map reference while holding the lock so close cannot free it.
fn acquireSock(handle: UdpHandle) ?*UdpSocket {
    if (handle == 0) return null;
    udp_mutex.lock();
    defer udp_mutex.unlock();
    const sock = udp_sockets.get(handle) orelse return null;
    if (sockState(sock) == .closed) return null;
    _ = sock.refs.fetchAdd(1, .monotonic);
    return sock;
}

fn releaseSock(sock: *UdpSocket) void {
    if (sock.refs.fetchSub(1, .acq_rel) == 1) {
        std.heap.c_allocator.destroy(sock);
    }
}

/// IPC is detached and no callers are using the socket table.
pub fn closeQuiescedSockets() void {
    for (&g_udp_cache) |*entry| {
        entry.handle.store(0, .monotonic);
        entry.sock.store(0, .monotonic);
    }
    var entries = udp_sockets.valueIterator();
    while (entries.next()) |entry| {
        const socket = entry.*;
        const rx = socket.rx_eventfd;
        const tx = socket.tx_eventfd.load(.monotonic);
        if (rx >= 0 and rx != ipc.app_rx_eventfd and rx != ipc.app_tx_eventfd) _ = std.os.linux.close(rx);
        if (tx >= 0 and tx != rx and tx != ipc.app_rx_eventfd and tx != ipc.app_tx_eventfd) _ = std.os.linux.close(tx);
        releaseSock(socket);
    }
    udp_sockets.clearAndFree();
}

/// 回滚 daemon 侧 listener：本地承载失败时不能留下孤儿端口。
/// 调用方需持有 control_mutex（udpOpen 已持有）。
fn rollbackDaemonListener(listener_id: u64) void {
    const req = zabi.ipc.CloseConnReq{ .conn_id = listener_id };
    _ = ipc_client.issueIpcCommand(ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, req, null, null) catch {
        // 回滚失败会留下 daemon 侧孤儿端口，必须留痕。
        swallowed.note(.ipc_best_effort);
    };
}

/// A repeated daemon bind may return the existing app-wide listener handle.
/// Do not replace the socket and connection objects already owned by the map.
fn alreadyOpen(handle: UdpHandle, port: u16) !bool {
    udp_mutex.lock();
    defer udp_mutex.unlock();
    const existing = udp_sockets.get(handle) orelse return false;
    if (existing.local_port != port or sockState(existing) == .closed) return error.BadFd;
    return true;
}

/// Caller holds control_mutex, which serializes this check with udpClose.
fn rejectPendingRebind(port: u16, handle: UdpHandle) !void {
    if (handle != 0 and recently_closed_udp[port] == handle) return error.WouldBlock;
}

pub fn udpOpen(local_port: u16) !UdpHandle {
    try ipc_client.initRuntime();

    runtime.lockControlMutex("udpOpen");
    defer runtime.control_mutex.unlock();

    // 多 worker 语义：不做进程级同端口短路复用。每个 worker 线程独立发起 bind IPC，
    // 才能在 daemon 侧形成 per-worker listener target，由 ingress router 按
    // flowHash 做流级粘性分发（需 daemon so_reuseport=true）；否则全部流量
    // 固定在首个 bind 者（worker 0）的 sub-ring 分片上，HTTP/3 多 worker 退化为单 worker。
    // 同一端口重复 open 的去重由 daemon 侧 AppRuntime.openUdp 的 udp_shard_handles 表保障。

    const req = BindPortReq{ .port = local_port };
    const resp = try ipc_client.issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_udp_port, req, null, null);

    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);

    const listener_id = resp.listener_id;
    try rejectPendingRebind(local_port, listener_id);
    if (try alreadyOpen(listener_id, local_port)) return listener_id;

    const handle = try installUdpSocket(listener_id, local_port);
    recently_closed_udp[local_port] = 0;
    return handle;
}

pub const AutoUdp = struct { handle: UdpHandle, port: u16 };

/// Ask a capable daemon for a fresh, exclusive ephemeral UDP port.
pub fn udpOpenAuto() !AutoUdp {
    try ipc_client.initRuntime();
    if (!ipc_client.supportsUdpAuto()) return error.Unsupported;
    runtime.lockControlMutex("udpOpenAuto");
    defer runtime.control_mutex.unlock();
    const resp = try ipc_client.issueIpcCommand(ipc.uds_fd, zabi.ipc.BindUdpAutoResp, .bind_udp_auto, zabi.ipc.BindUdpAutoReq{}, null, null);
    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);
    if (resp.listener_id == 0 or resp.port < 49152 or resp.reserved != 0) {
        if (resp.listener_id != 0) {
            udp_mutex.lock();
            const known = udp_sockets.contains(resp.listener_id);
            udp_mutex.unlock();
            if (!known) rollbackDaemonListener(resp.listener_id);
        }
        return error.InvalidResponse;
    }
    try rejectPendingRebind(resp.port, resp.listener_id);
    if (try alreadyOpen(resp.listener_id, resp.port)) return error.InvalidResponse;
    const handle = try installUdpSocket(resp.listener_id, resp.port);
    recently_closed_udp[resp.port] = 0;
    return .{ .handle = handle, .port = resp.port };
}

/// Called with control_mutex held; rollback closes the daemon listener if a
/// local object cannot be installed.
fn installUdpSocket(listener_id: u64, local_port: u16) !UdpHandle {
    // 失败路径必须成对回收 {本地 sock, map 条目, daemon listener, conn 对象}，
    // 否则会出现孤儿端口 / 泄漏 / 半初始化状态。
    const sock = UdpSocket.create(listener_id, local_port) catch |err| {
        rollbackDaemonListener(listener_id);
        return err;
    };

    {
        udp_mutex.lock();
        const put_result = udp_sockets.put(listener_id, sock);
        udp_mutex.unlock();
        if (put_result) |_| {} else |err| {
            releaseSock(sock);
            rollbackDaemonListener(listener_id);
            return err;
        }
    }

    const c = conn.allocConn() catch |err| {
        udp_mutex.lock();
        _ = udp_sockets.remove(listener_id);
        udp_mutex.unlock();
        releaseSock(sock);
        rollbackDaemonListener(listener_id);
        return err;
    };
    c.conn_id = listener_id;
    c.setState(.bound);
    c.rx_eventfd = -1;
    c.tx_eventfd = -1;
    c.partial_desc = null;
    c.mutex = .{};
    c.ipc_owned = true;
    conn.putConnCached(listener_id, c) catch |err| {
        conn.releaseConn(c);
        udp_mutex.lock();
        _ = udp_sockets.remove(listener_id);
        udp_mutex.unlock();
        releaseSock(sock);
        rollbackDaemonListener(listener_id);
        return err;
    };

    return listener_id;
}

pub fn udpClose(handle: UdpHandle) !void {
    runtime.lockControlMutex("udpClose");
    defer runtime.control_mutex.unlock();
    // 立即失效无锁缓存条目
    const idx = udpCacheIdx(handle);
    const entry = &g_udp_cache[idx];
    if (entry.handle.load(.acquire) == handle) {
        entry.handle.store(0, .release);
        entry.sock.store(0, .monotonic);
    }

    udp_mutex.lock();
    const kv = udp_sockets.fetchRemove(handle) orelse {
        udp_mutex.unlock();
        return;
    };
    udp_mutex.unlock();

    const sock = kv.value;
    recently_closed_udp[sock.local_port] = handle;
    // 先从 map 摘除（新使用者拿不到指针），再把状态置终态阻断存量使用者的快路径。
    sock.state.store(@intFromEnum(conn.ConnState.closed), .release);

    sock.mutex.lock();
    const rx_fd = sock.rx_eventfd;
    const tx_fd = sock.tx_eventfd.swap(-1, .acq_rel);
    sock.rx_eventfd = -1;
    sock.mutex.unlock();

    // 关闭 fd 前先落盘本线程挂起的 TX 通知：避免 fd 号被复用后，
    // 延迟 flush 把 eventfd 计数写到无关 fd 上。
    // A sender on another thread may have left the shared fd in its own
    // notification batch. Wake the daemon after all admitted sends finish;
    // flushing this thread's batch alone cannot publish the sender's batch.
    if (ipc.app_tx_eventfd >= 0) transfer.notifyTxFd(ipc.app_tx_eventfd);
    transfer.flushPendingTxNotify();

    if (rx_fd >= 0) {
        _ = std.os.linux.close(rx_fd);
    }
    if (tx_fd >= 0 and tx_fd != ipc.app_tx_eventfd) {
        _ = std.os.linux.close(tx_fd);
    }

    transfer.close(handle) catch |err| {
        swallowed.note(.ipc_best_effort);
        std.log.warn("udpClose: local close could not be queued handle={} err={}", .{ handle, err });
    };

    // drop map 引用；并发中的 send/recv 仍持有引用，最后一个释放者负责 destroy。
    releaseSock(sock);
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const sock = acquireSock(handle) orelse {
        if (sampleHotLog(&udp_not_found_logs)) {
            // 不读 udp_sockets.count()：该字段受 udp_mutex 保护，采样日志在锁外，
            // 无同步读取是 data race（仅诊断价值，不值得为它加锁）。
            std.log.err("[UDP_SENDTO_ERR] handle=0x{x} not found in udp_sockets (sampled 1/1024)", .{handle});
        }
        return error.BadFd;
    };
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    const state = sockState(sock);
    if (state != .bound) {
        if (sampleHotLog(&udp_closed_logs)) {
            std.log.err("[UDP_SENDTO_ERR] handle=0x{x} state not bound: {any} (sampled 1/1024)", .{ handle, state });
        }
        return error.ConnectionClosed;
    }

    // A UDP send must either submit the complete datagram or reject it.
    if (shm.g_buffers != null and buf.len > shm.g_buffer_size) return error.MessageTooLong;

    const encoded_conn_id: u64 = @as(u64, dst_ip) << 32 | @as(u64, dst_port) << 16 | (@as(u64, sock.local_port) & 0xFFFF);

    const buf_ptr_idx = shm.shmAllocBufferWithWatermark(false) orelse {
        if (sampleHotLog(&udp_pool_exhausted_logs)) {
            std.log.err("[UDP_SENDTO_ERR] shmAllocBufferWithWatermark failed (WouldBlock, sampled 1/1024)", .{});
        }
        return error.WouldBlock;
    };
    const buffers = shm.g_buffers orelse {
        // 已分配的 buffer 必须归还，否则池会单调泄漏至彻底耗尽。
        shm.shmReleaseBuffer(buf_ptr_idx);
        if (sampleHotLog(&udp_buffers_null_logs)) {
            std.log.err("[UDP_SENDTO_ERR] g_buffers is null! (sampled 1/1024)", .{});
        }
        return error.WouldBlock;
    };
    const slice = buffers[buf_ptr_idx * shm.g_buffer_size .. buf_ptr_idx * shm.g_buffer_size + shm.g_buffer_size];
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = encoded_conn_id,
        .buf_index = buf_ptr_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = ShmDescriptor.FLAG_UDP,
    };

    const push_res = shm.txPushWithStatus(desc);
    if (!push_res.ok) {
        shm.shmReleaseBuffer(buf_ptr_idx);
        if (sampleHotLog(&udp_tx_full_logs)) {
            std.log.err("[UDP_SENDTO_ERR] txPush returned false (WouldBlock, sampled 1/1024)", .{});
        }
        return error.WouldBlock;
    }

    // 原子读取 tx_eventfd：并发 close 已置 -1 时退回 app 级共享 eventfd，
    // 保证 daemon 仍能被唤醒消费本描述符（daemon 负责丢弃已关闭连接的数据）。
    const sock_tx_fd = sock.tx_eventfd.load(.acquire);
    const tx_fd = if (sock_tx_fd >= 0) sock_tx_fd else ipc.app_tx_eventfd;
    if (tx_fd >= 0) {
        transfer.notifyTxFd(tx_fd);
        // A private fd may be closed by another thread; flush it before
        // releasing the socket lock. Shared app fd is explicitly woken by
        // udpClose after admitted senders finish.
        if (tx_fd != ipc.app_tx_eventfd) transfer.flushPendingTxNotify();
    }

    return write_len;
}

/// UDP 批量极速下发（P0-PERF: 一次原子无锁获取 socket、单次批量写入 TX ring，单次批量 eventfd 通知）
pub fn udpAllocTxBuffer() ?[]u8 {
    const buffers = shm.g_buffers orelse return null;
    const buf_size = shm.g_buffer_size;
    const idx = shm.shmAllocBufferWithWatermark(false) orelse return null;
    return buffers[idx * buf_size .. (idx + 1) * buf_size];
}

pub fn udpReleaseTxBuffer(slice: []u8) void {
    const buffers = shm.g_buffers orelse return;
    const buf_size = shm.g_buffer_size;
    if (buf_size == 0 or slice.len != buf_size) return;
    const buf_start = @intFromPtr(buffers);
    const total_len = shm.g_buffer_count * buf_size;
    const ptr = @intFromPtr(slice.ptr);
    if (ptr >= buf_start and ptr < buf_start + total_len and (ptr - buf_start) % buf_size == 0) {
        const idx: u32 = @intCast((ptr - buf_start) / buf_size);
        shm.shmReleaseBuffer(idx);
    }
}

pub fn udpSendBatch(handle: UdpHandle, msgs: anytype) usize {
    if (msgs.len == 0) return 0;
    const sock = acquireSock(handle) orelse return 0;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    const state = sockState(sock);
    if (state != .bound) return 0;

    const buffers = shm.g_buffers orelse return 0;
    const buf_size = shm.g_buffer_size;
    if (buf_size == 0 or shm.g_buffer_count < 2) return 0;
    const buf_start = @intFromPtr(buffers);
    const total_len = shm.g_buffer_count * buf_size;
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
            // Slot zero is reserved and can never be transferred to daemon.
            if (buf_ptr_idx == 0) break;
            for (descs[0..valid_count]) |prior| {
                if (prior.buf_index == buf_ptr_idx) return finishUdpBatch(sock, descs[0..valid_count], is_internal_alloc[0..valid_count]);
            }
            write_len = @min(buf_size, dlen);
            is_internal_alloc[valid_count] = false;
        } else {
            buf_ptr_idx = shm.shmAllocBufferWithWatermark(false) orelse break;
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

    return finishUdpBatch(sock, descs[0..valid_count], is_internal_alloc[0..valid_count]);
}

fn finishUdpBatch(sock: *UdpSocket, descs: []const ShmDescriptor, is_internal_alloc: []const bool) usize {
    if (descs.len == 0) return 0;

    const pushed = shm.txPushBatch(descs);
    if (pushed < descs.len) {
        // 关键防护（P0.1 租约守恒）：仅释放本函数内部临时申请的描述符。
        // 调用方预租借（is_shm == true）的缓冲区所有权在调用方，由其统一通过 releaseTxBuffer 释放，
        // 杜绝双重释放 (double-free) 导致 SHM 空闲链表损坏。
        for (descs[pushed..], is_internal_alloc[pushed..]) |d, internal| {
            if (internal) {
                shm.shmReleaseBuffer(d.buf_index);
            }
        }
    }

    if (pushed > 0) {
        const sock_tx_fd = sock.tx_eventfd.load(.acquire);
        const tx_fd = if (sock_tx_fd >= 0) sock_tx_fd else ipc.app_tx_eventfd;
        if (tx_fd >= 0) {
            transfer.notifyTxFd(tx_fd);
            if (tx_fd != ipc.app_tx_eventfd) transfer.flushPendingTxNotify();
        }
    }

    return pushed;
}

pub const udpSendTransmitBatch = udpSendBatch;

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    const sock = acquireSock(handle) orelse return error.BadFd;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return error.ConnectionClosed;

    const buffers = shm.g_buffers orelse return error.WouldBlock;
    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    if (try shm.poolUdpRxForPortReserved(sock.local_port, &udp_desc)) {
        const read_len = @min(out.len, udp_desc.data_len);
        const base_idx = @as(usize, udp_desc.slot_id) * shm.g_buffer_size + udp_desc.data_offset;
        const slice = buffers[base_idx .. base_idx + udp_desc.data_len];
        @memcpy(out[0..read_len], slice[0..read_len]);
        try @import("udp_lease.zig").releaseReserved(udp_desc.slot_id);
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

pub fn recvZc(handle: UdpHandle) !conn.ZcBuffer {
    const sock = acquireSock(handle) orelse return error.BadFd;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return error.ConnectionClosed;

    const buffers = shm.g_buffers orelse return error.WouldBlock;
    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    var lease: ?*anyopaque = null;
    if (try shm.poolUdpRxForPortLeased(sock.local_port, &udp_desc, &lease)) {
        const base_idx = @as(usize, udp_desc.slot_id) * shm.g_buffer_size + udp_desc.data_offset;
        const slice = buffers[base_idx .. base_idx + udp_desc.data_len];
        return conn.ZcBuffer{
            .data = slice,
            .handle = lease.?,
        };
    }

    return error.WouldBlock;
}

pub fn recvUdpZc(handle: UdpHandle) !@import("../../traits/socket.zig").UdpDatagramView {
    const sock = acquireSock(handle) orelse return error.BadFd;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return error.ConnectionClosed;
    const buffers = shm.g_buffers orelse return error.WouldBlock;
    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    var lease: ?*anyopaque = null;
    if (try shm.poolUdpRxForPortLeased(sock.local_port, &udp_desc, &lease)) {
        const base_idx = @as(usize, udp_desc.slot_id) * shm.g_buffer_size + udp_desc.data_offset;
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
pub fn recvUdpBatchZc(handle: UdpHandle, out: []@import("../../traits/socket.zig").UdpDatagramView) usize {
    if (out.len == 0) return 0;
    const sock = acquireSock(handle) orelse return 0;
    defer releaseSock(sock);

    sock.mutex.lock();
    defer sock.mutex.unlock();
    if (sockState(sock) != .bound) return 0;
    const buffers = shm.g_buffers orelse return 0;
    const buf_size = shm.g_buffer_size;

    var descs: [64]zabi.shm_pool.ShmUdpDesc = undefined;
    var leases: [64]?*anyopaque = [_]?*anyopaque{null} ** 64;
    const max_batch = @min(out.len, 64);
    var popped: usize = 0;
    while (popped < max_batch) {
        const ready = shm.poolUdpRxForPortLeased(sock.local_port, &descs[popped], &leases[popped]) catch break;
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

// ==== P1-3 盲区确定性单测：UDP 热日志采样 / socket 引用计数生命周期 ====

test "udp: batch rejects oversized datagram before acquiring a buffer" {
    const testing = std.testing;
    const handle: UdpHandle = 777002;
    const sock = try UdpSocket.create(handle, 4444);
    {
        errdefer releaseSock(sock);
        udp_mutex.lock();
        defer udp_mutex.unlock();
        try udp_sockets.put(handle, sock);
    }
    defer {
        udp_mutex.lock();
        _ = udp_sockets.remove(handle);
        udp_mutex.unlock();
        const idx = udpCacheIdx(handle);
        g_udp_cache[idx].handle.store(0, .release);
        g_udp_cache[idx].sock.store(0, .monotonic);
        releaseSock(sock);
    }
    const old_buffers = shm.g_buffers;
    const old_size = shm.g_buffer_size;
    const old_count = shm.g_buffer_count;
    defer {
        shm.g_buffers = old_buffers;
        shm.g_buffer_size = old_size;
        shm.g_buffer_count = old_count;
    }
    var backing: [8]u8 = undefined;
    shm.g_buffers = &backing;
    shm.g_buffer_size = backing.len;
    shm.g_buffer_count = 1;
    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
    const Datagram = struct { data: []const u8, dst: Destination };
    const messages = [_]Datagram{.{ .data = "123456789", .dst = .{ .family = .ipv4, .ip = 1, .port = 80 } }};
    try testing.expectEqual(@as(usize, 0), udpSendBatch(handle, &messages));
    try testing.expectError(error.MessageTooLong, udpSendTo(handle, 1, 80, "123456789"));
}

test "udp: batch transfers only the pushed prefix and preserves caller buffers on full ring" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const handle: UdpHandle = 777003;
    const sock = try UdpSocket.create(handle, 4444);
    {
        errdefer releaseSock(sock);
        udp_mutex.lock();
        defer udp_mutex.unlock();
        try udp_sockets.put(handle, sock);
    }
    defer {
        udp_mutex.lock();
        _ = udp_sockets.remove(handle);
        udp_mutex.unlock();
        const idx = udpCacheIdx(handle);
        g_udp_cache[idx].handle.store(0, .release);
        g_udp_cache[idx].sock.store(0, .monotonic);
        releaseSock(sock);
    }

    var saved_shm = shm.ShmContext{};
    saved_shm.syncFromGlobals();
    const saved_tx_fd = ipc.app_tx_eventfd;
    const header = try allocator.create(shm.ShmPoolHeader);
    defer allocator.destroy(header);
    const free_stack = try allocator.alloc(u32, 64);
    defer allocator.free(free_stack);
    const refs = try allocator.alloc(std.atomic.Value(u32), 64);
    defer allocator.free(refs);
    const backing = try allocator.alloc(u8, 64 * 8);
    defer allocator.free(backing);
    var ring: [2]shm.ShmSlot = undefined;
    defer {
        _ = shm.shmDrainLocalMagazine();
        saved_shm.syncToGlobals();
        ipc.app_tx_eventfd = saved_tx_fd;
    }
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 64;
    header.buffer_size = 8;
    header.ring_capacity = 2;
    header.ring_mask = 1;
    header.free_stack_top = 63;
    for (1..64) |i| free_stack[i - 1] = @intCast(i);
    for (refs) |*ref| ref.* = .init(0);
    for (&ring, 0..) |*slot, i| {
        slot.* = .{ .sequence = .init(i), .desc = undefined };
    }
    var fixture = shm.ShmContext{
        .pool_header = header,
        .tx_ring = &ring,
        .ref_counts = refs.ptr,
        .free_stack = free_stack.ptr,
        .buffers = backing.ptr,
        .buffer_size = 8,
        .buffer_count = 64,
    };
    fixture.syncToGlobals();
    ipc.app_tx_eventfd = -1;

    // A sender may stop polling while another thread closes this socket. The
    // successful batch must publish its notification before the sender exits.
    const raw_eventfd = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw_eventfd));
    const eventfd: i32 = @intCast(raw_eventfd);
    defer _ = std.os.linux.close(eventfd);
    transfer.flushPendingTxNotify();
    sock.tx_eventfd.store(eventfd, .release);

    const borrowed = udpAllocTxBuffer() orelse return error.TestUnexpectedResult;
    const borrowed_idx: u32 = @intCast((@intFromPtr(borrowed.ptr) - @intFromPtr(backing.ptr)) / 8);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 62), header.free_stack_top);
    udpReleaseTxBuffer(borrowed[1..]);
    udpReleaseTxBuffer(borrowed[0..4]);
    const borrowed_offset = @intFromPtr(borrowed.ptr) - @intFromPtr(backing.ptr);
    udpReleaseTxBuffer(backing[borrowed_offset + 1 ..][0..8]);
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());

    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
    const Datagram = struct { data: []const u8, dst: Destination };
    const dst = Destination{ .family = .ipv4, .ip = 1, .port = 80 };
    const reserved = [_]Datagram{.{ .data = backing[0..3], .dst = dst }};
    try testing.expectEqual(@as(usize, 0), udpSendBatch(handle, &reserved));
    try testing.expectEqual(@as(u64, 0), header.tx_write_index.load(.acquire));
    shm.g_buffer_size = 0;
    const empty = [_]Datagram{.{ .data = backing[0..0], .dst = dst }};
    try testing.expectEqual(@as(usize, 0), udpSendBatch(handle, &empty));
    shm.g_buffer_size = 8;
    const msgs = [_]Datagram{
        .{ .data = borrowed[0..3], .dst = dst },
        .{ .data = "second", .dst = dst },
        .{ .data = "third", .dst = dst },
    };
    try testing.expectEqual(@as(usize, 2), udpSendBatch(handle, &msgs));
    var notification: u64 = 0;
    const read_result = std.os.linux.read(eventfd, @ptrCast(&notification), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(read_result));
    try testing.expectEqual(@as(u64, 1), notification);
    try testing.expectEqual(@as(u64, 2), header.tx_write_index.load(.acquire));
    try testing.expectEqual(borrowed_idx, ring[0].desc.buf_index);
    try testing.expectEqualStrings("second", backing[ring[1].desc.buf_index * 8 ..][0..6]);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 61), header.free_stack_top);

    // The daemon owns the pushed prefix; only its completion releases it.
    shm.shmReleaseBuffer(ring[0].desc.buf_index);
    shm.shmReleaseBuffer(ring[1].desc.buf_index);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);

    header.tx_write_index.store(0, .release);
    header.tx_read_index.store(0, .release);
    for (&ring, 0..) |*slot, i| slot.sequence.store(i, .release);
    try testing.expectEqual(@as(usize, 1), try udpSendTo(handle, 1, 80, "x"));
    notification = 0;
    const single_read = std.os.linux.read(eventfd, @ptrCast(&notification), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(single_read));
    try testing.expectEqual(@as(u64, 1), notification);
    shm.shmReleaseBuffer(ring[0].desc.buf_index);
    _ = shm.shmDrainLocalMagazine();
    header.tx_write_index.store(0, .release);
    header.tx_read_index.store(0, .release);
    for (&ring, 0..) |*slot, i| slot.sequence.store(i, .release);
    const once = udpAllocTxBuffer() orelse return error.TestUnexpectedResult;
    _ = shm.shmDrainLocalMagazine();
    const repeated = [_]Datagram{
        .{ .data = once[0..2], .dst = dst },
        .{ .data = once[0..2], .dst = dst },
        .{ .data = "after", .dst = dst },
    };
    try testing.expectEqual(@as(usize, 1), udpSendBatch(handle, &repeated));
    try testing.expectEqual(@as(u64, 1), header.tx_write_index.load(.acquire));
    shm.shmReleaseBuffer(ring[0].desc.buf_index);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);

    header.tx_write_index.store(2, .release);
    header.tx_read_index.store(0, .release);
    const pending = udpAllocTxBuffer() orelse return error.TestUnexpectedResult;
    _ = shm.shmDrainLocalMagazine();
    const full_msgs = [_]Datagram{
        .{ .data = pending[0..2], .dst = dst },
        .{ .data = "copy", .dst = dst },
    };
    try testing.expectEqual(@as(usize, 0), udpSendBatch(handle, &full_msgs));
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 62), header.free_stack_top);
    udpReleaseTxBuffer(pending);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);
}

test "P1-3: sampleHotLog emits first occurrence then every 1024th" {
    const testing = std.testing;
    var ctr = std.atomic.Value(u64).init(0);
    try testing.expect(sampleHotLog(&ctr)); // n == 0
    var i: u64 = 1;
    while (i < 1024) : (i += 1) {
        try testing.expect(!sampleHotLog(&ctr));
    }
    try testing.expect(sampleHotLog(&ctr)); // n == 1024
}

test "P1-3: udp sock refcount lifecycle across cached acquire paths" {
    const testing = std.testing;
    const handle: UdpHandle = 777001;

    // handle 0 一律不可得。
    try testing.expectEqual(@as(?*UdpSocket, null), acquireSock(0));

    const sock = try UdpSocket.create(handle, 4444);
    {
        udp_mutex.lock();
        defer udp_mutex.unlock();
        try udp_sockets.put(handle, sock);
    }

    // 慢路径回填无锁缓存（refs 2），再取走快路径（refs 3）。
    const a = acquireSock(handle) orelse return error.TestUnexpectedResult;
    const b = acquireSock(handle) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(a, b);
    try testing.expectEqual(@as(u32, 3), sock.refs.load(.acquire));
    releaseSock(a);
    releaseSock(b);
    try testing.expectEqual(@as(u32, 1), sock.refs.load(.acquire));

    // 从 map 摘除 + 置 closed：快路径被状态双检拦截，慢路径 map miss → 不可再获取。
    {
        udp_mutex.lock();
        defer udp_mutex.unlock();
        _ = udp_sockets.remove(handle);
    }
    sock.state.store(@intFromEnum(conn.ConnState.closed), .release);
    try testing.expectEqual(@as(?*UdpSocket, null), acquireSock(handle));
    try testing.expectEqual(@as(u32, 1), sock.refs.load(.acquire));

    // 必须先失效缓存条目再释放最后一份引用，否则缓存悬挂已释放指针。
    const idx = udpCacheIdx(handle);
    g_udp_cache[idx].handle.store(0, .release);
    g_udp_cache[idx].sock.store(0, .monotonic);
    releaseSock(sock);
}

test "udp: duplicate daemon handle reuses the existing socket" {
    const handle: UdpHandle = 0xf123456789;
    const sock = try UdpSocket.create(handle, 44001);
    {
        udp_mutex.lock();
        defer udp_mutex.unlock();
        udp_sockets.put(handle, sock) catch |err| {
            releaseSock(sock);
            return err;
        };
    }
    defer {
        udp_mutex.lock();
        _ = udp_sockets.remove(handle);
        udp_mutex.unlock();
        releaseSock(sock);
    }
    try std.testing.expect(try alreadyOpen(handle, 44001));
    try std.testing.expectError(error.BadFd, alreadyOpen(handle, 44002));
    try std.testing.expectEqual(@as(u32, 1), sock.refs.load(.acquire));
    sock.state.store(@intFromEnum(conn.ConnState.closed), .release);
    try std.testing.expectError(error.BadFd, alreadyOpen(handle, 44001));
}

test "udp: pending close blocks the old handle only for its port" {
    runtime.lockControlMutex("testPendingUdpRebind");
    defer runtime.control_mutex.unlock();
    const port: u16 = 44003;
    const other_port: u16 = 44004;
    const saved = recently_closed_udp[port];
    const other_saved = recently_closed_udp[other_port];
    defer {
        recently_closed_udp[port] = saved;
        recently_closed_udp[other_port] = other_saved;
    }
    recently_closed_udp[port] = 0x1234;
    recently_closed_udp[other_port] = 0;
    try std.testing.expectError(error.WouldBlock, rejectPendingRebind(port, 0x1234));
    try rejectPendingRebind(port, 0x1235);
    try rejectPendingRebind(other_port, 0x1234);
}

test "udp: close wakes the shared TX fd for another sender thread" {
    const testing = std.testing;
    const handle: UdpHandle = 0xf123456791;
    const raw_fd = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw_fd));
    const eventfd: i32 = @intCast(raw_fd);
    defer _ = std.os.linux.close(eventfd);
    const saved_fd = ipc.app_tx_eventfd;
    ipc.app_tx_eventfd = eventfd;
    defer ipc.app_tx_eventfd = saved_fd;
    runtime.lockControlMutex("testSharedUdpWake");
    const saved_closed = recently_closed_udp[44006];
    runtime.control_mutex.unlock();
    defer {
        runtime.lockControlMutex("testSharedUdpWakeCleanup");
        recently_closed_udp[44006] = saved_closed;
        runtime.control_mutex.unlock();
    }

    const sock = try UdpSocket.create(handle, 44006);
    udp_mutex.lock();
    udp_sockets.put(handle, sock) catch |err| {
        udp_mutex.unlock();
        releaseSock(sock);
        return err;
    };
    udp_mutex.unlock();
    var closed = false;
    // Unit fixture has no daemon; retire the queued close before restoring
    // the shared fd even if a later assertion fails.
    defer if (closed) @import("close_queue.zig").flushPendingCloses();
    defer if (!closed) {
        udp_mutex.lock();
        _ = udp_sockets.remove(handle);
        udp_mutex.unlock();
        releaseSock(sock);
    };
    const c = try conn.allocConn();
    c.conn_id = handle;
    conn.putConnCached(handle, c) catch |err| {
        conn.releaseConn(c);
        return err;
    };
    defer if (!closed) {
        if (conn.removeConnCached(handle)) |left| conn.releaseConn(left);
    };

    const Sender = struct {
        fn run(s: *UdpSocket, fd: i32) void {
            s.mutex.lock();
            defer s.mutex.unlock();
            transfer.notifyTxFd(fd);
        }
    };
    const thread = try std.Thread.spawn(.{}, Sender.run, .{ sock, eventfd });
    thread.join();
    var count: u64 = 0;
    const before = std.os.linux.read(eventfd, @ptrCast(&count), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.AGAIN, std.os.linux.errno(before));
    try udpClose(handle);
    closed = true;
    const after = std.os.linux.read(eventfd, @ptrCast(&count), @sizeOf(u64));
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(after));
    try testing.expectEqual(@as(u64, 1), count);
}

test "udp: retained socket operations reject after close" {
    const handle: UdpHandle = 0xf123456790;
    const sock = try UdpSocket.create(handle, 44005);
    udp_mutex.lock();
    udp_sockets.put(handle, sock) catch |err| {
        udp_mutex.unlock();
        releaseSock(sock);
        return err;
    };
    udp_mutex.unlock();
    defer {
        udp_mutex.lock();
        _ = udp_sockets.remove(handle);
        udp_mutex.unlock();
        releaseSock(sock);
    }
    const Runner = struct {
        handle: UdpHandle,
        mode: u8,
        rejected: bool = false,
        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            var batch: [1]@import("../../traits/socket.zig").UdpDatagramView = undefined;
            switch (self.mode) {
                0 => {
                    _ = udpRecv(self.handle, &buf) catch |err| {
                        self.rejected = err == error.ConnectionClosed;
                        return;
                    };
                },
                1 => {
                    _ = recvZc(self.handle) catch |err| {
                        self.rejected = err == error.ConnectionClosed;
                        return;
                    };
                },
                2 => {
                    _ = recvUdpZc(self.handle) catch |err| {
                        self.rejected = err == error.ConnectionClosed;
                        return;
                    };
                },
                3 => self.rejected = recvUdpBatchZc(self.handle, &batch) == 0,
                else => {
                    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
                    const Datagram = struct { data: []const u8, dst: Destination };
                    const messages = [_]Datagram{.{ .data = "x", .dst = .{ .family = .ipv4, .ip = 1, .port = 53 } }};
                    self.rejected = udpSendBatch(self.handle, &messages) == 0;
                },
            }
        }
    };
    for (0..5) |mode| {
        sock.state.store(@intFromEnum(conn.ConnState.bound), .release);
        sock.mutex.lock();
        var runner: Runner = .{ .handle = handle, .mode = @intCast(mode) };
        const thread = std.Thread.spawn(.{}, Runner.run, .{&runner}) catch |err| {
            sock.mutex.unlock();
            return err;
        };
        var spins: usize = 0;
        while (sock.refs.load(.acquire) != 2 and spins < 10_000_000) : (spins += 1) std.atomic.spinLoopHint();
        if (sock.refs.load(.acquire) != 2) {
            sock.mutex.unlock();
            thread.join();
            return error.TestUnexpectedResult;
        }
        sock.state.store(@intFromEnum(conn.ConnState.closed), .release);
        sock.mutex.unlock();
        thread.join();
        try std.testing.expect(runner.rejected);
    }
}

/// Readiness uses the same worker affinity and destination selection as receive.
pub fn udpHasPending(handle: UdpHandle) bool {
    const sock = acquireSock(handle) orelse return false;
    defer releaseSock(sock);
    return shm.poolUdpRxForPort(sock.local_port, null) catch false;
}

test "udp: socket receives isolate interleaved ports and transfer leases exactly once" {
    const testing = std.testing;
    const first_handle: UdpHandle = 778101;
    const second_handle: UdpHandle = 778102;
    const first = try UdpSocket.create(first_handle, 41001);
    const second = try UdpSocket.create(second_handle, 41002);
    udp_mutex.lock();
    defer udp_mutex.unlock();
    try udp_sockets.put(first_handle, first);
    try udp_sockets.put(second_handle, second);
    // acquireSock takes udp_mutex, so release it during the exercise.
    udp_mutex.unlock();
    defer {
        udp_mutex.lock();
        _ = udp_sockets.remove(first_handle);
        _ = udp_sockets.remove(second_handle);
        for ([_]UdpHandle{ first_handle, second_handle }) |handle| {
            g_udp_cache[udpCacheIdx(handle)].handle.store(0, .release);
            g_udp_cache[udpCacheIdx(handle)].sock.store(0, .monotonic);
        }
        releaseSock(first);
        releaseSock(second);
    }
    const header = try testing.allocator.create(shm.ShmPoolHeader);
    defer testing.allocator.destroy(header);
    var saved = shm.ShmContext{};
    saved.syncFromGlobals();
    const old_worker = shm.tl_worker_id;
    defer {
        _ = shm.shmDrainLocalMagazine();
        saved.syncToGlobals();
        shm.tl_worker_id = old_worker;
    }
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 5;
    header.buffer_size = 8;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    var refs: [5]std.atomic.Value(u32) = undefined;
    for (&refs) |*ref| ref.* = .init(1);
    var free_stack: [5]u32 = undefined;
    var backing: [40]u8 = @splat(0);
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    for (0..4) |i| {
        ring[i] = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
        ring[i].slot_id = @intCast(i + 1);
        ring[i].dst_port = if (i % 2 == 0) 41001 else 41002;
        ring[i].src_port = @intCast(500 + i);
        ring[i].data_len = 1;
        backing[(i + 1) * 8] = @intCast('a' + i);
    }
    header.udp_rx_sub_rings[0].write_index.store(4, .release);
    var fixture = shm.ShmContext{
        .pool_header = header,
        .udp_rx_ring = &ring,
        .buffers = &backing,
        .ref_counts = &refs,
        .free_stack = &free_stack,
        .buffer_size = 8,
        .buffer_count = 5,
    };
    fixture.syncToGlobals();
    shm.tl_worker_id = null;
    try testing.expect(udpHasPending(first_handle));
    try testing.expect(udpHasPending(second_handle));
    const lease = try recvUdpZc(second_handle);
    try testing.expectEqualStrings("b", lease.data);
    try testing.expectEqual(@as(u16, 41002), lease.local_port);
    try testing.expectEqual(@as(u16, 501), lease.remote_port);
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    try testing.expectEqual(@as(u32, 1), refs[2].load(.acquire));
    var output: [8]u8 = undefined;
    const copied = try udpRecv(first_handle, &output);
    try testing.expectEqualStrings("a", output[0..copied.n]);
    try testing.expectEqual(@as(u32, 1), header.free_stack_top);
    const copied_second = try udpRecv(first_handle, &output);
    try testing.expectEqualStrings("c", output[0..copied_second.n]);
    try testing.expect(!udpHasPending(first_handle));
    try testing.expectError(error.WouldBlock, udpRecv(first_handle, &output));
    try testing.expect(udpHasPending(second_handle));
    const last = try recvUdpZc(second_handle);
    try testing.expectEqualStrings("d", last.data);
    try testing.expect(!udpHasPending(second_handle));
    // The two copy receives returned their buffers; ZC leases remain owned by
    // the caller until their encoded slot handles are explicitly released.
    try testing.expectEqual(@as(u32, 2), header.free_stack_top);
    transfer.releaseZcBuffer(lease.lease_handle.?);
    transfer.releaseZcBuffer(last.lease_handle.?);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
    for (refs[1..]) |ref| try testing.expectEqual(@as(u32, 0), ref.load(.acquire));

    // A corrupt range must remain owned by the ring; it must not expose the
    // adjacent buffer, nor be silently released as if its ownership were valid.
    const corrupt_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    var corrupt = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    corrupt.slot_id = corrupt_slot;
    corrupt.dst_port = 41001;
    corrupt.data_offset = 7;
    corrupt.data_len = 2;
    const read_before = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[read_before & 3] = corrupt;
    header.udp_rx_sub_rings[0].write_index.store(read_before + 1, .release);
    try testing.expectError(error.InvalidUdpDescriptor, udpRecv(first_handle, &output));
    try testing.expectError(error.InvalidUdpDescriptor, recvZc(first_handle));
    try testing.expectError(error.InvalidUdpDescriptor, recvUdpZc(first_handle));
    try testing.expectError(error.InvalidUdpDescriptor, shm.poolUdpRxClearPort(41001));
    var views: [1]@import("../../traits/socket.zig").UdpDatagramView = undefined;
    try testing.expectEqual(@as(usize, 0), recvUdpBatchZc(first_handle, &views));
    try testing.expectEqual(read_before, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(@as(u32, 1), refs[corrupt_slot].load(.acquire));
    ring[read_before & 3].slot_id = 0;
    try testing.expectError(error.InvalidUdpDescriptor, udpRecv(first_handle, &output));
    ring[read_before & 3].slot_id = header.buffer_count;
    try testing.expectError(error.InvalidUdpDescriptor, udpRecv(first_handle, &output));
    try testing.expectEqual(read_before, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    ring[read_before & 3].slot_id = corrupt_slot;
    ring[read_before & 3].data_offset = 0;
    ring[read_before & 3].data_len = 1;
    _ = try udpRecv(first_handle, &output);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // A batch returns its valid prefix without consuming the corrupt suffix.
    const prefix_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const suffix_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const batch_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    var item = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    item.dst_port = 41001;
    item.slot_id = prefix_slot;
    item.data_len = 1;
    ring[batch_read & 3] = item;
    item.slot_id = suffix_slot;
    item.data_offset = 7;
    item.data_len = 2;
    ring[(batch_read + 1) & 3] = item;
    header.udp_rx_sub_rings[0].write_index.store(batch_read + 2, .release);
    var pair: [2]@import("../../traits/socket.zig").UdpDatagramView = undefined;
    try testing.expectEqual(@as(usize, 1), recvUdpBatchZc(first_handle, &pair));
    try testing.expectEqual(batch_read + 1, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectError(error.InvalidUdpDescriptor, udpRecv(first_handle, &output));
    transfer.releaseZcBuffer(pair[0].lease_handle.?);
    ring[(batch_read + 1) & 3].data_offset = 0;
    ring[(batch_read + 1) & 3].data_len = 1;
    _ = try udpRecv(first_handle, &output);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // Copyable zero-copy views must not return the same pool slot twice.
    const leased_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const lease_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    var lease_desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    lease_desc.slot_id = leased_slot;
    lease_desc.dst_port = 41001;
    lease_desc.data_len = 1;
    ring[lease_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(lease_read + 1, .release);
    const duplicate = try recvUdpZc(first_handle);
    _ = shm.shmDrainLocalMagazine();
    transfer.releaseZcBuffer(duplicate.lease_handle.?);
    const after_first_release = header.free_stack_top;
    transfer.releaseZcBuffer(duplicate.lease_handle.?);
    try testing.expectEqual(after_first_release, header.free_stack_top);

    // A copied old handle must not release the same slot after it is reused.
    const saved_refill = shm.g_magazine_batch_refill;
    shm.g_magazine_batch_refill = 1;
    const reused_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    shm.g_magazine_batch_refill = saved_refill;
    try testing.expectEqual(leased_slot, reused_slot);
    const reused_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[reused_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(reused_read + 1, .release);
    const current = try recvUdpZc(first_handle);
    // A duplicate descriptor cannot be consumed while its slot is leased.
    const busy_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[busy_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(busy_read + 1, .release);
    try testing.expectError(error.UdpLeaseBusy, recvUdpZc(first_handle));
    try testing.expectError(error.UdpLeaseBusy, udpRecv(first_handle, &output));
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41001));
    try testing.expectEqual(busy_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    const before_stale_release = shm.localMagazineCount();
    transfer.releaseZcBuffer(duplicate.lease_handle.?);
    try testing.expectEqual(before_stale_release, shm.localMagazineCount());
    transfer.releaseZcBuffer(current.lease_handle.?);
    try testing.expectError(error.UdpLeaseBusy, recvUdpZc(first_handle));
    try testing.expectError(error.UdpLeaseBusy, udpRecv(first_handle, &output));
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41001));
    try testing.expectEqual(busy_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectEqual(before_stale_release, shm.localMagazineCount());
    // The test fixture can prove the duplicate is synthetic and recover it.
    header.udp_rx_sub_rings[0].read_index.store(busy_read + 1, .release);
    @import("udp_lease.zig").testOnlyUnquarantine(reused_slot);
    shm.shmReleaseBuffer(reused_slot);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // A copy/cleanup reservation also blocks a zero-copy claim until returned.
    const reserved_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    lease_desc.slot_id = reserved_slot;
    const reserved_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[reserved_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(reserved_read + 1, .release);
    try @import("udp_lease.zig").reserve(reserved_slot);
    try testing.expectError(error.UdpLeaseBusy, recvUdpZc(first_handle));
    try testing.expectEqual(@as(usize, 0), recvUdpBatchZc(first_handle, &pair));
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41001));
    try testing.expectEqual(reserved_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expectError(error.UdpLeaseBusy, @import("udp_lease.zig").releaseReserved(reserved_slot));
    try testing.expectError(error.UdpLeaseBusy, recvUdpZc(first_handle));
    header.udp_rx_sub_rings[0].read_index.store(reserved_read + 1, .release);
    @import("udp_lease.zig").testOnlyUnquarantine(reserved_slot);
    shm.shmReleaseBuffer(reserved_slot);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // Exactly one of two concurrent releases returns the slot to the pool.
    const concurrent_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    lease_desc.slot_id = concurrent_slot;
    const concurrent_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[concurrent_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(concurrent_read + 1, .release);
    const concurrent = try recvUdpZc(first_handle);
    _ = shm.shmDrainLocalMagazine();
    const Release = struct {
        fn run(token: *anyopaque) void {
            transfer.releaseZcBuffer(token);
            _ = shm.shmDrainLocalMagazine();
        }
    };
    const release_thread_a = try std.Thread.spawn(.{}, Release.run, .{concurrent.lease_handle.?});
    const release_thread_b = try std.Thread.spawn(.{}, Release.run, .{concurrent.lease_handle.?});
    release_thread_a.join();
    release_thread_b.join();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // Reproduce the remaining ABI gap: a descriptor first observed after the
    // slot has been returned and reallocated is indistinguishable from a new
    // packet, and releasing it can expose the live owner's slot again.
    shm.g_magazine_batch_refill = 1;
    defer shm.g_magazine_batch_refill = saved_refill;
    const old_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    lease_desc.slot_id = old_slot;
    const old_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[old_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(old_read + 1, .release);
    const old_view = try recvUdpZc(first_handle);
    transfer.releaseZcBuffer(old_view.lease_handle.?);
    const live_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(old_slot, live_slot);
    const late_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[late_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(late_read + 1, .release);
    const stale_view = try recvUdpZc(first_handle);
    transfer.releaseZcBuffer(stale_view.lease_handle.?);
    const alias_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(live_slot, alias_slot);
    // Both simulated owners alias one slot: return it exactly once.
    shm.shmReleaseBuffer(alias_slot);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
}

test "udp ownership: generation protection prevents stale descriptor from aliasing reused slot" {
    if (comptime @bitSizeOf(usize) < 64) return;
    const testing = std.testing;

    const mapping_bytes = try zabi.udp_ownership.Table.requiredBytes(8);
    const mmap_mem = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(mmap_mem);
    const region = mmap_mem[0..mapping_bytes];
    const incarnation = [_]u8{0x55} ** 16;
    const ownership_table = try zabi.udp_ownership.Table.initialize(region, 8, incarnation);

    const old_table = shm.g_udp_ownership_table;
    defer shm.setUdpOwnershipTable(old_table);
    shm.setUdpOwnershipTable(ownership_table);

    const first_handle: UdpHandle = 99881;
    const first = try UdpSocket.create(first_handle, 41005);
    udp_mutex.lock();
    try udp_sockets.put(first_handle, first);
    udp_mutex.unlock();
    defer {
        udp_mutex.lock();
        _ = udp_sockets.remove(first_handle);
        g_udp_cache[udpCacheIdx(first_handle)].handle.store(0, .release);
        g_udp_cache[udpCacheIdx(first_handle)].sock.store(0, .monotonic);
        releaseSock(first);
        udp_mutex.unlock();
    }

    const header = try testing.allocator.create(shm.ShmPoolHeader);
    defer testing.allocator.destroy(header);
    var saved = shm.ShmContext{};
    saved.syncFromGlobals();
    const old_worker = shm.tl_worker_id;
    defer {
        _ = shm.shmDrainLocalMagazine();
        saved.syncToGlobals();
        shm.tl_worker_id = old_worker;
    }

    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 8;
    header.buffer_size = 8;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    var refs: [8]std.atomic.Value(u32) = undefined;
    for (&refs) |*ref| ref.* = .init(1);
    var free_stack: [8]u32 = undefined;
    var backing: [64]u8 = @splat(0);
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    for (0..4) |i| {
        ring[i] = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    }

    var fixture = shm.ShmContext{
        .pool_header = header,
        .udp_rx_ring = &ring,
        .buffers = &backing,
        .ref_counts = &refs,
        .free_stack = &free_stack,
        .buffer_size = 8,
        .buffer_count = 8,
        .udp_ownership_table = ownership_table,
    };
    fixture.syncToGlobals();
    shm.tl_worker_id = 0;
    for (1..5) |i| shm.shmReleaseBuffer(@intCast(i));
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);

    // 1. Allocate a slot and simulate daemon publishing it with generation 1
    const old_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    const cell1 = try ownership_table.cell(old_slot);
    const gen1 = try cell1.begin();
    try cell1.publish(gen1);

    var lease_desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    lease_desc.slot_id = old_slot;
    lease_desc.dst_port = 41005;
    lease_desc.data_len = 1;
    try zabi.udp_ownership.setDescriptorGeneration(&lease_desc, gen1);

    const old_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[old_read & 3] = lease_desc;
    header.udp_rx_sub_rings[0].write_index.store(old_read + 1, .release);

    // A process-local conflict happens after the sidecar claim while the
    // descriptor is still protected by the ring's drain lock. Both receive
    // and port cleanup must leave that descriptor queued on failure.
    const udp_lease = @import("udp_lease.zig");
    shm.setUdpOwnershipTable(null);
    _ = try udp_lease.claim(old_slot);
    shm.setUdpOwnershipTable(ownership_table);
    try testing.expectError(error.UdpLeaseBusy, recvUdpZc(first_handle));
    try testing.expectEqual(old_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expect(!header.udp_rx_sub_rings[0].drain_lock.load(.acquire));
    try cell1.claim(gen1);
    try cell1.unclaim(gen1);
    udp_lease.testOnlyReset(old_slot);
    shm.setUdpOwnershipTable(null);
    _ = try udp_lease.claim(old_slot);
    shm.setUdpOwnershipTable(ownership_table);
    try testing.expectError(error.UdpLeaseBusy, shm.poolUdpRxClearPort(41005));
    try testing.expectEqual(old_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));
    try testing.expect(!header.udp_rx_sub_rings[0].drain_lock.load(.acquire));
    try cell1.claim(gen1);
    try cell1.unclaim(gen1);
    udp_lease.testOnlyReset(old_slot);

    // 2. Client receives and claims generation 1, then releases it
    const old_view = try recvUdpZc(first_handle);
    transfer.releaseZcBuffer(old_view.lease_handle.?);
    _ = shm.shmDrainLocalMagazine();

    // 3. Slot is reallocated by a live owner; daemon begins generation 2
    const live_slot = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(old_slot, live_slot);
    const gen2 = try cell1.begin();
    try cell1.publish(gen2);

    // 4. Stale descriptor arrives with generation 1 (old generation)
    const late_read = header.udp_rx_sub_rings[0].read_index.load(.acquire);
    ring[late_read & 3] = lease_desc; // still has gen1!
    header.udp_rx_sub_rings[0].write_index.store(late_read + 1, .release);

    // 5. Attempting to receive the stale descriptor FAILS because gen1 cannot claim cell in gen2
    try testing.expectError(error.UdpLeaseBusy, recvUdpZc(first_handle));
    try testing.expectEqual(late_read, header.udp_rx_sub_rings[0].read_index.load(.acquire));

    // The live slot remains exclusively held by live owner — NO double-free, NO aliasing!
    // Now simulate live owner publishing and consuming gen2
    try zabi.udp_ownership.setDescriptorGeneration(&ring[late_read & 3], gen2);
    const live_view = try recvUdpZc(first_handle);
    transfer.releaseZcBuffer(live_view.lease_handle.?);
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
}
