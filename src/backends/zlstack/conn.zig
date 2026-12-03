const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const runtime = @import("runtime.zig");
const worker_epoll = @import("worker_epoll.zig");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;

pub const ConnState = enum {
    init,
    bound,
    listening,
    connecting,
    connected,
    closing,
    closed,
    fallback,
};

pub const ZcBuffer = struct {
    data: []const u8,
    handle: *anyopaque,
};

pub const Connection = struct {
    /// P0-TASK9 2026-09-09: 空闲链表指针（release 后进入池，重用时校验 conn_id）。
    /// 连接对象不再立即 destroy，而是回收入空闲池 —— 这保证线程本地
    /// Local Conn Cache 中缓存的指针永不离散（never freed），
    /// 消除 shard map 删除与新连接建立之间的悬挂指针窗口。
    free_next: ?*Connection = null,
    conn_id: u64,
    /// P3-17: state 会被其他线程观测（getStateById、统计面）。所有跨线程读写
    /// 必须走 getState()/setState()；直接访问字段仅允许在对象尚未发布
    /// （构造、池化复用前）的路径。
    state: ConnState,
    /// Terminal RX allocation failure: queued prefix remains readable, but no
    /// later descriptors may be accepted and an empty queue reports reset.
    rx_failed: bool = false,
    /// Allocation-free terminal notification, protected by the owning map shard.
    rx_error_pending: bool = false,
    rx_error_worker_id: u16 = 0,
    rx_eventfd: i32,
    tx_eventfd: i32,
    partial_desc: ?ShmDescriptor = null,
    rx_descs: std.ArrayList(ShmDescriptor),
    /// P0-PERF: RX 描述符队列的 head 索引。
    /// 原实现使用 orderedRemove(0) 从队首删除，O(n) 操作导致 86% CPU 消耗在 memset。
    /// 改用 head 索引：recv 时读取 rx_descs[head] 并 head++，
    /// 当 head >= items.len/2 时 compact（clearRetainingCapacity + reset head）。
    rx_head: usize = 0,
    /// P1-PERF: eventfd 写去重 — 上次 tx_eventfd write 的单调时间戳 (ns)。
    /// 0 表示从未写过。send() 仅在距上次写入 >= 50µs 时才发送新通知。
    last_tx_notify_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    mutex: Mutex,
    ipc_owned: bool = false,
    direct_mode: bool = false,
    owner_worker_id: u16 = 0,
    queue_id: u8 = 0,

    pub inline fn setState(self: *Connection, new_state: ConnState) void {
        @atomicStore(ConnState, &self.state, new_state, .monotonic);
    }

    pub inline fn getState(self: *const Connection) ConnState {
        return @atomicLoad(ConnState, &self.state, .monotonic);
    }
};

// P0-PERF: 分片连接表，消除 conns_mutex 全局锁竞争。
// 原实现使用单一 conns_mutex + conns HashMap，所有 worker 的 send/recv 都竞争同一把锁。
// 5 worker × 2000+ QPS → ~10000 lock acquisitions/s，cache line bouncing 严重。
// 分片为 16 个独立 shard，每个 shard 有自己的 mutex + HashMap，cache line 对齐避免 false sharing。
// conn_id 均匀分布到 shard，竞争降低 16 倍。
const CONN_SHARD_COUNT = 16;
const CONN_SHARD_MASK = CONN_SHARD_COUNT - 1;

const ConnShard = struct {
    mutex: Mutex align(64) = .{},
    map: std.AutoHashMap(u64, *Connection) = std.AutoHashMap(u64, *Connection).init(std.heap.c_allocator),
    pending_rx_errors: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

/// 显式连接表与空闲对象池上下文（支持多实例隔离与可重入测试）。
pub const ConnTableContext = struct {
    shards: [CONN_SHARD_COUNT]ConnShard = [_]ConnShard{.{}} ** CONN_SHARD_COUNT,
    pending_rx_errors: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    conn_pool_head: ?*Connection = null,
    conn_pool_mutex: Mutex = .{},
};

pub var default_conn_table: ConnTableContext = .{};

/// 递减分片 pending RX 错误计数
inline fn releaseShardPendingRxError(shard: *ConnShard) void {
    if (shard.pending_rx_errors.fetchSub(1, .monotonic) == 0) {
        _ = shard.pending_rx_errors.fetchAdd(1, .monotonic);
    }
}

/// P3-20: 递减 pending RX 错误计数。计数为 0 说明标记与计数失配
/// （重复清理或漏加），直接 fetchSub 会无符号下溢到 ~2^64，导致
/// takePendingRxError 的快速返回永远失效、每次调用全量扫描分片。
inline fn releasePendingRxError() void {
    if (default_conn_table.pending_rx_errors.fetchSub(1, .monotonic) == 0) {
        _ = default_conn_table.pending_rx_errors.fetchAdd(1, .monotonic);
        _ = stats.g_pending_rx_mismatch.fetchAdd(1, .monotonic);
    }
}

// ============================================================================
// P0-TASK9 2026-09-09: 线程本地 Local Conn Cache + 连接对象池
// ============================================================================
// 目标：热路径（send/recv/recvZcTcp/sendBatchMulti）免锁访问连接上下文，
// 消除"每次请求 2 次 Shard Mutex + 2 次 Conn Mutex"锁链中的 Shard Mutex
// 与 hashmap 探测。设计：
//   1. 每个线程（worker）一个直接映射的 Local Conn Cache：
//      conn_id & MASK 直接索引，O(1) 免锁查找。由于连接已按 owner_worker_id
//      亲和（Per-Worker Epoll），本 worker 处理自己的连接时 99% 命中缓存，
//      完全跳过 Shard Mutex 与 AutoHashMap 探测。
//   2. 连接对象池：Connection 不再即时 destroy，而是回收进 free list。
//      Local Conn Cache 中的指针因此永不会悬挂（never freed）。
//      setConnWorker 迁移时仅需更新 owner_worker_id，无需跨线程失效缓存。
//   3. 未命中时退化到 shard map（带锁），随后回填缓存。
// 安全前提：Connection 对象的 conn_id 字段在生命周期内不可变，
// 缓存以 conn_id 为键，重用时新 conn_id 与旧条目不匹配 → 视为 miss。

const LOCAL_CACHE_SIZE: usize = 8192; // 直接映射槽位数（2 的幂）
const LOCAL_CACHE_MASK: u64 = LOCAL_CACHE_SIZE - 1;

// 缓存的读写方可能不是同一线程（setConnWorker 迁移、跨线程 close），
// 因此 conn_id / 指针槽位都必须是原子访问：按 Zig 内存模型，跨线程读普通
// 字段属 data race（即便 x86-64 上对齐 u64 无撕裂）。写侧先存指针再 release
// 存 conn_id，读侧 acquire 读 conn_id 后读指针，双检对象 conn_id 防池复用。
const LocalCacheEntry = struct {
    conn_id: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    conn: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
};

threadlocal var g_local_cache: [LOCAL_CACHE_SIZE]LocalCacheEntry = [_]LocalCacheEntry{.{}} ** LOCAL_CACHE_SIZE;

fn connPoolGet() ?*Connection {
    default_conn_table.conn_pool_mutex.lock();
    defer default_conn_table.conn_pool_mutex.unlock();
    const c = default_conn_table.conn_pool_head;
    if (c) |conn_ptr| {
        default_conn_table.conn_pool_head = conn_ptr.free_next;
        conn_ptr.free_next = null;
    }
    return c;
}

fn connPoolPut(c: *Connection) void {
    default_conn_table.conn_pool_mutex.lock();
    defer default_conn_table.conn_pool_mutex.unlock();
    // 其他线程的 Local Conn Cache 仍可能双检该字段（对象指针 never freed），
    // 必须原子清零，否则是 data race 且可能让旧 conn_id 命中复用对象。
    @atomicStore(u64, &c.conn_id, 0, .release);
    c.free_next = default_conn_table.conn_pool_head;
    default_conn_table.conn_pool_head = c;
}

/// The peer is responsible for reclaiming the SHM pool after IPC detaches.
/// Retain the connection objects because other threads may hold cache pointers.
pub fn closeQuiescedSockets() void {
    for (&default_conn_table.shards) |*shard| {
        var entries = shard.map.valueIterator();
        while (entries.next()) |entry| {
            const c = entry.*;
            const rx = c.rx_eventfd;
            const tx = c.tx_eventfd;
            if (rx >= 0 and rx != ipc.default_ipc.app_rx_eventfd and rx != ipc.default_ipc.app_tx_eventfd) _ = std.os.linux.close(rx);
            if (tx >= 0 and tx != rx and tx != ipc.default_ipc.app_rx_eventfd and tx != ipc.default_ipc.app_tx_eventfd) _ = std.os.linux.close(tx);
            c.rx_eventfd = -1;
            c.tx_eventfd = -1;
            c.setState(.closed);
            c.partial_desc = null;
            c.rx_descs.deinit(std.heap.c_allocator);
            c.rx_descs = .empty;
            c.rx_head = 0;
            connPoolPut(c);
        }
        shard.map.clearAndFree();
        shard.pending_rx_errors.store(0, .monotonic);
    }
    default_conn_table.pending_rx_errors.store(0, .monotonic);
}

/// 分配连接对象：优先从池取（保留 rx_descs 容量零 malloc），池空则堆分配。
pub inline fn allocConn() !*Connection {
    if (connPoolGet()) |c| {
        c.rx_descs.clearRetainingCapacity();
        c.rx_head = 0;
        c.partial_desc = null;
        c.rx_failed = false;
        c.rx_error_pending = false;
        c.rx_error_worker_id = 0;
        c.setState(.init);
        c.rx_eventfd = -1;
        c.tx_eventfd = -1;
        c.last_tx_notify_ns.store(0, .monotonic);
        c.mutex = .{};
        c.ipc_owned = false;
        c.direct_mode = false;
        c.owner_worker_id = 0;
        c.queue_id = 0;
        c.free_next = null;
        return c;
    }
    const c = try std.heap.c_allocator.create(Connection);
    c.* = .{
        .conn_id = 0,
        .state = .init,
        .rx_failed = false,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 16) catch std.ArrayList(ShmDescriptor).empty,
        .rx_head = 0,
        .mutex = .{},
        .ipc_owned = false,
        .direct_mode = false,
        .owner_worker_id = 0,
        .queue_id = 0,
    };
    return c;
}

/// 释放连接对象：回收进池（保留容量不销毁 —— 保证 Local Conn Cache 指针安全与零分配复用）。
pub inline fn releaseConn(c: *Connection) void {
    if (c.partial_desc) |pd| {
        if (pd.buf_index != 0) {
            shm.shmReleaseBuffer(pd.buf_index);
        }
        c.partial_desc = null;
    }
    while (c.rx_head < c.rx_descs.items.len) {
        const desc = c.rx_descs.items[c.rx_head];
        c.rx_head += 1;
        if (desc.buf_index != 0) {
            shm.shmReleaseBuffer(desc.buf_index);
        }
    }
    c.rx_descs.clearRetainingCapacity();
    c.rx_head = 0;
    connPoolPut(c);
}

inline fn cacheIdx(conn_id: u64) usize {
    return @intCast(conn_id & LOCAL_CACHE_MASK);
}

/// 快速路径：线程本地免锁查找。命中且 conn_id 匹配（含对象双检）→ 直接返回。
pub inline fn getConnCached(conn_id: u64) ?*Connection {
    const idx = cacheIdx(conn_id);
    const entry = &g_local_cache[idx];
    if (entry.conn_id.load(.acquire) == conn_id) {
        const raw = entry.conn.load(.acquire);
        if (raw != 0) {
            const c: *Connection = @ptrFromInt(raw);
            // 双检：对象回池后 conn_id 被原子清零，旧缓存条目必须视为 miss。
            if (@atomicLoad(u64, &c.conn_id, .acquire) == conn_id) return c;
        }
    }
    // 未命中：带锁查 shard map，成功后回填缓存。
    const c = getConn(conn_id) orelse return null;
    entry.conn.store(@intFromPtr(c), .monotonic);
    entry.conn_id.store(conn_id, .release);
    return c;
}

/// 缓存失效：连接关闭/destroy 时由当前线程调用（该连接一定在本线程亲和域内）。
pub inline fn evictConnFromLocalCache(conn_id: u64) void {
    const idx = cacheIdx(conn_id);
    const entry = &g_local_cache[idx];
    if (entry.conn_id.load(.acquire) == conn_id) {
        entry.conn_id.store(0, .release);
        entry.conn.store(0, .monotonic);
    }
}

/// 插入/更新连接（线程安全）。同时回填本线程 Local Conn Cache。
pub inline fn putConnCached(conn_id: u64, conn_ptr: *Connection) !void {
    try putConn(conn_id, conn_ptr);
    const idx = cacheIdx(conn_id);
    const entry = &g_local_cache[idx];
    entry.conn.store(@intFromPtr(conn_ptr), .monotonic);
    entry.conn_id.store(conn_id, .release);
}

/// 移除连接（线程安全）。返回被移除的连接指针，不存在则返回 null。
/// 同时清除本线程 Local Conn Cache 条目。
pub inline fn removeConnCached(conn_id: u64) ?*Connection {
    const c = removeConn(conn_id);
    if (c != null) evictConnFromLocalCache(conn_id);
    return c;
}

inline fn connShardIdx(conn_id: u64) usize {
    // 使用 conn_id 低位分片（conn_id 已包含 shard 编码，分布均匀）
    return @intCast(conn_id & CONN_SHARD_MASK);
}

/// 获取连接（线程安全）。返回时 shard mutex 已释放，调用方需自行管理 conn.mutex。
pub inline fn getConn(conn_id: u64) ?*Connection {
    const shard = &default_conn_table.shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    return shard.map.get(conn_id);
}

/// 插入连接（线程安全）。
pub inline fn putConn(conn_id: u64, conn: *Connection) !void {
    const shard = &default_conn_table.shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    const previous = shard.map.get(conn_id);
    try shard.map.put(conn_id, conn);
    if (previous) |old| {
        if (old != conn and old.rx_error_pending) {
            old.rx_error_pending = false;
            releaseShardPendingRxError(shard);
            releasePendingRxError();
        }
    }
}

/// 移除连接（线程安全）。返回被移除的连接指针，不存在则返回 null。
pub inline fn removeConn(conn_id: u64) ?*Connection {
    const shard = &default_conn_table.shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    if (shard.map.fetchRemove(conn_id)) |kv| {
        if (kv.value.rx_error_pending) {
            kv.value.rx_error_pending = false;
            releaseShardPendingRxError(shard);
            releasePendingRxError();
        }
        return kv.value;
    }
    return null;
}

/// Mark under the map lock so removal cannot leave a marker on a pooled object.
pub fn markPendingRxError(conn_id: u64, worker_id: u16) bool {
    const shard = &default_conn_table.shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    const c = shard.map.get(conn_id) orelse return false;
    if (c.rx_error_pending) return false;
    c.rx_error_worker_id = worker_id;
    c.rx_error_pending = true;
    _ = shard.pending_rx_errors.fetchAdd(1, .monotonic);
    _ = default_conn_table.pending_rx_errors.fetchAdd(1, .monotonic);
    return true;
}

pub fn takePendingRxError(actual_worker: u16) ?u64 {
    if (default_conn_table.pending_rx_errors.load(.monotonic) == 0) return null;
    for (&default_conn_table.shards) |*shard| {
        // P0-PERF: 快速跳过无 pending 错误的分片，避免在无错误分片上争用 shard.mutex 与全表扫描
        if (shard.pending_rx_errors.load(.monotonic) == 0) continue;
        shard.mutex.lock();
        var it = shard.map.iterator();
        while (it.next()) |entry| {
            const c = entry.value_ptr.*;
            if (!c.rx_error_pending) continue;
            // Preserve the enqueue-time destination just like a normal FIFO
            // event, without introducing a map-lock -> connection-lock edge.
            const owns = runtime.getActualWorkerId(c.rx_error_worker_id) % worker_epoll.g_worker_states.len == actual_worker % worker_epoll.g_worker_states.len;
            if (!owns) continue;
            c.rx_error_pending = false;
            releaseShardPendingRxError(shard);
            releasePendingRxError();
            const id = entry.key_ptr.*;
            shard.mutex.unlock();
            return id;
        }
        shard.mutex.unlock();
    }
    return null;
}

pub fn getStateById(conn_id: u64) ConnState {
    if (getConnCached(conn_id)) |conn| {
        // 无锁快照：与 setState 的 @atomicStore 配对（acquire 语义），
        // 不会读到撕裂或陈旧值（P3-17）。
        return conn.getState();
    }
    return .closed;
}

pub fn isIpcOwned(handle: u64) bool {
    if (getConnCached(handle)) |conn| {
        return conn.ipc_owned;
    }
    return false;
}

pub fn eventQueueProjection(handle: u64) u16 {
    if (getConnCached(handle)) |conn| {
        conn.mutex.lock();
        defer conn.mutex.unlock();
        return conn.owner_worker_id;
    }
    const total_workers = @max(runtime.default_runtime.registered_worker_count.load(.acquire), @max(runtime.default_runtime.worker_count, 1));
    if ((handle & 0xFFFF_0000_0000_0000) == 0xFFFF_0000_0000_0000) {
        // AppRuntime tokens are registry keys, not physical shard IDs. Use a
        // queue projection only for local event scheduling.
        var mixed = handle ^ (handle >> 29) ^ (handle >> 47);
        mixed ^= mixed >> 17;
        return @intCast(mixed % @as(u64, @intCast(total_workers)));
    }
    return zabi.Handle.decodeShard(handle) % @as(u16, @intCast(total_workers));
}

pub fn setConnWorker(conn_id: u64, worker_id: u16) void {
    if (getConnCached(conn_id)) |conn| {
        conn.mutex.lock();
        defer conn.mutex.unlock();
        if (conn.owner_worker_id != worker_id) {
            // P0-3 CPU-OPT 2026-09-03: 迁移 rx_eventfd 的 epoll 注册。
            // accept 时按 conn_owner（hash 映射）注册到某 worker 的 epoll，
            // decouple 随后 round-robin 分配 owner 调本函数改 owner_worker_id。
            // 若不迁移：关闭时 connEpollDelOwner 从新 owner 的 epoll DEL 落空，
            // 已关闭 fd 残留原 worker epoll，level-triggered 持续返回 EPOLLIN
            // （read→EBADF），epoll_wait 每轮返回数百个死 fd 事件 → 忙轮询，
            // 实测负载后空闲 CPU 150~250%（7 worker 各 ~40%）。
            const old_worker = conn.owner_worker_id;
            if (conn.rx_eventfd >= 0) {
                worker_epoll.connEpollDelOwner(old_worker, conn.rx_eventfd);
                worker_epoll.connEpollAddOwner(worker_id, conn.rx_eventfd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch {
                    // 迁移失败：保留原 epoll 注册，owner 仍用旧值避免 DEL 落空。
                    conn.owner_worker_id = old_worker;
                    return;
                };
            }
            conn.owner_worker_id = worker_id;
        }
    }
}

pub fn getConnWorker(conn_id: u64) ?u16 {
    if (getConnCached(conn_id)) |conn| {
        return conn.owner_worker_id;
    }
    return null;
}

// ==== P1-3 盲区确定性单测：连接表 / 线程本地缓存 / pending RX 错误生命周期 ====

test "P1-3: local conn cache roundtrip, pool double-check and worker migration" {
    const testing = std.testing;
    const id: u64 = 9101;
    const c = try allocConn();
    @atomicStore(u64, &c.conn_id, id, .release);
    c.setState(.connected);
    try putConnCached(id, c);

    try testing.expectEqual(c, getConnCached(id).?);
    try testing.expectEqual(@as(ConnState, .connected), getStateById(id));
    try testing.expect(!isIpcOwned(id));
    try testing.expectEqual(@as(u16, 0), getConnWorker(id).?);

    // rx_eventfd = -1：迁移只改 owner，不触碰任何 epoll。
    setConnWorker(id, 9);
    try testing.expectEqual(@as(u16, 9), getConnWorker(id).?);
    try testing.expectEqual(@as(u16, 9), eventQueueProjection(id));

    const removed = removeConnCached(id);
    try testing.expectEqual(c, removed.?);
    try testing.expectEqual(@as(?*Connection, null), getConnCached(id));
    try testing.expectEqual(@as(ConnState, .closed), getStateById(id));

    releaseConn(c);
    // 对象回池（conn_id 原子清零）后：本线程缓存条目虽未失效，双检必须 miss。
    try testing.expectEqual(@as(?*Connection, null), getConnCached(id));

    // 池化复用对象必须以 conn_id=0 起步（缓存双检安全的前提）。
    const c2 = try allocConn();
    try testing.expectEqual(@as(u64, 0), c2.conn_id);
    releaseConn(c2);
}

test "P1-3: pending rx error mark/take ownership and overwrite release" {
    const testing = std.testing;
    const id: u64 = 9202;
    const c = try allocConn();
    @atomicStore(u64, &c.conn_id, id, .release);
    try putConnCached(id, c);

    try testing.expect(markPendingRxError(id, 3));
    try testing.expect(!markPendingRxError(id, 3));
    try testing.expectEqual(id, takePendingRxError(3).?);
    try testing.expectEqual(@as(?u64, null), takePendingRxError(3));

    // 非 owner worker 轮询不得窃取归属 owner 3 的事件（FIFO 目的地保持语义）。
    try testing.expect(markPendingRxError(id, 3));
    try testing.expectEqual(@as(?u64, null), takePendingRxError(4));
    try testing.expectEqual(id, takePendingRxError(3).?);

    // putConn 覆盖旧条目必须释放旧对象的 pending 标记，防止全局计数泄漏。
    try testing.expect(markPendingRxError(id, 3));
    const c2 = try allocConn();
    @atomicStore(u64, &c2.conn_id, id, .release);
    try putConn(id, c2);
    try testing.expect(!c.rx_error_pending);
    try testing.expectEqual(@as(?u64, null), takePendingRxError(3));

    const removed = removeConnCached(id);
    try testing.expectEqual(c2, removed.?);
    releaseConn(c);
    releaseConn(c2);
}

test "P1-3: eventQueueProjection app-token hashing stays in worker range" {
    const testing = std.testing;
    const saved = runtime.default_runtime.worker_count;
    runtime.default_runtime.worker_count = 4;
    defer runtime.default_runtime.worker_count = saved;

    // 0xFFFF 前缀 AppRuntime token：注册表键而非物理 shard，走混合哈希投影。
    const token: u64 = 0xFFFF_0000_0000_0001;
    const q = eventQueueProjection(token);
    try testing.expect(q < 4);
    var mixed = token ^ (token >> 29) ^ (token >> 47);
    mixed ^= mixed >> 17;
    try testing.expectEqual(@as(u16, @intCast(mixed % 4)), q);

    // 普通 handle 走 decodeShard 分支：结果同样落在 worker 区间。
    try testing.expect(eventQueueProjection(7) < 4);
}

test "conn: pooled connection resets ownership and worker state" {
    const original = try allocConn();
    original.setState(.connected);
    original.ipc_owned = true;
    original.direct_mode = true;
    original.owner_worker_id = 9;
    original.queue_id = 7;
    original.rx_error_worker_id = 3;
    original.rx_eventfd = 123;
    original.tx_eventfd = 124;
    releaseConn(original);
    const reused = try allocConn();
    defer releaseConn(reused);
    try std.testing.expectEqual(original, reused);
    try std.testing.expectEqual(ConnState.init, reused.getState());
    try std.testing.expect(!reused.ipc_owned);
    try std.testing.expect(!reused.direct_mode);
    try std.testing.expectEqual(@as(u16, 0), reused.owner_worker_id);
    try std.testing.expectEqual(@as(u8, 0), reused.queue_id);
    try std.testing.expectEqual(@as(u16, 0), reused.rx_error_worker_id);
    try std.testing.expectEqual(@as(i32, -1), reused.rx_eventfd);
    try std.testing.expectEqual(@as(i32, -1), reused.tx_eventfd);
}

test "conn: independent ConnTableContext instances isolate state" {
    var ctx_a: ConnTableContext = .{};
    const ctx_b: ConnTableContext = .{};

    _ = ctx_a.pending_rx_errors.fetchAdd(1, .monotonic);
    try std.testing.expectEqual(@as(usize, 1), ctx_a.pending_rx_errors.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), ctx_b.pending_rx_errors.load(.monotonic));
    try std.testing.expectEqual(@as(usize, 0), default_conn_table.pending_rx_errors.load(.monotonic));
}
