const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const runtime = @import("runtime.zig");
const worker_epoll = @import("worker_epoll.zig");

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
    conn_id: u64,
    state: ConnState,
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
};

var conn_shards = [_]ConnShard{.{}} ** CONN_SHARD_COUNT;

inline fn connShardIdx(conn_id: u64) usize {
    // 使用 conn_id 低位分片（conn_id 已包含 shard 编码，分布均匀）
    return @intCast(conn_id & CONN_SHARD_MASK);
}

/// 获取连接（线程安全）。返回时 shard mutex 已释放，调用方需自行管理 conn.mutex。
pub inline fn getConn(conn_id: u64) ?*Connection {
    const shard = &conn_shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    return shard.map.get(conn_id);
}

/// 插入连接（线程安全）。
pub inline fn putConn(conn_id: u64, conn: *Connection) !void {
    const shard = &conn_shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    try shard.map.put(conn_id, conn);
}

/// 移除连接（线程安全）。返回被移除的连接指针，不存在则返回 null。
pub inline fn removeConn(conn_id: u64) ?*Connection {
    const shard = &conn_shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    if (shard.map.fetchRemove(conn_id)) |kv| {
        return kv.value;
    }
    return null;
}

pub fn getStateById(conn_id: u64) ConnState {
    if (getConn(conn_id)) |conn| {
        // Note: 这里没有持有 conn.mutex，state 读取可能有竞态，
        // 但 getStateById 仅用于快速判断连接是否存在，不要求精确状态。
        return conn.state;
    }
    return .closed;
}

pub fn isIpcOwned(handle: u64) bool {
    if (getConn(handle)) |conn| {
        return conn.ipc_owned;
    }
    return false;
}

pub fn eventQueueProjection(handle: u64) u16 {
    if (getConn(handle)) |conn| {
        conn.mutex.lock();
        defer conn.mutex.unlock();
        return conn.owner_worker_id;
    }
    if ((handle & 0xFFFF_0000_0000_0000) == 0xFFFF_0000_0000_0000) {
        // AppRuntime tokens are registry keys, not physical shard IDs. Use a
        // queue projection only for local event scheduling.
        var mixed = handle ^ (handle >> 29) ^ (handle >> 47);
        mixed ^= mixed >> 17;
        return @intCast(mixed % @as(u64, @intCast(@max(runtime.g_worker_count, 1))));
    }
    return zabi.Handle.decodeShard(handle) % @as(u16, @intCast(@max(runtime.g_worker_count, 1)));
}

pub fn setConnWorker(conn_id: u64, worker_id: u16) void {
    if (getConn(conn_id)) |conn| {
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
