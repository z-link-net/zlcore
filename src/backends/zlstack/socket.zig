const std = @import("std");
const socket_traits = @import("../../traits/socket.zig");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;

const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");

const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;
const SendRequest = socket_traits.SendRequest;
pub const Error = zabi.Error;
pub const EventType = zabi.EventType;

// Re-export stats types and functions used externally
pub const StageStats = stats.StageStats;
pub const SocketStageSnapshot = stats.SocketStageSnapshot;
pub const globalStageStats = stats.globalStageStats;
pub const getXdpDebugInfo = stats.getXdpDebugInfo;

// Direct in-process transport adapter
pub const direct = @import("direct_socket.zig");
pub const SocketTransport = enum { daemon_ipc, embedded_direct };

extern fn zlstack_buf_alloc() ?*anyopaque;
extern fn zlstack_buf_release(buf: *anyopaque) void;
extern fn zlstack_buf_capacity() u32;
extern fn zlstack_buf_pool_size() u64;
extern fn zlstack_buf_pool_available() u64;

const C_SocketEvent = extern struct {
    typ: zabi.EventType,
    conn_id: u64,
    listener_id: u64,
    data_ptr: ?*const u8,
    data_len: u64,
};

extern fn zlstack_wait_on(worker_id: u16, timeout_ms: i32) usize;
extern fn zlstack_reap_on(worker_id: u16) C_SocketEvent;
extern fn zlstack_reap_on_batch(worker_id: u16, out: [*]C_SocketEvent, out_len: usize) usize;
extern fn zlstack_drive_once() usize;
extern fn __zlstack_runtime_ready() bool;

extern fn zlstack_ipc_register_app(pid: i32, worker_count: u32) zabi.ipc.RegisterAppResp;
extern fn zlstack_ipc_bind_port(port: u16) zabi.ipc.BindPortResp;
extern fn zlstack_ipc_bind_port_all(port: u16) zabi.ipc.BindPortResp;
extern fn zlstack_ipc_accept_conn(listener_id: u64) zabi.ipc.AcceptConnResp;
extern fn zlstack_ipc_connect_req(remote_ip: u32, remote_port: u16) zabi.ipc.ConnectResp;
extern fn zlstack_ipc_close_conn(conn_id: u64) void;

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const AsyncEventType = zabi.ipc.AsyncEventType;
const AsyncEvent = zabi.ipc.AsyncEvent;

const IpcMsgType = zabi.ipc.IpcMsgType;
const IpcHeader = zabi.ipc.IpcHeader;
const RegisterAppReq = zabi.ipc.RegisterAppReq;
const RegisterAppResp = zabi.ipc.RegisterAppResp;
const BindPortReq = zabi.ipc.BindPortReq;
const BindPortResp = zabi.ipc.BindPortResp;
const ConnectReq = zabi.ipc.ConnectReq;
const ConnectResp = zabi.ipc.ConnectResp;
const AcceptConnReq = zabi.ipc.AcceptConnReq;
const AcceptConnResp = zabi.ipc.AcceptConnResp;
const AcceptBatchReq = zabi.ipc.AcceptBatchReq;
const AcceptBatchResp = zabi.ipc.AcceptBatchResp;
const CloseConnReq = zabi.ipc.CloseConnReq;
const CloseConnResp = zabi.ipc.CloseConnResp;

const InitState = enum(u8) { uninit = 0, initing = 1, ready = 2, failed = 3 };
var init_state = std.atomic.Value(u8).init(@intFromEnum(InitState.uninit));
var control_mutex = Mutex{};
var registered_worker_count = std.atomic.Value(usize).init(0);
var g_conn_owner_counter = std.atomic.Value(u64).init(0);

inline fn lockControlMutex(comptime caller: []const u8) void {
    var ts_before: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_before);
    const t_before: u64 = @as(u64, @intCast(ts_before.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_before.nsec));

    control_mutex.lock();

    var ts_after: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_after);
    const t_after: u64 = @as(u64, @intCast(ts_after.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_after.nsec));

    if (t_after >= t_before) {
        const elapsed = t_after - t_before;
        _ = stats.g_ctrl_mutex_lock_calls.fetchAdd(1, .monotonic);
        _ = stats.g_ctrl_mutex_lock_total_ns.fetchAdd(elapsed, .monotonic);
        var cur_max = stats.g_ctrl_mutex_lock_max_ns.load(.monotonic);
        while (elapsed > cur_max) {
            if (stats.g_ctrl_mutex_lock_max_ns.cmpxchgWeak(cur_max, elapsed, .monotonic, .monotonic)) |actual| {
                cur_max = actual;
            } else {
                break;
            }
        }
        if (elapsed >= 100 * std.time.ns_per_ms) {
            std.log.warn("ZLCORE_CONTROL_LOCK_WAIT caller={s} wait_ms={d}", .{
                caller,
                @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(std.time.ns_per_ms)),
            });
        }
    }
}

const Connection = struct {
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
inline fn getConn(conn_id: u64) ?*Connection {
    const shard = &conn_shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    return shard.map.get(conn_id);
}

/// 插入连接（线程安全）。
inline fn putConn(conn_id: u64, conn: *Connection) !void {
    const shard = &conn_shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    try shard.map.put(conn_id, conn);
}

/// 移除连接（线程安全）。返回被移除的连接指针，不存在则返回 null。
inline fn removeConn(conn_id: u64) ?*Connection {
    const shard = &conn_shards[connShardIdx(conn_id)];
    shard.mutex.lock();
    defer shard.mutex.unlock();
    if (shard.map.fetchRemove(conn_id)) |kv| {
        return kv.value;
    }
    return null;
}

/// 遍历所有连接（线程安全，回调期间持锁）。用于 close/closeAll 等批量操作。
fn forEachConn(comptime callback: fn (conn_id: u64, conn: *Connection) void) void {
    for (&conn_shards) |*shard| {
        shard.mutex.lock();
        defer shard.mutex.unlock();
        var it = shard.map.iterator();
        while (it.next()) |kv| {
            callback(kv.key_ptr.*, kv.value_ptr.*);
        }
    }
}

/// 遍历连接并可变访问（线程安全，回调期间持锁）。
fn forEachConnMut(comptime Context: type, ctx: *Context, comptime callback: fn (ctx: *Context, conn_id: u64, conn: *Connection) void) void {
    for (&conn_shards) |*shard| {
        shard.mutex.lock();
        defer shard.mutex.unlock();
        var it = shard.map.iterator();
        while (it.next()) |kv| {
            callback(ctx, kv.key_ptr.*, kv.value_ptr.*);
        }
    }
}

var pending_rx_mutex = Mutex{};
const PendingRxQueue = struct {
    descs: std.ArrayList(ShmDescriptor),
    created_at_ms: i64,
};
var pending_rx = std.AutoHashMap(u64, PendingRxQueue).init(std.heap.c_allocator);
var last_pending_rx_cleanup_ms: i64 = 0;

const WorkerState = struct {
    event_queue: std.ArrayList(SocketEvent),
    /// P0-PERF: 事件队列 head 索引，替代 orderedRemove(0)。
    event_head: usize = 0,
    /// Reuse the epoll result storage across waitOn calls. In Debug builds a
    /// stack-local array is poison-initialized on every call, even though
    /// epoll_wait only overwrites the returned prefix.
    events: [512]std.os.linux.epoll_event = undefined,
    mutex: Mutex,
    wait_mutex: Mutex,
    /// P1-PERF 2026-09-01: 每 worker 独立 epoll 实例。原实现全部 worker 共享
    /// ipc.backend_epoll_fd，level-triggered 下任意连接就绪事件会唤醒所有
    /// worker（V6_POLL 实测 8 个 worker 的 wake_rx 完全相同），导致 8x 重复
    /// drainEventfd + drainRxRing。改为每 worker 自己的 epoll fd，且连接
    /// rx/tx eventfd 只注册到 owner worker 的 epoll，惊群消除。
    epoll_fd: i32 = -1,
    /// 每 worker 独立 queue eventfd：enqueueLocalEvent 定向唤醒目标 worker，
    /// 替代共享 ipc.queue_eventfd 唤醒全部 worker。
    queue_eventfd: i32 = -1,
};
var g_worker_states: [128]WorkerState = undefined;

/// 为每个实际 worker 创建独立 epoll 实例 + queue eventfd。
/// worker index = getActualWorkerId(worker_id) % len，many_to_many 模式为
/// queue_count + worker_id。仅在 initRuntime 一次创建，避免惰性创建竞态。
/// 每个 worker epoll 注册：自己的 queue_eventfd + 共享 uds_fd（控制面，
/// pumpIpc 有 in_flight_command 原子保护多 worker 并发，保持行为与现状一致）。
fn ensureWorkerEpolls() void {
    const needed = @min(g_worker_states.len, @max(g_queue_count + g_worker_count, 32));
    for (0..needed) |i| {
        const ws = &g_worker_states[i];
        const epoll_raw = std.os.linux.syscall1(std.os.linux.SYS.epoll_create1, 0);
        if (std.os.linux.errno(epoll_raw) != .SUCCESS) {
            ws.epoll_fd = -1;
            continue;
        }
        ws.epoll_fd = @intCast(epoll_raw);
        const efd_raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
        if (std.os.linux.errno(efd_raw) != .SUCCESS) {
            _ = std.os.linux.close(ws.epoll_fd);
            ws.epoll_fd = -1;
            continue;
        }
        ws.queue_eventfd = @intCast(efd_raw);
        var event = std.os.linux.epoll_event{ .events = std.os.linux.EPOLL.IN, .data = .{ .fd = ws.queue_eventfd } };
        _ = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(ws.epoll_fd),
            std.os.linux.EPOLL.CTL_ADD,
            @intCast(ws.queue_eventfd),
            @intFromPtr(&event),
        );
        if (ipc.uds_fd >= 0) {
            var uevent = std.os.linux.epoll_event{ .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP, .data = .{ .fd = ipc.uds_fd } };
            _ = std.os.linux.syscall4(
                std.os.linux.SYS.epoll_ctl,
                @intCast(ws.epoll_fd),
                std.os.linux.EPOLL.CTL_ADD,
                @intCast(ipc.uds_fd),
                @intFromPtr(&uevent),
            );
        }
    }
}

/// 将 App 级共享 rx_eventfd 以 EPOLLEXCLUSIVE 注册到所有 Worker 的 epoll。
/// 消除惊群，让任意空闲 Worker 唤醒并驱动共享 SHM RX ring。
fn registerAppRxEventfdInWorkerEpolls() void {
    if (ipc.app_rx_eventfd < 0) return;
    const needed = @min(g_worker_states.len, @max(g_queue_count + g_worker_count, 32));
    const EPOLLEXCLUSIVE: u32 = 1 << 28;
    for (0..needed) |i| {
        const ws = &g_worker_states[i];
        if (ws.epoll_fd < 0) continue;
        var event = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | EPOLLEXCLUSIVE,
            .data = .{ .fd = ipc.app_rx_eventfd },
        };
        _ = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(ws.epoll_fd),
            std.os.linux.EPOLL.CTL_ADD,
            @intCast(ipc.app_rx_eventfd),
            @intFromPtr(&event),
        );
    }
    if (ipc.backend_epoll_fd >= 0) {
        var event = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN,
            .data = .{ .fd = ipc.app_rx_eventfd },
        };
        _ = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(ipc.backend_epoll_fd),
            std.os.linux.EPOLL.CTL_ADD,
            @intCast(ipc.app_rx_eventfd),
            @intFromPtr(&event),
        );
    }
    std.log.info("registerAppRxEventfdInWorkerEpolls: registered app_rx_eventfd={} into {} worker epolls", .{ ipc.app_rx_eventfd, needed });
}

/// 目标 worker 的 epoll fd；未初始化（测试环境）时回退共享 backend_epoll_fd。
inline fn epollFdForWorker(worker_id: u16) i32 {
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
    if (ws.epoll_fd >= 0) return ws.epoll_fd;
    return ipc.backend_epoll_fd;
}

/// 将连接 eventfd 注册到 owner worker 的 epoll（惊群消除）。
/// owner 未知/未初始化时回退共享 backend_epoll_fd（原行为）。
fn connEpollAddOwner(owner_worker: u16, fd: i32, events: u32) !void {
    if (fd < 0) return;
    const epoll_fd = epollFdForWorker(owner_worker);
    if (epoll_fd < 0) return error.EpollUnavailable;
    var event = std.os.linux.epoll_event{ .events = events, .data = .{ .fd = fd } };
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(epoll_fd),
        std.os.linux.EPOLL.CTL_ADD,
        @intCast(fd),
        @intFromPtr(&event),
    );
    if (std.os.linux.errno(rc) != .SUCCESS) {
        if (std.os.linux.errno(rc) == .EXIST) {
            const mod_rc = std.os.linux.syscall4(
                std.os.linux.SYS.epoll_ctl,
                @intCast(epoll_fd),
                std.os.linux.EPOLL.CTL_MOD,
                @intCast(fd),
                @intFromPtr(&event),
            );
            if (std.os.linux.errno(mod_rc) == .SUCCESS) return;
        }
        return error.EpollAddFailed;
    }
}

/// 从 owner worker 的 epoll 摘除连接 eventfd。fd close 时内核会自动从所有
/// epoll 摘除，因此这里即使 miss（owner 在 setConnWorker 后变化）也无害。
fn connEpollDelOwner(owner_worker: u16, fd: i32) void {
    if (fd < 0) return;
    const epoll_fd = epollFdForWorker(owner_worker);
    if (epoll_fd < 0) return;
    _ = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(epoll_fd),
        std.os.linux.EPOLL.CTL_DEL,
        @intCast(fd),
        0,
    );
}

var pending_closes_mutex = Mutex{};
var pending_closes = std.ArrayList(u64).empty;

fn flushPendingCloses() void {
    cleanupPendingRx();
    pending_closes_mutex.lock();
    defer pending_closes_mutex.unlock();
    if (pending_closes.items.len == 0) return;

    var i: usize = 0;
    const conn_count = if (ipc.ipc_connection_count > 0) ipc.ipc_connection_count else 1;
    var blocked_count: usize = 0;
    while (i < pending_closes.items.len) {
        // P0-PERF 2026-08-21: 一条 UDS fd 打满不应阻塞其它 fd 上的 close。
        // 只有所有 fd 都 WouldBlock 才让整个队列暂停，否则其余 close 照发，
        // 避免 close_conn 永不到 daemon 导致 est_live 无限累积。
        const conn_idx = i % conn_count;
        const target_fd = if (ipc.ipc_connections[conn_idx].uds_fd >= 0) ipc.ipc_connections[conn_idx].uds_fd else ipc.uds_fd;
        const req = CloseConnReq{ .conn_id = pending_closes.items[i] };
        if (ipc.sendIpcRecord(target_fd, .close_conn, std.mem.asBytes(&req))) {
            i += 1;
            _ = stats.g_ipc_close_calls.fetchAdd(1, .monotonic);
        } else |err| {
            if (err == error.WouldBlock) {
                blocked_count += 1;
                if (blocked_count >= conn_count) {
                    break; // every UDS fd is full; nothing more we can do this pass
                }
                i += 1; // skip this conn; try the next fd later in the loop
            } else {
                i += 1; // permanent error: drop this conn's close request
            }
        }
    }
    if (i > 0) {
        const remaining = pending_closes.items.len - i;
        if (remaining > 0) {
            std.mem.copyForwards(u64, pending_closes.items[0..remaining], pending_closes.items[i..pending_closes.items.len]);
        }
        pending_closes.items.len = remaining;
    }
}

pub const SHARD_SHIFT = zabi.Handle.SHARD_SHIFT;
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

pub const UdpHandle = u64;
pub const UdpRecv = struct {
    n: usize,
    conn_id: UdpHandle,
};

const PendingCommand = struct {
    expected_type: IpcMsgType,
    response: ?ipc.IpcRecord = null,
};

var in_flight_command: ?*PendingCommand = null;
var test_pending_command: PendingCommand = undefined;

fn readCountFromConfig(allocator: std.mem.Allocator, section_name: []const u8, key_name: []const u8) ?usize {
    const raw_path = std.c.getenv("ZLSTACK_CONFIG_FILE") orelse return null;
    const path = std.mem.span(raw_path);
    const io = std.Io.Threaded.global_single_threaded.io();
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return null;
    defer allocator.free(data);

    var in_section = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            const section = std.mem.trim(u8, trimmed, "[] ");
            in_section = std.mem.eql(u8, section, section_name);
            continue;
        }

        if (!in_section) continue;
        const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
        if (!std.mem.eql(u8, key, key_name)) continue;

        const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \"");
        return std.fmt.parseInt(usize, raw_val, 10) catch null;
    }

    return null;
}

var g_worker_count: usize = 1;
var g_is_many_to_many: bool = false;
var g_queue_count: usize = 1;
var rx_drain_mutex = Mutex{};
var v6_last_log_ms: i64 = 0;

fn isManyToManyFromFile(allocator: std.mem.Allocator) bool {
    const raw_path = std.c.getenv("ZLSTACK_CONFIG_FILE") orelse return false;
    const path = std.mem.span(raw_path);
    const io = std.Io.Threaded.global_single_threaded.io();
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return false;
    defer allocator.free(data);

    var in_section = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            const section = std.mem.trim(u8, trimmed, "[] ");
            in_section = std.mem.eql(u8, section, "global");
            continue;
        }

        if (!in_section) continue;
        const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
        if (!std.mem.eql(u8, key, "worker_mode")) continue;

        const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \"");
        return std.mem.eql(u8, raw_val, "many_to_many") or std.mem.eql(u8, raw_val, "adaptive");
    }

    return false;
}

fn isManyToMany(allocator: std.mem.Allocator) bool {
    _ = allocator;
    return g_is_many_to_many;
}

fn getActualWorkerId(worker_id: u16) u16 {
    if (isManyToMany(std.heap.c_allocator)) {
        const q_count = getQueueCount(std.heap.c_allocator);
        return @intCast(q_count + worker_id);
    }
    return worker_id;
}

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_WORKERS")) |w_str| {
        return std.fmt.parseInt(usize, std.mem.span(w_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "global", "workers")) |count| {
        return count;
    }
    return 1;
}

fn getQueueCountFromFile(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_AF_XDP_QUEUE_COUNT")) |count_str| {
        return std.fmt.parseInt(usize, std.mem.span(count_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "af_xdp", "queue_count")) |count| {
        return count;
    }
    return 1;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    return g_queue_count;
}

fn registerAppOnFd(fd: i32, msg_type: IpcMsgType, pid: i32, worker_count: u32) !RegisterAppResp {
    const req = RegisterAppReq{
        .pid = pid,
        .worker_count = worker_count,
    };
    return issueIpcCommand(fd, RegisterAppResp, msg_type, req, &ipc.app_rx_eventfd, &ipc.app_tx_eventfd);
}

fn closeIpcConnection() void {
    // P1-OPT: 关闭所有 UDS 连接。
    for (ipc.ipc_connections[0..ipc.ipc_connection_count]) |*conn| {
        if (conn.uds_fd >= 0) {
            ipc.epollDel(conn.uds_fd);
            _ = std.os.linux.close(conn.uds_fd);
        }
        conn.uds_fd = -1;
        conn.ipc_connected = false;
        if (conn.backend_epoll_fd >= 0 and conn.backend_epoll_fd != ipc.backend_epoll_fd) {
            _ = std.os.linux.close(conn.backend_epoll_fd);
        }
        if (conn.queue_eventfd >= 0 and conn.queue_eventfd != ipc.queue_eventfd) {
            _ = std.os.linux.close(conn.queue_eventfd);
        }
    }
    ipc.uds_fd = -1;
    ipc.backend_epoll_fd = -1;
    ipc.queue_eventfd = -1;
    ipc.ipc_connected = false;
    ipc.ipc_connection_count = 0;
    if (in_flight_command) |pending| pending.response = null;
}

pub fn initRuntime() void {
    const state = @as(InitState, @enumFromInt(init_state.load(.acquire)));
    if (state == .ready) return;
    if (state == .failed) std.process.exit(1);
    if (init_state.cmpxchgStrong(@intFromEnum(InitState.uninit), @intFromEnum(InitState.initing), .acq_rel, .acquire)) |observed| {
        switch (@as(InitState, @enumFromInt(observed))) {
            .ready => return,
            .failed => std.process.exit(1),
            .initing => while (@as(InitState, @enumFromInt(init_state.load(.acquire))) == .initing) std.Thread.yield() catch {},
            .uninit => {},
        }
        return;
    }

    g_worker_count = getWorkersCount(std.heap.c_allocator);
    g_is_many_to_many = isManyToManyFromFile(std.heap.c_allocator);
    g_queue_count = getQueueCountFromFile(std.heap.c_allocator);

    for (0..128) |i| {
        g_worker_states[i] = .{
            // 预分配事件队列容量，避免高并发 accept/recv_ready 突发下每次
            // append 触发 realloc（realloc 失败会中断 pumpIpc 事件投递链）。
            .event_queue = std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 4096) catch unreachable,
            .mutex = .{},
            .wait_mutex = .{},
        };
    }

    // 创建主 UDS 连接（用于 register_app + 控制面消息）。
    ipc.uds_fd = ipc.connectUnixSeqpacket("/var/run/zlstack.sock") catch |err| {
        std.log.err("initRuntime: connect to zlstackd failed: {any}", .{err});
        std.process.exit(1);
    };
    ipc.createBackendPoller() catch |err| {
        std.log.err("initRuntime: backend epoll setup failed: {any}", .{err});
        std.process.exit(1);
    };
    ipc.ipc_connected = true;
    ensureWorkerEpolls();

    // P1-OPT: 创建附加 UDS 连接（用于并行 accept_conn IPC）。
    // 每个连接被 zlstackd 分配到不同 UDS worker（按 fd 哈希），
    // 实现跨 worker 并行 IPC 消息处理。
    ipc.ipc_connections[0] = .{ .uds_fd = ipc.uds_fd, .ipc_connected = true, .backend_epoll_fd = ipc.backend_epoll_fd, .queue_eventfd = ipc.queue_eventfd };
    ipc.ipc_connection_count = 1;
    const extra_conns = @min(ipc.MAX_IPC_CONNECTIONS - 1, 3);
    for (1..extra_conns + 1) |i| {
        const extra_fd = ipc.connectUnixSeqpacket("/var/run/zlstack.sock") catch |err| {
            std.log.warn("initRuntime: extra UDS connection {} failed: {any}, continuing with {} connections", .{ i, err, i });
            break;
        };
        ipc.ipc_connections[i] = .{ .uds_fd = extra_fd, .ipc_connected = true };
        ipc.createConnectionEpoll(&ipc.ipc_connections[i]) catch |err| {
            std.log.warn("initRuntime: extra connection {} epoll failed: {any}, continuing", .{ i, err });
            _ = std.os.linux.close(extra_fd);
            ipc.ipc_connections[i] = .{};
            break;
        };
        ipc.ipc_connection_count = i + 1;
        std.log.info("initRuntime: extra UDS connection {} created, fd={}", .{ i, extra_fd });
    }

    // Keep the control mutex limited to the synchronous register_app command.
    // SHM pool open/mmap and local ring-pointer setup below are process-local
    // work; holding the mutex across them blocks the main thread's
    // listenOnAllShards call during startup.
    const resp = blk: {
        lockControlMutex("initRuntime.register_app");
        defer control_mutex.unlock();
        break :blk registerAppOnFd(ipc.uds_fd, .register_app, std.os.linux.getpid(), @intCast(g_worker_count)) catch |err| {
            std.log.err("initRuntime: register app failed: {any}", .{err});
            std.process.exit(1);
        };
    };

    if (resp.status != 0) {
        std.log.err("initRuntime: register app failed, status: {d}", .{resp.status});
        std.process.exit(1);
    }

    registerAppRxEventfdInWorkerEpolls();

    std.log.info("initRuntime SUCCESS: uds_fd={} worker_count={} ipc_connections={}", .{ ipc.uds_fd, g_worker_count, ipc.ipc_connection_count });

    const hugepage_path_len = std.mem.indexOfScalar(u8, &resp.hugepage_path, 0) orelse resp.hugepage_path.len;
    const path_slice = resp.hugepage_path[0..hugepage_path_len];

    var path_buf: [256:0]u8 = undefined;
    const path_z = std.fmt.bufPrintZ(&path_buf, "{s}", .{path_slice}) catch unreachable;

    const fd_raw2 = std.os.linux.open(path_z.ptr, @bitCast(@as(u32, 2)), 0o666);
    const errno = std.os.linux.errno(fd_raw2);
    if (errno != .SUCCESS) {
        std.log.err("initRuntime: open pool file failed, path: {s}, errno: {any}", .{ path_slice, errno });
        std.process.exit(1);
    }
    const pool_fd: i32 = @intCast(fd_raw2);

    const mmap_ptr = std.posix.mmap(
        null,
        resp.pool_size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .SHARED },
        pool_fd,
        0,
    ) catch |err| {
        _ = std.os.linux.close(pool_fd);
        std.log.err("initRuntime: mmap pool file failed: {any}", .{err});
        std.process.exit(1);
    };
    _ = std.os.linux.close(pool_fd);

    shm.g_pool_header = @ptrCast(@alignCast(mmap_ptr.ptr));
    const base_addr = @intFromPtr(mmap_ptr.ptr);

    const rx_ring_offset = resp.rx_ring_offset;
    const tx_ring_offset = resp.tx_ring_offset;
    const ring_capacity = shm.g_pool_header.?.ring_capacity;
    const buffer_count = shm.g_pool_header.?.buffer_count;

    const ref_counts_offset = tx_ring_offset + ring_capacity * @sizeOf(shm.ShmSlot);
    const free_stack_offset = ref_counts_offset + buffer_count * @sizeOf(std.atomic.Value(u32));
    const buffers_offset = free_stack_offset + buffer_count * @sizeOf(u32);

    shm.g_rx_ring = @as([*]shm.ShmSlot, @ptrFromInt(base_addr + rx_ring_offset));
    shm.g_tx_ring = @as([*]shm.ShmSlot, @ptrFromInt(base_addr + tx_ring_offset));
    shm.g_ref_counts = @as([*]std.atomic.Value(u32), @ptrFromInt(base_addr + ref_counts_offset));
    shm.g_free_stack = @as([*]u32, @ptrFromInt(base_addr + free_stack_offset));
    shm.g_buffers = @as([*]u8, @ptrFromInt(base_addr + buffers_offset));
    shm.g_buffer_count = buffer_count;
    shm.g_buffer_size = shm.g_pool_header.?.buffer_size;

    init_state.store(@intFromEnum(InitState.ready), .release);
    std.log.info("SDK client initialized successfully with pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), buffer_count });
}

/// 检查 fd 是否属于任一 UDS 连接。
fn isUdsFd(fd: i32) bool {
    if (fd == ipc.uds_fd) return true;
    for (ipc.ipc_connections[0..ipc.ipc_connection_count]) |conn| {
        if (conn.uds_fd == fd) return true;
    }
    return false;
}

/// pumpIpc: drain MAIN UDS connection (connection 0), dispatching async events and routing
/// sync responses to the global in_flight_command (used by non-accept IPC).
fn pumpIpc() !bool {
    if (!ipc.ipc_connected or ipc.uds_fd < 0) return error.NotConnected;
    var read_any = false;
    const fd = ipc.uds_fd;
    while (try ipc.recvIpcRecordNonBlocking(fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            // 单条 async_event 入队失败不得中断整个 pumpIpc 批处理：否则该
            // UDS 连接上后续所有 async_event（accept_ready/recv_ready）都被
            // 丢弃，高并发建连时 accept_ready 事件链断裂（App 卡死）。
            queueAsyncEvent(&record) catch {
                record.closeFds();
            };
            continue;
        }
        if (record.header.msg_type == .close_conn and (in_flight_command == null or in_flight_command.?.expected_type != .close_conn)) {
            record.closeFds();
            continue;
        }
        const pending = in_flight_command orelse {
            std.log.warn("pumpIpc: in_flight_command is null, discarding msg_type={any}", .{record.header.msg_type});
            record.closeFds();
            continue;
        };
        if (record.header.msg_type != pending.expected_type or pending.response != null) {
            std.log.warn("pumpIpc: discarding stale/mismatched msg: got={any} expected={any}", .{ record.header.msg_type, pending.expected_type });
            record.closeFds();
            continue;
        }
        pending.response = record;
    }
    return read_any;
}

/// P0-PERF: pumpIpcOnConn — drain a SINGLE connection's fd, dispatching
/// only to that connection's own pending command.
/// Used by the parallel accept path to avoid cross-connection response routing.
fn pumpIpcOnConn(conn: *ipc.IpcConnection, pending: *PendingCommand) !bool {
    const fd = conn.uds_fd;
    if (fd < 0) return error.NotConnected;
    var read_any = false;
    while (try ipc.recvIpcRecordNonBlocking(fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            // Async events received on accept connections are enqueued globally.
            queueAsyncEvent(&record) catch {
                record.closeFds();
            };
            continue;
        }
        if (record.header.msg_type == .close_conn and pending.expected_type != .close_conn) {
            record.closeFds();
            continue;
        }
        if (record.header.msg_type != pending.expected_type or pending.response != null) {
            std.log.warn("pumpIpcOnConn: discarding stale/mismatched msg: got={any} expected={any}", .{ record.header.msg_type, pending.expected_type });
            record.closeFds();
            continue;
        }
        pending.response = record;
    }
    return read_any;
}

fn waitForIpcResponse(pending: *PendingCommand) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    while (pending.response == null) {
        // Debug builds can spend several seconds creating listeners across all
        // AF_XDP shards. Keep the control socket alive long enough for the
        // synchronous response instead of timing out and closing the UDS.
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(ipc.backend_epoll_fd), @intFromPtr(&events), events.len, 30000);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.IpcWaitFailed;
        if (rc == 0) return error.IpcTimeout;
        _ = try pumpIpc();
    }
}

/// P0-PERF: waitForIpcResponseOnConn — wait on a specific connection's dedicated
/// epoll fd. This avoids contention on the shared backend_epoll_fd and lets
/// multiple accept() calls proceed concurrently, each waiting on its own fd.
fn waitForIpcResponseOnConn(conn: *ipc.IpcConnection, pending: *PendingCommand) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    const epoll_fd = conn.backend_epoll_fd;
    if (epoll_fd < 0) {
        // Fallback: connection has no dedicated epoll, spin on recv.
        return waitForIpcResponse(pending);
    }
    while (pending.response == null) {
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(epoll_fd), @intFromPtr(&events), events.len, 30000);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.IpcWaitFailed;
        if (rc == 0) return error.IpcTimeout;
        _ = try pumpIpcOnConn(conn, pending);
    }
}

fn isIpcFd(fd: i32) bool {
    if (fd == ipc.uds_fd) return true;
    for (ipc.ipc_connections[0..ipc.ipc_connection_count]) |conn| {
        if (conn.uds_fd == fd) return true;
    }
    return false;
}

/// P0-PERF: issueIpcCommandOnConn — issue an IPC command on a SPECIFIC connection
/// using that connection's per-connection mutex.
/// This allows concurrent accept() calls on different UDS connections.
fn issueIpcCommandOnConn(
    conn: *ipc.IpcConnection,
    comptime Resp: type,
    msg_type: IpcMsgType,
    req: anytype,
    rx_fd_out: ?*i32,
    tx_fd_out: ?*i32,
) !Resp {
    if (!ipc.ipc_connected or conn.uds_fd < 0) return error.NotConnected;
    if (conn.backend_epoll_fd < 0 or conn.uds_fd == ipc.uds_fd) {
        return issueIpcCommand(conn.uds_fd, Resp, msg_type, req, rx_fd_out, tx_fd_out);
    }
    conn.mutex.lock();
    defer conn.mutex.unlock();

    var pending = PendingCommand{ .expected_type = msg_type };
    ipc.sendIpcRecord(conn.uds_fd, msg_type, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueIpcCommandOnConn: send failed (EPIPE?): {any}", .{err});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(conn);
        }
        return err;
    };
    waitForIpcResponseOnConn(conn, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueIpcCommandOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(conn);
        }
        return err;
    };
    var record = pending.response orelse return error.MissingResponse;
    pending.response = null;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    if (rx_fd_out) |out| out.* = if (record.fd_count == 2) record.fds[0] else -1;
    if (tx_fd_out) |out| out.* = if (record.fd_count == 2) record.fds[1] else -1;
    if (record.fd_count == 2) record.fd_count = 0;
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    return response.*;
}

/// Atomic round-robin counter for accept connection selection.
var accept_conn_rr: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

fn invalidateAcceptConnection(conn: *ipc.IpcConnection) void {
    // The main UDS connection owns registration, bind, connect, and async
    // events. Only retire a dedicated accept connection here; losing it must
    // never tear down the App or the physical IO plane.
    if (conn == &ipc.ipc_connections[0]) return;
    const fd = conn.uds_fd;
    if (fd >= 0) {
        ipc.connEpollDel(conn, fd);
        _ = std.os.linux.close(fd);
    }
    if (conn.backend_epoll_fd >= 0) _ = std.os.linux.close(conn.backend_epoll_fd);
    if (conn.queue_eventfd >= 0) _ = std.os.linux.close(conn.queue_eventfd);
    conn.uds_fd = -1;
    conn.ipc_connected = false;
    conn.backend_epoll_fd = -1;
    conn.queue_eventfd = -1;
}

/// Pick the best IpcConnection for an accept_conn IPC call.
/// Uses round-robin across available connections (all have per-conn epoll).
/// Connections index 1..N have their own backend_epoll_fd; index 0 is main.
fn pickAcceptConn() *ipc.IpcConnection {
    const count = ipc.ipc_connection_count;
    if (count <= 1) return &ipc.ipc_connections[0];
    // Pick exclusively from dedicated accept connections 1..(count-1).
    // Connection 0 is reserved for main waitOn epoll & control transactions.
    const dedicated_count = count - 1;
    const start = accept_conn_rr.fetchAdd(1, .monotonic) % @as(u32, @intCast(dedicated_count));
    for (0..dedicated_count) |offset| {
        const idx = 1 + ((@as(usize, @intCast(start)) + offset) % dedicated_count);
        const conn = &ipc.ipc_connections[idx];
        if (conn.ipc_connected and conn.uds_fd >= 0 and conn.backend_epoll_fd >= 0) return conn;
    }
    // A transiently lost accept pool is recoverable through the main UDS
    // connection. The next process initialization can repopulate the pool.
    return &ipc.ipc_connections[0];
}

fn issueAcceptConn(req: AcceptConnReq, rx_fd_out: *i32, tx_fd_out: *i32) !AcceptConnResp {
    var conn = pickAcceptConn();
    return issueIpcCommandOnConn(conn, AcceptConnResp, .accept_conn, req, rx_fd_out, tx_fd_out) catch |err| {
        if (conn != &ipc.ipc_connections[0]) {
            invalidateAcceptConnection(conn);
            conn = &ipc.ipc_connections[0];
            return issueIpcCommandOnConn(conn, AcceptConnResp, .accept_conn, req, rx_fd_out, tx_fd_out) catch return err;
        }
        return err;
    };
}

fn issueIpcCommand(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    if (!ipc.ipc_connected or !isIpcFd(fd) or in_flight_command != null) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = msg_type };
    in_flight_command = &pending;
    defer {
        if (pending.response) |*record| record.closeFds();
        in_flight_command = null;
    }
    ipc.sendIpcRecord(fd, msg_type, std.mem.asBytes(&req)) catch |err| {
        // P0-FIX: 不在瞬态错误时关闭 UDS 连接。
        // 根因：高负载下 IPC 命令发送失败（WouldBlock）或响应超时（IpcTimeout）
        // 会触发 closeIpcConnection() → UDS 断开 → zlstackd 检测 EOF
        // → cleanupAppByFd → 销毁所有 listeners → XDP 停止 redirect → 系统不可用。
        //
        // 修复：只在真正的连接断开错误（SendFailed=EPIPE）时关闭连接。
        // WouldBlock/PartialRecord 等瞬态错误只返回错误，连接保持打开。
        // 真正的断连会被 pumpIpc 的 recv EOF 路径检测到并正确处理。
        if (err == error.SendFailed) {
            std.log.warn("issueIpcCommand: send failed (EPIPE?), closing UDS connection: {any}", .{err});
            closeIpcConnection();
        }
        return err;
    };
    waitForIpcResponse(&pending) catch |err| {
        // P0-FIX: 不在超时或瞬态错误时关闭 UDS 连接。
        // IpcTimeout = zlstackd 5 秒内未响应（高负载下正常）
        // IpcWaitFailed = epoll_wait 失败（可恢复）
        // 这些错误不应导致 UDS 连接断开。
        // 只有 pumpIpc 检测到 EOF 才表示真正的断连。
        if (err == error.Eof) {
            std.log.warn("issueIpcCommand: received EOF, closing UDS connection", .{});
            closeIpcConnection();
        }
        return err;
    };
    var record = pending.response orelse return error.MissingResponse;
    pending.response = null;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    if (rx_fd_out) |out| out.* = if (record.fd_count == 2) record.fds[0] else -1;
    if (tx_fd_out) |out| out.* = if (record.fd_count == 2) record.fds[1] else -1;
    if (record.fd_count == 2) record.fd_count = 0;
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    return response.*;
}

fn queueAsyncEvent(record: *const ipc.IpcRecord) !void {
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
    while (worker_id < @min(g_worker_states.len, @max(g_worker_count, 16))) : (worker_id += 1) {
        enqueueLocalEvent(@intCast(worker_id), .{
            .typ = .accept_ready,
            .listener_id = event.handle,
        }) catch {};
    }
}

fn initTestWorkers() void {
    for (0..g_worker_states.len) |i| {
        g_worker_states[i] = .{
            .event_queue = std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 0) catch unreachable,
            .mutex = .{},
            .wait_mutex = .{},
        };
    }
}

pub fn testPrepareIpcPump(fd: i32, expected_type: IpcMsgType) void {
    initTestWorkers();
    ipc.uds_fd = fd;
    ipc.ipc_connected = true;
    ipc.queue_eventfd = -1;
    test_pending_command = .{ .expected_type = expected_type };
    in_flight_command = &test_pending_command;
}

pub fn testPumpIpc() !void {
    _ = try pumpIpc();
}

pub fn testTakeResponse(comptime Resp: type) !Resp {
    var record = test_pending_command.response orelse return error.MissingResponse;
    test_pending_command.response = null;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    return response.*;
}

pub fn testQueueShmEvent(worker_id: u16, event: SocketEvent) !void {
    initTestWorkers();
    try enqueueLocalEvent(worker_id, event);
}

pub fn testFinishIpcPump() void {
    if (test_pending_command.response) |*record| record.closeFds();
    test_pending_command.response = null;
    in_flight_command = null;
    ipc.uds_fd = -1;
    ipc.ipc_connected = false;
}

fn enqueueLocalEvent(worker_id: u16, event: SocketEvent) !void {
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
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
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
    const target_efd = if (ws.queue_eventfd >= 0) ws.queue_eventfd else ipc.queue_eventfd;
    if (target_efd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(target_efd, @ptrCast(&one), @sizeOf(u64));
    }
}

fn dequeueLocalEvent(worker_id: u16) ?SocketEvent {
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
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

fn appendPendingRx(conn_id: u64, desc: ShmDescriptor) void {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();

    var now_ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &now_ts);
    const now_ms: i64 = @as(i64, @intCast(now_ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(now_ts.nsec)), 1_000_000);

    const gop = pending_rx.getOrPut(conn_id) catch {
        std.log.warn("ZLCORE appendPendingRx: getOrPut failed conn_id={}", .{conn_id});
        if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
        return;
    };
    if (!gop.found_existing) {
        gop.value_ptr.* = PendingRxQueue{
            .descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch {
                std.log.warn("ZLCORE appendPendingRx: init list failed conn_id={}", .{conn_id});
                if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
                _ = pending_rx.remove(conn_id);
                return;
            },
            .created_at_ms = now_ms,
        };
    }
    gop.value_ptr.descs.append(std.heap.c_allocator, desc) catch {
        std.log.warn("ZLCORE appendPendingRx: append failed conn_id={}", .{conn_id});
        if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
    };
}

fn hasPendingRx(conn_id: u64) bool {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();
    return pending_rx.contains(conn_id);
}

fn replayPendingRxForConn(conn_id: u64) void {
    pending_rx_mutex.lock();
    const entry = pending_rx.fetchRemove(conn_id) orelse {
        pending_rx_mutex.unlock();
        return;
    };
    pending_rx_mutex.unlock();

    var val = entry.value;
    defer val.descs.deinit(std.heap.c_allocator);

    const conn = getConn(conn_id) orelse {
        for (val.descs.items) |desc| {
            if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
        }
        return;
    };

    conn.mutex.lock();

    conn.rx_descs.ensureTotalCapacity(std.heap.c_allocator, conn.rx_descs.items.len + val.descs.items.len) catch {
        conn.mutex.unlock();
        for (val.descs.items) |desc| {
            if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
        }
        return;
    };

    var has_data = false;
    var close_evt: ?EventType = null;
    for (val.descs.items) |desc| {
        conn.rx_descs.appendAssumeCapacity(desc);
        if (desc.len > 0) {
            has_data = true;
        } else {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                close_evt = .closed;
                conn.state = .closing;
            } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                close_evt = .reset;
                conn.state = .closed;
            } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                close_evt = .err;
                conn.state = .closed;
            }
        }
    }
    const shard_idx = conn.owner_worker_id;
    conn.mutex.unlock();

    if (has_data) {
        enqueueLocalEvent(shard_idx, .{
            .typ = .recv_ready,
            .conn_id = conn_id,
            .listener_id = null,
            .data = null,
            .data_len = 0,
        }) catch {};
    }
    if (close_evt) |evt| {
        enqueueLocalEvent(shard_idx, .{
            .typ = evt,
            .conn_id = conn_id,
            .listener_id = null,
            .data = null,
            .data_len = 0,
        }) catch {};
    }
}

fn cleanupPendingRx() void {
    var now_ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &now_ts);
    const now_ms: i64 = @as(i64, @intCast(now_ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(now_ts.nsec)), 1_000_000);

    // Only cleanup once per second to avoid lock contention
    if (now_ms - last_pending_rx_cleanup_ms < 1000) return;

    pending_rx_mutex.lock();
    last_pending_rx_cleanup_ms = now_ms;
    var it = pending_rx.iterator();
    var to_remove = std.ArrayList(u64).empty;
    defer to_remove.deinit(std.heap.c_allocator);

    while (it.next()) |entry| {
        if (now_ms - entry.value_ptr.created_at_ms > 1000) {
            to_remove.append(std.heap.c_allocator, entry.key_ptr.*) catch continue;
        }
    }

    for (to_remove.items) |conn_id| {
        if (pending_rx.fetchRemove(conn_id)) |entry| {
            var val = entry.value;
            for (val.descs.items) |desc| {
                if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
            }
            val.descs.deinit(std.heap.c_allocator);
        }
    }
    pending_rx_mutex.unlock();
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    lockControlMutex("registerWorker");
    defer control_mutex.unlock();

    const req = zabi.ipc.RegisterWorkerReq{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    };
    const resp = try issueIpcCommand(ipc.uds_fd, zabi.ipc.RegisterWorkerResp, .register_worker, req, null, null);

    if (resp.status != 0) {
        std.log.err("registerWorker: IPC failed, status={d}", .{resp.status});
        return 0;
    }
    _ = registered_worker_count.fetchAdd(1, .release);
    return resp.queue_id;
}

/// The zlwebserver main thread calls this before binding its listener.  The
/// worker thread must finish its first daemon-side queue registration first;
/// otherwise listenOnAllShards competes with register_worker for the process
/// control mutex during startup.
pub fn waitForWorkerCount(n: usize) void {
    while (registered_worker_count.load(.acquire) < n) {
        std.Thread.yield() catch {};
    }
}

pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
}

pub fn listen(port: u16) !u64 {
    initRuntime();

    lockControlMutex("listen");
    defer control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_port, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE listen: bind_port resp.status={d} listener_id={}", .{ resp.status, resp.listener_id });
        return mapIpcError(resp.status);
    }

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.listener_id,
        .state = .listening,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    try putConn(resp.listener_id, conn);
    return resp.listener_id;
}

pub fn listenOnAllShards(port: u16) !void {
    std.log.debug("listenOnAllShards ENTRY: port={} uds_fd={}", .{ port, ipc.uds_fd });
    initRuntime();

    lockControlMutex("listenOnAllShards");
    defer control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_port_all, req, null, null);

    std.log.debug("listenOnAllShards RESP: port={} status={} listener_id={}", .{ port, resp.status, resp.listener_id });

    if (resp.status != 0) {
        std.log.err("ZLCORE listenOnAllShards: bind_port_all resp.status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    std.log.info("listenOnAllShards SUCCESS: port={} listener_id={}", .{ port, resp.listener_id });
}

pub fn handoffTakeover(old_pid: i32, port: u16) !u32 {
    initRuntime();

    lockControlMutex("handoffTakeover");
    defer control_mutex.unlock();

    const my_pid = std.os.linux.getpid();
    const req = zabi.ipc.HandoffTakeoverReq{
        .old_pid = old_pid,
        .new_pid = @intCast(my_pid),
        .port = port,
    };
    const resp = try issueIpcCommand(ipc.uds_fd, zabi.ipc.HandoffTakeoverResp, .handoff_takeover, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE handoffTakeover failed: status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    std.log.info("ZLCORE handoffTakeover SUCCESS: old_pid={} new_pid={} port={} active_conns={}", .{
        old_pid, my_pid, port, resp.active_conn_count,
    });
    return resp.active_conn_count;
}

pub fn accept(listener_id: u64) !u64 {
    return acceptOn(listener_id, eventQueueProjection(listener_id));
}

pub fn acceptOn(listener_id: u64, _worker_id: u16) !u64 {
    _ = _worker_id;
    // P0-PERF: Use per-connection parallel IPC path for accept_conn.
    // Instead of acquiring the global control_mutex and serializing on uds_fd,
    // pick an IpcConnection via round-robin — each has its own mutex,
    // allowing up to ipc_connection_count (≤4) concurrent accept() calls.
    if (ipc.ipc_connection_count == 0 or ipc.uds_fd == -1) return error.NotConnected;
    const req = AcceptConnReq{ .listener_id = listener_id };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try issueAcceptConn(req, &rx_fd, &tx_fd);
    errdefer {
        ipc.epollDel(rx_fd);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
    }
    if (resp.status != 0) return mapIpcError(resp.status);

    // P0-PERF: 用全局 atomic 计数器做 round-robin 分配 owner worker。
    // 原 hash(conn_id) 方案在 opaque token 顺序递增时只命中 2 个 bucket
    // （WORKER_PATH_DIAG: 70% 流量集中在 worker 0/3）。
    // accept 低频（1000 conns ≈ 20k accept/s），atomic CAS 开销可忽略。
    var mixed = g_conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
    mixed ^= mixed >> 17;
    mixed ^= mixed >> 31;
    const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(@max(g_worker_count, 1))));

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    var conn_installed = false;
    errdefer if (!conn_installed) {
        conn.rx_descs.deinit(std.heap.c_allocator);
        std.heap.c_allocator.destroy(conn);
    };
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connected,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
        .owner_worker_id = conn_owner,
    };
    if (rx_fd < 0 or tx_fd < 0) {
        std.log.warn("ZLCORE accept: missing eventfds for conn_id={} rx_fd={} tx_fd={}", .{ resp.conn_id, rx_fd, tx_fd });
    } else {
        connEpollAddOwner(conn_owner, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
            _ = std.os.linux.close(rx_fd);
            _ = std.os.linux.close(tx_fd);
            rx_fd = -1;
            tx_fd = -1;
            return err;
        };
    }
    try putConn(resp.conn_id, conn);
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;
    if (hasPendingRx(resp.conn_id)) {
        replayPendingRxForConn(resp.conn_id);
    }
    return resp.conn_id;
}

/// 一次 IPC 往返批量接受多个连接，替代逐连接 accept_conn 串行链。
/// 返回实际接受的连接数；out_conns 前 count 项为已建立的 conn_id。
/// count == 0 表示 listener 当前无待接受连接（daemon 已回空响应）。
pub fn acceptBatch(listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    if (ipc.ipc_connection_count == 0 or ipc.uds_fd == -1) return error.NotConnected;
    const want: u32 = @intCast(@min(max_count, zabi.ipc.ACCEPT_BATCH_MAX));
    const req = AcceptBatchReq{ .listener_id = listener_id, .max_count = want };
    var record = try issueAcceptBatch(req);
    defer record.closeFds();
    if (record.payload_len != @sizeOf(AcceptBatchResp)) return error.InvalidResponse;
    const resp: *align(1) const AcceptBatchResp = @ptrCast(record.payload[0..@sizeOf(AcceptBatchResp)].ptr);
    if (resp.status != 0) return mapIpcError(resp.status);
    const count: usize = @min(@as(usize, resp.count), @min(want, zabi.ipc.ACCEPT_BATCH_MAX));
    const is_shared_channel = (record.fd_count == 0 and ipc.app_rx_eventfd >= 0);
    if (!is_shared_channel and record.fd_count != 2 * count) return error.InvalidResponse;

    var installed: usize = 0;
    errdefer {
        // 部分成功：释放已建立但尚未返回的连接，保持资源守恒。
        while (installed > 0) {
            installed -= 1;
            if (getConn(out_conns[installed])) |c| {
                c.mutex.lock();
                if (c.rx_eventfd >= 0) {
                    connEpollDelOwner(c.owner_worker_id, c.rx_eventfd);
                    _ = std.os.linux.close(c.rx_eventfd);
                }
                if (c.tx_eventfd >= 0 and c.tx_eventfd != ipc.app_tx_eventfd) _ = std.os.linux.close(c.tx_eventfd);
                c.mutex.unlock();
                _ = removeConn(out_conns[installed]);
                std.heap.c_allocator.destroy(c);
            }
        }
    }
    for (0..count) |i| {
        const conn_id = resp.conn_ids[i];
        var rx_fd: i32 = -1;
        var tx_fd: i32 = ipc.app_tx_eventfd;
        if (!is_shared_channel) {
            rx_fd = record.fds[2 * i];
            tx_fd = record.fds[2 * i + 1];
            record.fds[2 * i] = -1;
            record.fds[2 * i + 1] = -1;
        }
        out_conns[i] = conn_id;

        var mixed = g_conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
        mixed ^= mixed >> 17;
        mixed ^= mixed >> 31;
        const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(@max(g_worker_count, 1))));

        const conn = std.heap.c_allocator.create(Connection) catch unreachable;
        var conn_installed = false;
        errdefer if (!conn_installed) {
            conn.rx_descs.deinit(std.heap.c_allocator);
            std.heap.c_allocator.destroy(conn);
        };
        conn.* = .{
            .conn_id = conn_id,
            .state = .connected,
            .rx_eventfd = rx_fd,
            .tx_eventfd = tx_fd,
            .partial_desc = null,
            .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
            .mutex = .{},
            .ipc_owned = true,
            .owner_worker_id = conn_owner,
        };
        if (!is_shared_channel) {
            if (rx_fd < 0 or tx_fd < 0) {
                std.log.warn("ZLCORE acceptBatch: missing eventfds for conn_id={} rx_fd={} tx_fd={}", .{ conn_id, rx_fd, tx_fd });
            } else {
                connEpollAddOwner(conn_owner, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
                    _ = std.os.linux.close(rx_fd);
                    _ = std.os.linux.close(tx_fd);
                    rx_fd = -1;
                    tx_fd = -1;
                    return err;
                };
            }
        }
        try putConn(conn_id, conn);
        conn_installed = true;
        rx_fd = -1;
        tx_fd = -1;
        installed += 1;
        if (hasPendingRx(conn_id)) {
            replayPendingRxForConn(conn_id);
        }
    }
    return count;
}

/// 在指定 accept 连接上执行一次批量 accept IPC，返回原始 IpcRecord（调用方负责 closeFds）。
/// 在指定 accept 连接上执行一次批量 accept IPC，返回原始 IpcRecord（调用方负责 closeFds）。
fn issueAcceptBatch(req: AcceptBatchReq) !ipc.IpcRecord {
    var conn = pickAcceptConn();
    return issueAcceptBatchOnConn(conn, req) catch |err| {
        // P0-PERF 2026-09-01: 锁被其他 worker 持有（并发 accept 池忙）时
        // 快速失败，不自旋。daemon 在 batch 处理后若仍有 pending 会 re-notify，
        // app 下轮 waitOn 会再次尝试，不会丢连接。
        if (err == error.WouldBlock) return err;
        if (conn != &ipc.ipc_connections[0]) {
            invalidateAcceptConnection(conn);
            conn = &ipc.ipc_connections[0];
            return issueAcceptBatchOnConn(conn, req) catch return err;
        }
        return err;
    };
}

fn issueAcceptBatchOnConn(conn: *ipc.IpcConnection, req: AcceptBatchReq) !ipc.IpcRecord {
    if (!ipc.ipc_connected or conn.uds_fd < 0) return error.NotConnected;
    if (conn.backend_epoll_fd < 0 or conn.uds_fd == ipc.uds_fd) {
        return issueAcceptBatchMain(req);
    }
    // P0-PERF 2026-09-01: tryLock 而非阻塞 lock。8 worker 抢 3-4 个 accept
    // IPC 连接锁时，阻塞自旋曾占 ~48% CPU（perf 实测 Mutex.lock）。批量 accept
    // 一次取多个连接，单 worker 即可排空 listener，其他 worker 快速失败即可。
    if (!conn.mutex.tryLock()) return error.WouldBlock;
    defer conn.mutex.unlock();

    var pending = PendingCommand{ .expected_type = .accept_conn_batch };
    ipc.sendIpcRecord(conn.uds_fd, .accept_conn_batch, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueAcceptBatchOnConn: send failed (EPIPE?): {any}", .{err});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(conn);
        }
        return err;
    };
    waitForIpcResponseOnConn(conn, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueAcceptBatchOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(conn);
        }
        return err;
    };
    const record = pending.response orelse return error.MissingResponse;
    pending.response = null;
    return record;
}

/// 主 UDS 连接上的批量 accept（并发 accept 池不可用时的兜底路径）。
fn issueAcceptBatchMain(req: AcceptBatchReq) !ipc.IpcRecord {
    if (!ipc.ipc_connected or !isIpcFd(ipc.uds_fd) or in_flight_command != null) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = .accept_conn_batch };
    in_flight_command = &pending;
    defer {
        if (pending.response) |*record| record.closeFds();
        in_flight_command = null;
    }
    ipc.sendIpcRecord(ipc.uds_fd, .accept_conn_batch, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueAcceptBatchMain: send failed (EPIPE?), closing UDS connection: {any}", .{err});
            closeIpcConnection();
        }
        return err;
    };
    waitForIpcResponse(&pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueAcceptBatchMain: received EOF, closing UDS connection", .{});
            closeIpcConnection();
        }
        return err;
    };
    const record = pending.response orelse return error.MissingResponse;
    pending.response = null;
    return record;
}

pub fn connect(host: []const u8, port: u16) !u64 {
    initRuntime();

    const ip = try resolveHost(host);

    lockControlMutex("connect");
    defer control_mutex.unlock();
    const req = ConnectReq{ .remote_ip = ip, .remote_port = port };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try issueIpcCommand(ipc.uds_fd, ConnectResp, .connect_req, req, &rx_fd, &tx_fd);
    errdefer {
        connEpollDelOwner(0, rx_fd);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
    }

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    var conn_installed = false;
    errdefer if (!conn_installed) {
        conn.rx_descs.deinit(std.heap.c_allocator);
        std.heap.c_allocator.destroy(conn);
    };
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connecting,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    if (rx_fd >= 0) try connEpollAddOwner(0, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
    try putConn(resp.conn_id, conn);
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;

    return resp.conn_id;
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    // P0-PERF: 移除热路径中的 6 次 clock_gettime 系统调用和 3 个 CAS 循环。
    // 原实现每次 send() 调用 6 次 clock_gettime (vDSO ~20-30ns/次 = 120-180ns)
    // 加上 3 个 atomic CAS 循环用于 max 统计追踪，总计 ~200-300ns/send 开销。
    // 在 5000+ QPS 下，这相当于 ~1-1.5ms/s 的纯统计开销（~0.1% CPU）。
    // 统计信息改为采样模式：仅每 256 次 send 更新一次精确计时。
    const send_count = stats.ipc_send_calls.fetchAdd(1, .monotonic);
    const conn = getConn(conn_id) orelse {
        _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
        return error.BadFd;
    };

    conn.mutex.lock();
    defer conn.mutex.unlock();

    if (conn.state == .closed) return error.ConnectionResetByPeer;

    // 采样统计：每 256 次 send 做一次完整计时
    const do_profile = (send_count & 0xFF) == 0;
    var sp_start: u64 = 0;
    if (do_profile) {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        sp_start = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
    }

    const buffers = shm.g_buffers orelse return error.WouldBlock;
    const buf_idx = shm.shmAllocBufferWithWatermark(false) orelse return error.WouldBlock;

    const buf_offset = @as(usize, buf_idx) * @as(usize, shm.g_buffer_size);
    const slice = buffers[buf_offset .. buf_offset + shm.g_buffer_size];
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    if (do_profile) {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
        const sp_end: u64 = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        if (sp_end >= sp_start) {
            const sp_elapsed = sp_end - sp_start;
            _ = stats.g_send_prepare_calls.fetchAdd(1, .monotonic);
            _ = stats.g_send_prepare_total_ns.fetchAdd(sp_elapsed, .monotonic);
            var sp_max = stats.g_send_prepare_max_ns.load(.monotonic);
            while (sp_elapsed > sp_max) {
                if (stats.g_send_prepare_max_ns.cmpxchgWeak(sp_max, sp_elapsed, .monotonic, .monotonic)) |actual| {
                    sp_max = actual;
                } else break;
            }
        }
    }

    const desc = ShmDescriptor{
        .conn_id = conn_id,
        .buf_index = buf_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    if (!shm.txPush(desc)) {
        shm.shmReleaseBuffer(buf_idx);
        _ = stats.ipc_tx_push_fail.fetchAdd(1, .monotonic);
        return error.WouldBlock;
    }
    _ = stats.ipc_tx_push_ok.fetchAdd(1, .monotonic);

    if (conn.tx_eventfd >= 0) {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
        const now: u64 = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
        const last = conn.last_tx_notify_ns.load(.monotonic);
        if (now -% last >= 50_000) {
            conn.last_tx_notify_ns.store(now, .monotonic);
            const val: u64 = 1;
            _ = std.os.linux.write(conn.tx_eventfd, @ptrCast(&val), 8);
            _ = stats.ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
        }
    }

    return write_len;
}

pub fn recv(conn_id: u64, out: []u8) !usize {
    const conn = getConn(conn_id) orelse return error.BadFd;

    conn.mutex.lock();
    defer conn.mutex.unlock();

    while (true) {
        var desc: ShmDescriptor = undefined;
        if (conn.partial_desc) |pd| {
            desc = pd;
            conn.partial_desc = null;
        } else {
            // P0-PERF: 使用 head 索引替代 orderedRemove(0)。
            if (conn.rx_head < conn.rx_descs.items.len) {
                desc = conn.rx_descs.items[conn.rx_head];
                conn.rx_head += 1;
                // Compact: 当已消费超过一半时，将剩余元素移到前面
                if (conn.rx_head >= conn.rx_descs.items.len / 2 and conn.rx_head > 0) {
                    const remaining = conn.rx_descs.items.len - conn.rx_head;
                    if (remaining > 0) {
                        std.mem.copyForwards(ShmDescriptor, conn.rx_descs.items[0..remaining], conn.rx_descs.items[conn.rx_head..conn.rx_descs.items.len]);
                    }
                    conn.rx_descs.items.len = remaining;
                    conn.rx_head = 0;
                }
            } else {
                // 队列为空，重置 head 和 len
                conn.rx_head = 0;
                conn.rx_descs.clearRetainingCapacity();
                if (conn.state == .closed or conn.state == .closing) return 0;
                return error.WouldBlock;
            }
        }

        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                conn.state = .closed;
                return 0;
            }
            if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                conn.state = .closed;
                return error.ConnectionResetByPeer;
            }
            // 非终结空描述符（如纯 ACK 包）— 跳过并继续读取下一个描述符
            continue;
        }

        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + shm.g_buffer_size] else return error.WouldBlock;
        const read_len = @min(desc.len, out.len, slice.len);
        @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);

        if (read_len < desc.len) {
            var remaining_desc = desc;
            remaining_desc.offset += @intCast(read_len);
            remaining_desc.len -= @intCast(read_len);
            conn.partial_desc = remaining_desc;
        } else {
            shm.shmReleaseBuffer(desc.buf_index);
        }

        return read_len;
    }
}

pub fn recvZcTcp(conn_id: u64) !ZcBuffer {
    const conn = getConn(conn_id) orelse return error.BadFd;

    conn.mutex.lock();
    defer conn.mutex.unlock();

    while (true) {
        // P0-PERF: 使用 head 索引替代 orderedRemove(0)，同 recv()。
        if (conn.rx_head >= conn.rx_descs.items.len) {
            conn.rx_head = 0;
            conn.rx_descs.clearRetainingCapacity();
            if (conn.state == .closed or conn.state == .closing) {
                return ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
            }
            return error.WouldBlock;
        }
        const desc = conn.rx_descs.items[conn.rx_head];
        conn.rx_head += 1;
        if (conn.rx_head >= conn.rx_descs.items.len / 2 and conn.rx_head > 0) {
            const remaining = conn.rx_descs.items.len - conn.rx_head;
            if (remaining > 0) {
                std.mem.copyForwards(ShmDescriptor, conn.rx_descs.items[0..remaining], conn.rx_descs.items[conn.rx_head..conn.rx_descs.items.len]);
            }
            conn.rx_descs.items.len = remaining;
            conn.rx_head = 0;
        }

        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                conn.state = .closed;
                return ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
            } else if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                conn.state = .closed;
                return error.ConnectionResetByPeer;
            }
            // 非终结空描述符（如纯 ACK 包）— 跳过并继续读取下一个描述符
            continue;
        }

        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + desc.len] else return error.WouldBlock;

        return ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }
}

pub fn releaseZcBuffer(handle: *anyopaque) void {
    const val = @intFromPtr(handle);
    if (val > 1) {
        shm.shmReleaseBuffer(@intCast(val - 2));
    }
}

pub fn close(conn_id: u64) !void {
    const conn = removeConn(conn_id) orelse return error.BadFd;

    conn.mutex.lock();
    conn.state = .closed;
    const rx_fd = conn.rx_eventfd;
    const tx_fd = conn.tx_eventfd;
    const owner = conn.owner_worker_id;
    conn.rx_eventfd = -1;
    conn.tx_eventfd = -1;
    conn.mutex.unlock();

    if (conn.ipc_owned) {
        // P0-性能: fire-and-forget close — 发送 close 请求但不等待响应。
        // 将 close 请求放入队列，由 waitOn/driveOnce 异步 flush，避免阻塞 worker。
        // 即使对端已发 FIN (was_closed=true)，也通知 daemon 驱动本地状态机转为 CLOSED。
        pending_closes_mutex.lock();
        pending_closes.append(std.heap.c_allocator, conn_id) catch {};
        pending_closes_mutex.unlock();
    } else {
        zlstack_ipc_close_conn(conn_id);
    }

    if (rx_fd >= 0) {
        connEpollDelOwner(owner, rx_fd);
        _ = std.os.linux.close(rx_fd);
    }
    if (tx_fd >= 0 and tx_fd != ipc.app_tx_eventfd) _ = std.os.linux.close(tx_fd);

    // P0-PERF: 使用 head 索引遍历，避免 orderedRemove(0) 的 O(n²) 清理开销
    while (conn.rx_head < conn.rx_descs.items.len) {
        const desc = conn.rx_descs.items[conn.rx_head];
        conn.rx_head += 1;
        if (desc.buf_index == 0) {
            std.log.warn("ZLCORE close: skipping uninitialized rx_desc (conn_id={} buf_index=0 len={})", .{ conn_id, desc.len });
            continue;
        }
        shm.shmReleaseBuffer(desc.buf_index);
    }
    conn.rx_descs.deinit(std.heap.c_allocator);

    std.heap.c_allocator.destroy(conn);
}

pub fn getStateById(conn_id: u64) ConnState {
    if (getConn(conn_id)) |conn| {
        // Note: 这里没有持有 conn.mutex，state 读取可能有竞态，
        // 但 getStateById 仅用于快速判断连接是否存在，不要求精确状态。
        return conn.state;
    }
    return .closed;
}

pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    initRuntime();
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
    ws.wait_mutex.lock();
    defer ws.wait_mutex.unlock();

    _ = stats.g_poll_calls.fetchAdd(1, .monotonic);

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
        @intCast(@max(timeout_ms, 0)),
    );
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
        } else if (isUdsFd(fd)) {
            _ = stats.g_poll_wake_uds.fetchAdd(1, .monotonic);
            // P0-PERF: 移除 control_mutex — pumpIpc 只在 ipc.uds_fd 上做非阻塞
            // recvmsg，in_flight_command 是原子指针读取，不需要 mutex 保护。
            // 原 double-checked locking 导致 avg=604us max=2.97s 的 mutex 争用。
            if (in_flight_command == null) {
                _ = pumpIpc() catch |err| {
                    if (err == error.Eof or err == error.ReceiveFailed) {
                        std.log.warn("pumpIpc: connection lost (err={any}), closing UDS", .{err});
                        closeIpcConnection();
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
    count += drainRxRing();
    ws.mutex.lock();
    const local_len = ws.event_queue.items.len;
    ws.mutex.unlock();

    flushPendingCloses();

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
    flushPendingCloses();
    return zlstack_drive_once();
}

pub fn driveAndPublish() !usize {
    flushPendingCloses();
    return zlstack_drive_once();
}

pub fn driveAndPublishOn(worker_id: u16) !usize {
    _ = worker_id;
    flushPendingCloses();
    return zlstack_drive_once();
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    if (dequeueLocalEvent(worker_id)) |event| return event;
    if (!__zlstack_runtime_ready()) return null;
    const c_ev = zlstack_reap_on(worker_id);
    if (c_ev.conn_id == 0 and c_ev.listener_id == 0) return null;
    const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
    if (isIpcOwned(handle)) return null;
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
        out[count] = dequeueLocalEvent(worker_id) orelse break;
        count += 1;
    }
    if (count == out.len or !__zlstack_runtime_ready()) return count;
    var c_scratch: [64]C_SocketEvent = undefined;
    const c_count = zlstack_reap_on_batch(worker_id, &c_scratch, @min(out.len, c_scratch.len));
    for (c_scratch[0..c_count]) |c_ev| {
        if (count == out.len) break;
        const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
        if (isIpcOwned(handle)) continue;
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

pub fn sendBatchMulti(reqs: []const SendRequest) anyerror!usize {
    if (reqs.len == 0) return 0;
    const buffers = shm.g_buffers orelse return error.WouldBlock;

    var descs: [128]ShmDescriptor = undefined;
    var unique_fds: [16]i32 = [_]i32{-1} ** 16;
    var fd_count: usize = 0;
    var count: usize = 0;

    const max_batch = @min(reqs.len, descs.len);

    for (reqs[0..max_batch]) |req| {
        const conn = getConn(req.conn_id) orelse {
            _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
            // The caller consumes the returned count as a successful prefix
            // of reqs. Stop at the first invalid entry so a later success is
            // never attributed to the wrong connection.
            break;
        };
        conn.mutex.lock();
        if (conn.state == .closed) {
            conn.mutex.unlock();
            // Keep sendBatchMulti's prefix-count contract: the worker will
            // requeue this and all following requests for the next round.
            break;
        }

        const buf_idx = shm.shmAllocBufferWithWatermark(false) orelse {
            conn.mutex.unlock();
            if (count > 0) break;
            return error.WouldBlock;
        };

        const buf_offset = @as(usize, buf_idx) * @as(usize, shm.g_buffer_size);
        const slice = buffers[buf_offset .. buf_offset + shm.g_buffer_size];
        const write_len = @min(slice.len, req.buf.len);
        @memcpy(slice[0..write_len], req.buf[0..write_len]);

        descs[count] = ShmDescriptor{
            .conn_id = req.conn_id,
            .buf_index = buf_idx,
            .offset = 0,
            .len = @intCast(write_len),
            .flags = 0,
        };

        const tx_efd = conn.tx_eventfd;
        conn.mutex.unlock();

        if (tx_efd >= 0) {
            var found = false;
            for (unique_fds[0..fd_count]) |ufd| {
                if (ufd == tx_efd) {
                    found = true;
                    break;
                }
            }
            if (!found and fd_count < unique_fds.len) {
                unique_fds[fd_count] = tx_efd;
                fd_count += 1;
            }
        }

        count += 1;
    }

    if (count == 0) return 0;

    // 真正批量推送：通过 txPushBatch 一次性预留槽位并原子写入
    const pushed = shm.txPushBatch(descs[0..count]);
    if (pushed > 0) {
        _ = stats.ipc_tx_push_ok.fetchAdd(pushed, .monotonic);
    }

    // 如果队列已满导致部分未能推送，释放未推入的 SHM 缓冲
    if (pushed < count) {
        for (descs[pushed..count]) |desc| {
            if (desc.buf_index != 0) {
                shm.shmReleaseBuffer(desc.buf_index);
            }
        }
        if (pushed == 0) return error.WouldBlock;
    }

    const val: u64 = 1;
    for (unique_fds[0..fd_count]) |ufd| {
        _ = std.os.linux.write(ufd, @ptrCast(&val), 8);
        _ = stats.ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
    }

    return pushed;
}

const UdpSocket = struct {
    handle: UdpHandle,
    local_port: u16,
    state: ConnState,
    rx_eventfd: i32,
    mutex: Mutex,

    pub fn create(handle: UdpHandle, port: u16) *UdpSocket {
        const sock = std.heap.c_allocator.create(UdpSocket) catch unreachable;
        sock.* = .{
            .handle = handle,
            .local_port = port,
            .state = .bound,
            .rx_eventfd = -1,
            .mutex = .{},
        };
        return sock;
    }
};

var udp_sockets = std.AutoHashMap(UdpHandle, *UdpSocket).init(std.heap.c_allocator);

pub fn udpOpen(local_port: u16) !UdpHandle {
    initRuntime();

    lockControlMutex("udpOpen");
    defer control_mutex.unlock();
    const req = BindPortReq{ .port = local_port };
    const resp = try issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_udp_port, req, null, null);

    if (resp.status != 0) return mapIpcError(resp.status);

    const sock = UdpSocket.create(resp.listener_id, local_port);
    {
        pending_rx_mutex.lock();
        defer pending_rx_mutex.unlock();
        try udp_sockets.put(resp.listener_id, sock);
    }

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.listener_id,
        .state = .bound,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    try putConn(resp.listener_id, conn);

    return resp.listener_id;
}

pub fn udpClose(handle: UdpHandle) !void {
    pending_rx_mutex.lock();
    const sock = udp_sockets.fetchRemove(handle) orelse {
        pending_rx_mutex.unlock();
        return;
    };
    pending_rx_mutex.unlock();

    sock.mutex.lock();
    defer sock.mutex.unlock();

    if (sock.rx_eventfd >= 0) {
        _ = std.os.linux.close(sock.rx_eventfd);
    }

    try close(handle);

    _ = removeConn(handle);

    std.heap.c_allocator.destroy(sock);
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    if (sock.state != .bound) return error.ConnectionClosed;

    const encoded_conn_id: u64 = @as(u64, dst_ip) << 32 | @as(u64, dst_port) << 16 | (handle & 0xFFFF);

    const buf_ptr_idx = shm.shmAllocBufferWithWatermark(false) orelse return error.WouldBlock;
    const slice = if (shm.g_buffers) |buffers| buffers[buf_ptr_idx * shm.g_buffer_size .. buf_ptr_idx * shm.g_buffer_size + shm.g_buffer_size] else return error.WouldBlock;
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = encoded_conn_id,
        .buf_index = buf_ptr_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    if (!shm.txPush(desc)) {
        shm.shmReleaseBuffer(buf_ptr_idx);
        return error.WouldBlock;
    }

    return write_len;
}

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var desc: ShmDescriptor = undefined;
    if (shm.poolRxPop(&desc)) {
        const read_len = @min(out.len, desc.len);
        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + desc.len] else return error.WouldBlock;
        @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);
        shm.shmReleaseBuffer(desc.buf_index);
        return .{ .n = read_len, .conn_id = handle };
    }

    return error.WouldBlock;
}

pub fn recvZc(handle: UdpHandle) !ZcBuffer {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var desc: ShmDescriptor = undefined;
    if (shm.poolRxPop(&desc)) {
        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + desc.len] else return error.WouldBlock;
        return ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }

    return error.WouldBlock;
}

fn drainRxRing() usize {
    if (@as(InitState, @enumFromInt(init_state.load(.acquire))) != .ready) return 0;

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
                enqueueLocalEvent(eventQueueProjection(desc.conn_id), .{
                    .typ = event_type,
                    .conn_id = desc.conn_id,
                    .listener_id = null,
                    .data = null,
                    .data_len = 0,
                }) catch {};
                continue;
            }

            const conn_opt = getConn(desc.conn_id);

            if (conn_opt) |conn| {
                conn.mutex.lock();

                var event_type: EventType = .recv_ready;
                var is_close_event = false;
                if (desc.len == 0) {
                    if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                        event_type = .closed;
                        conn.state = .closing;
                        is_close_event = true;
                    } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                        event_type = .reset;
                        conn.state = .closed;
                        is_close_event = true;
                    } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                        event_type = .err;
                        conn.state = .closed;
                        is_close_event = true;
                    }
                }

                if (!is_close_event) {
                    conn.rx_descs.ensureTotalCapacity(std.heap.c_allocator, conn.rx_descs.items.len + 1) catch {};
                    conn.rx_descs.appendAssumeCapacity(desc);
                }
                // P0-PERF: 持有 conn.mutex 时直接捕获 owner_worker_id，投递事件前
                // 不再二次 getConn(eventQueueProjection) —— 消除每包第二次 shard
                // mutex + conn.mutex 锁获取（8 worker 共享 RX ring 时的高频竞争点）。
                // 与 eventQueueProjection 在 conn 存在时等价（都返回 conn.owner_worker_id）。
                const owner_worker = conn.owner_worker_id;
                conn.mutex.unlock();

                enqueueLocalEvent(owner_worker, .{
                    .typ = event_type,
                    .conn_id = desc.conn_id,
                    .listener_id = null,
                    .data = null,
                    .data_len = 0,
                }) catch {};
            } else {
                appendPendingRx(desc.conn_id, desc);
            }
        }
    }
    return count;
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
                connEpollDelOwner(old_worker, conn.rx_eventfd);
                connEpollAddOwner(worker_id, conn.rx_eventfd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch {
                    // 迁移失败：保留原 epoll 注册，owner 仍用旧值避免 DEL 落空。
                    conn.owner_worker_id = old_worker;
                    return;
                };
            }
            conn.owner_worker_id = worker_id;
        }
    }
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
        return @intCast(mixed % @as(u64, @intCast(@max(g_worker_count, 1))));
    }
    return zabi.Handle.decodeShard(handle) % @as(u16, @intCast(@max(g_worker_count, 1)));
}

fn isIpcOwned(handle: u64) bool {
    if (getConn(handle)) |conn| {
        return conn.ipc_owned;
    }
    return false;
}

fn resolveHost(host: []const u8) !u32 {
    const addr = try std.Io.net.Ip4Address.parse(host, 0);
    return std.mem.readInt(u32, &addr.bytes, .big);
}

fn mapIpcError(status: i32) anyerror {
    const err: Error = @enumFromInt(status);
    return switch (err) {
        .SUCCESS => unreachable,
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .NO_MEMORY => error.OutOfMemory,
        .INVALID => error.InvalidArgument,
        .NOT_SUPPORTED => error.NotSupported,
        .BACKEND_UNAVAILABLE => error.BackendUnavailable,
        .UNKNOWN => error.Unknown,
    };
}
