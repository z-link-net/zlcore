const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const udp = @import("udp.zig");
const worker_epoll = @import("worker_epoll.zig");
const event_queue = @import("event_queue.zig");
const pending_rx = @import("pending_rx.zig");
const close_queue = @import("close_queue.zig");
const socket_traits = @import("../../traits/socket.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const swallowed = @import("../../utils/swallowed.zig");
const builtin = @import("builtin");

const LocalMapping = []align(std.heap.page_size_min) u8;
var registered_pool_memory: ?LocalMapping = null;
var umem_memory: [shm.MAX_AF_XDP_QUEUES]?LocalMapping = @splat(null);

var g_atfork_registered: std.atomic.Value(bool) = .init(false);

fn atforkPrepare() callconv(.c) void {
    runtime.lockControlMutex("atforkPrepare");
}

fn atforkParent() callconv(.c) void {
    runtime.default_runtime.control_mutex.unlock();
}

fn atforkChild() callconv(.c) void {
    runtime.default_runtime.control_mutex.unlock();
    shm.clearUmemMaps();
    registered_pool_memory = null;
    umem_memory = @splat(null);
}

pub fn ensureAtForkRegistered() !void {
    if (builtin.link_libc) {
        if (g_atfork_registered.cmpxchgStrong(false, true, .acq_rel, .acquire) != null) return;
        const rc = std.c.pthread_atfork(atforkPrepare, atforkParent, atforkChild);
        if (rc != 0) {
            g_atfork_registered.store(false, .release);
            return error.AtForkRegistrationFailed;
        }
    }
}

// Task 7.2: connect / resolveHost / mapIpcError moved to ipc_client_conn.zig
const __ipc_client_conn = @import("ipc_client_conn.zig");
const __ipc_client_accept = @import("ipc_client_accept.zig");

const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;

/// 应用侧 IPC UDS 路径：与 zlstackd 的 ZLSTACK_IPC_PATH 保持一致，
/// 默认沿用历史约定 /var/run/zlstack.sock。
fn ipcSocketPath() []const u8 {
    // 空串视为未设置，回退历史默认路径：避免 getenv 返回 "" 时拼出空 socket 路径直接连接失败。
    if (std.c.getenv("ZLSTACK_IPC_PATH")) |ptr| {
        const span = std.mem.span(ptr);
        if (span.len != 0) return span;
    }
    return "/var/run/zlstack.sock";
}
const ShmDescriptor = zabi.ipc.ShmDescriptor;

const IpcMsgType = zabi.ipc.IpcMsgType;
const RegisterAppReq = zabi.ipc.RegisterAppReq;
pub const RegisterAppResp = zabi.ipc.RegisterAppResp;
const BindPortReq = zabi.ipc.BindPortReq;
const BindPortResp = zabi.ipc.BindPortResp;
const ConnectReq = zabi.ipc.ConnectReq;
const ConnectResp = zabi.ipc.ConnectResp;
const AcceptConnReq = zabi.ipc.AcceptConnReq;
const AcceptConnResp = zabi.ipc.AcceptConnResp;
const AcceptBatchReq = zabi.ipc.AcceptBatchReq;
const AcceptBatchResp = zabi.ipc.AcceptBatchResp;

/// 单条在途 IPC 命令。跨线程可见性规则：
/// - `expected_type` 在占用槽位前写入，发布后只读；
/// - `response` 只由持有槽位的线程读取，发布/取走通过 `has_response` 的
///   release/acquire 同步，消除"先写字段、后置标志"的可见性裂缝。
pub const PendingCommand = struct {
    expected_type: IpcMsgType,
    response: ipc.IpcRecord = undefined,
    has_response: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    /// 由 pump 线程写入：先落 response 再 release-store 标志。
    fn setResponse(self: *PendingCommand, record: ipc.IpcRecord) void {
        self.response = record;
        self.has_response.store(true, .release);
    }

    fn hasResponse(self: *const PendingCommand) bool {
        return self.has_response.load(.acquire);
    }

    /// 取走响应并复位标志；未发布时返回 null。
    pub fn takeResponse(self: *PendingCommand) ?ipc.IpcRecord {
        if (!self.has_response.load(.acquire)) return null;
        const record = self.response;
        self.response = undefined;
        self.has_response.store(false, .release);
        return record;
    }

    /// 丢弃残留响应并关闭随附 fd，防止错误路径 fd 泄漏。
    pub fn discardResponse(self: *PendingCommand) void {
        if (self.has_response.load(.acquire)) {
            var record = self.response;
            self.response = undefined;
            self.has_response.store(false, .release);
            record.closeFds();
        }
    }
};

/// P3-15: 全局唯一在途命令槽位（0 = 空闲）。
///
/// 设计约束：同一时间只允许一条 IPC 请求-响应在途。
/// 原因：
///   1. UDS SEQPACKET 是无序的——多 worker 并发发送不同 msg_type 的请求，
///      daemon 侧的响应可能与请求交叉到达，导致响应被路由到错误的栈帧。
///   2. 用原子槽替代 `?*PendingCommand` 普通全局变量：原实现的"判空 → 赋值"
///      是两个独立读写，多 worker 可同时通过判空后互相覆盖（TOCTOU）。
///   3. cmpxchg 把"占用"变成单次原子操作，保证同一时间只有一个 pending 指针。
///
/// 并发模型：多 worker 共享此槽位，通过 cmpxchg 竞争。未被占用的 worker
/// 在 `pumpIpc` 中 poll 响应。被占用的 worker 发送请求后等待响应或超时。
var in_flight_slot = std.atomic.Value(usize).init(0);

/// 无锁窥视：仅供 poll/pump 判断当前是否有在途命令，不要据此写 *pending。
pub inline fn peekInFlight() ?*PendingCommand {
    const raw = in_flight_slot.load(.acquire);
    if (raw == 0) return null;
    return @ptrFromInt(raw);
}

/// 占用在途槽位；已被占用返回 false，由调用方按 NotConnected/WouldBlock 处理。
pub fn claimInFlight(pending: *PendingCommand) bool {
    return in_flight_slot.cmpxchgStrong(0, @intFromPtr(pending), .acq_rel, .acquire) == null;
}

pub fn releaseInFlight() void {
    in_flight_slot.store(0, .release);
}

var test_pending_command: PendingCommand = undefined;
pub var dns_config_supported = std.atomic.Value(bool).init(false);
pub var udp_auto_supported = std.atomic.Value(bool).init(false);
pub var udp_ownership_prepare_supported = std.atomic.Value(bool).init(false);

fn registerAppOnFd(fd: i32, pid: i32, worker_count: u32, deadline_ms: ?u64) !RegisterAppResp {
    const req = RegisterAppReq{
        .pid = pid,
        .worker_count = worker_count,
        // Phase 8 / Task 12.5: 必须声明 ABI v2，否则 daemon 版本守卫强制
        // tx_zero_copy_mode=forced_off（arbiter active=false 恒 copy），
        // 零拷贝 TX 机制（lendTxMode 快照）永远不会被激活。
        // Task 5.1: 请求 131072 槽位的扩展控制环，支撑 100K+ 并发连接的生命周期
        // 事件（Accept/Close）。daemon 协商器会将 capacity 向上对齐到 2 的幂且
        // 不超过 131072；旧版 daemon（仅支持 v1）会忽略此字段并回退到 32768。
        .min_ring_capacity = 131072,
        .requested_abi_version = 2,
    };
    return issueIpcCommandWithDeadline(fd, RegisterAppResp, .register_app, req, &ipc.default_ipc.app_rx_eventfd, &ipc.default_ipc.app_tx_eventfd, deadline_ms);
}

pub fn closeIpcConnection() void {
    closeIpcConnectionWithCause(.lost);
}

pub fn closeIpcConnectionGracefully() void {
    closeIpcConnectionWithCause(.graceful);
}

pub const CloseCause = enum { lost, graceful };
var ipc_close_mutex = Mutex{};
// The primary descriptors can still be in a concurrent wait set on
// disconnect. The quiesced SDK teardown is their final owner.
var retired_primary_epoll: i32 = -1;
var retired_primary_queue: i32 = -1;

pub fn markIpcClosed(cause: CloseCause) bool {
    // Publish the terminal state before closing fds, so a poller awakened by
    // our own close cannot mistake it for a daemon disconnect. A prior real
    // disconnect keeps session_lost and its diagnostic counter.
    const next_state: runtime.InitState = if (cause == .graceful) .closed else .session_lost;
    const changed = runtime.default_runtime.init_state.cmpxchgStrong(
        @intFromEnum(runtime.InitState.ready),
        @intFromEnum(next_state),
        .acq_rel,
        .acquire,
    ) == null;
    if (changed and cause == .lost) {
        _ = stats.g_ipc_session_lost.fetchAdd(1, .monotonic);
    }
    return changed and cause == .lost;
}

fn closeIpcConnectionWithCause(cause: CloseCause) void {
    ipc_close_mutex.lock();
    defer ipc_close_mutex.unlock();
    if (markIpcClosed(cause)) {
        std.log.err("ZLCORE_SESSION_LOST: main UDS closed; control plane disabled until process restart", .{});
    }
    // P1-OPT: 关闭所有 UDS 连接。
    for (ipc.default_ipc.ipc_connections[0..ipc.default_ipc.ipc_connection_count]) |*c| {
        if (c.uds_fd >= 0) {
            ipc.epollDel(c.uds_fd);
            _ = std.os.linux.close(c.uds_fd);
        }
        c.uds_fd = -1;
        c.ipc_connected = false;
        if (c.backend_epoll_fd >= 0 and c.backend_epoll_fd != ipc.default_ipc.backend_epoll_fd) {
            _ = std.os.linux.close(c.backend_epoll_fd);
        }
        if (c.queue_eventfd >= 0 and c.queue_eventfd != ipc.default_ipc.queue_eventfd) {
            _ = std.os.linux.close(c.queue_eventfd);
        }
    }
    if (ipc.default_ipc.backend_epoll_fd >= 0) retired_primary_epoll = ipc.default_ipc.backend_epoll_fd;
    if (ipc.default_ipc.queue_eventfd >= 0) retired_primary_queue = ipc.default_ipc.queue_eventfd;
    ipc.default_ipc.uds_fd = -1;
    ipc.default_ipc.backend_epoll_fd = -1;
    ipc.default_ipc.queue_eventfd = -1;
    ipc.default_ipc.ipc_connected = false;
    ipc.default_ipc.ipc_connection_count = 0;
    // The command owner discards its pending response in its own defer.
    // Reaching into that thread's stack here would race with its completion.
    _ = shm.shmDrainLocalMagazine();
    if (shm.default_context.udp_ownership_mapping) |*mapping| {
        mapping.deinit();
        shm.default_context.udp_ownership_mapping = null;
        shm.default_context.udp_ownership_table = null;
    }
}

fn releaseWorkerEpolls() void {
    for (&worker_epoll.g_worker_states) |*ws| {
        if (ws.epoll_fd >= 0) _ = std.os.linux.close(ws.epoll_fd);
        if (ws.queue_eventfd >= 0) _ = std.os.linux.close(ws.queue_eventfd);
        ws.epoll_fd = -1;
        ws.queue_eventfd = -1;
        ws.event_queue.deinit(std.heap.c_allocator);
        ws.event_queue = .empty;
        ws.event_head = 0;
    }
}

/// Only the SDK calls this after every poll and other IPC caller is quiesced.
/// Live caller-owned loans keep the local mappings until process exit.
pub fn destroyQuiescedRuntime(release_mappings: bool) void {
    if (runtime.isReady()) _ = shm.shmDrainLocalMagazine();
    closeIpcConnectionGracefully();
    ipc_close_mutex.lock();
    defer ipc_close_mutex.unlock();

    conn.closeQuiescedSockets();
    udp.closeQuiescedSockets();
    releaseWorkerEpolls();
    const app_rx = ipc.default_ipc.app_rx_eventfd;
    const app_tx = ipc.default_ipc.app_tx_eventfd;
    if (app_rx >= 0) _ = std.os.linux.close(app_rx);
    if (app_tx >= 0 and app_tx != app_rx) _ = std.os.linux.close(app_tx);
    if (retired_primary_epoll >= 0) _ = std.os.linux.close(retired_primary_epoll);
    if (retired_primary_queue >= 0) _ = std.os.linux.close(retired_primary_queue);
    ipc.default_ipc.app_rx_eventfd = -1;
    ipc.default_ipc.app_tx_eventfd = -1;
    retired_primary_epoll = -1;
    retired_primary_queue = -1;

    if (!release_mappings) return;
    clearPoolPointers();
    for (&umem_memory) |*mapping| {
        if (mapping.*) |memory| std.posix.munmap(memory);
        mapping.* = null;
    }
    if (registered_pool_memory) |memory| std.posix.munmap(memory);
    registered_pool_memory = null;
}

fn clearPoolPointers() void {
    shm.default_context = .{};
}

fn rollbackPreReadyInit() void {
    // No worker may use these globals before runtime publishes .ready.
    releaseWorkerEpolls();

    for (ipc.default_ipc.ipc_connections[0..ipc.default_ipc.ipc_connection_count]) |*c| {
        if (c.uds_fd >= 0 and c.uds_fd != ipc.default_ipc.uds_fd) _ = std.os.linux.close(c.uds_fd);
        if (c.backend_epoll_fd >= 0 and c.backend_epoll_fd != ipc.default_ipc.backend_epoll_fd) _ = std.os.linux.close(c.backend_epoll_fd);
        if (c.queue_eventfd >= 0 and c.queue_eventfd != ipc.default_ipc.queue_eventfd) _ = std.os.linux.close(c.queue_eventfd);
        c.* = .{};
    }
    if (ipc.default_ipc.uds_fd >= 0) _ = std.os.linux.close(ipc.default_ipc.uds_fd);
    if (ipc.default_ipc.backend_epoll_fd >= 0) _ = std.os.linux.close(ipc.default_ipc.backend_epoll_fd);
    if (ipc.default_ipc.queue_eventfd >= 0) _ = std.os.linux.close(ipc.default_ipc.queue_eventfd);
    if (ipc.default_ipc.app_rx_eventfd >= 0) _ = std.os.linux.close(ipc.default_ipc.app_rx_eventfd);
    if (ipc.default_ipc.app_tx_eventfd >= 0 and ipc.default_ipc.app_tx_eventfd != ipc.default_ipc.app_rx_eventfd) _ = std.os.linux.close(ipc.default_ipc.app_tx_eventfd);

    ipc.default_ipc.uds_fd = -1;
    ipc.default_ipc.backend_epoll_fd = -1;
    ipc.default_ipc.queue_eventfd = -1;
    ipc.default_ipc.app_rx_eventfd = -1;
    ipc.default_ipc.app_tx_eventfd = -1;
    ipc.default_ipc.ipc_connected = false;
    ipc.default_ipc.ipc_connection_count = 0;
    ipc.default_ipc.ipc_connections = [_]ipc.IpcConnection{.{}} ** ipc.MAX_IPC_CONNECTIONS;
    if (peekInFlight()) |pending| pending.discardResponse();
}

pub const RegisteredPoolMapping = struct {
    memory: []align(std.heap.page_size_min) u8,
    regions: zabi.shm_pool.ShmPool.PoolRegionOffsets,
};

pub fn requireUdpOwnershipCapabilities(capabilities: u64) !void {
    const required = zabi.ipc.NEG_CAP_UDP_OWNERSHIP_PREPARE | zabi.ipc.NEG_CAP_UDP_OWNERSHIP_ACTIVATE;
    if ((capabilities & required) != required) return error.UnsupportedUdpOwnershipProtocol;
}

// 映射与校验完成前不发布全局指针；失败由本函数撤销映射和 fd，
// 上层 initRuntime 的回滚负责关闭 UDS，使 daemon 能撤销本次注册。
pub fn mapRegisteredPool(resp: RegisterAppResp) !RegisteredPoolMapping {
    const mapped_size = std.math.cast(usize, resp.pool_size) orelse return error.SizeMismatch;
    if (mapped_size < @sizeOf(shm.ShmPoolHeader)) return error.ShmTooSmall;
    const path_len = std.mem.indexOfScalar(u8, &resp.hugepage_path, 0) orelse return error.InvalidPoolPath;
    if (path_len == 0 or resp.hugepage_path[0] != '/') return error.InvalidPoolPath;
    var path_buf: [128:0]u8 = undefined;
    const path_z = try std.fmt.bufPrintZ(&path_buf, "{s}", .{resp.hugepage_path[0..path_len]});
    const fd_raw = std.os.linux.open(path_z.ptr, .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
    if (std.os.linux.errno(fd_raw) != .SUCCESS) return error.PoolOpenFailed;
    const fd: i32 = @intCast(fd_raw);
    defer _ = std.os.linux.close(fd);

    // 先检查 backing object，避免短文件 mmap 成功后在读头时触发 SIGBUS。
    var stat: std.os.linux.Statx = undefined;
    const stat_rc = std.os.linux.statx(fd, "", std.os.linux.AT.EMPTY_PATH, .{ .SIZE = true }, &stat);
    if (std.os.linux.errno(stat_rc) != .SUCCESS) return error.StatFailed;
    if (stat.size < mapped_size) return error.ShmTooSmall;
    const memory = try std.posix.mmap(null, mapped_size, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
    errdefer std.posix.munmap(memory);
    try std.posix.madvise(memory.ptr, memory.len, std.os.linux.MADV.DONTFORK);
    try ensureAtForkRegistered();
    const regions = try zabi.shm_pool.ShmPool.validateMappedPool(memory, resp.negotiated_ring_capacity, resp.negotiated_abi_version);
    if (resp.rx_ring_offset != regions.rx_ring or resp.tx_ring_offset != regions.tx_ring or
        resp.control_shm_offset != regions.control_shm or
        resp.control_shm_size != zabi.AppControlShm.calculateTotalSize(resp.negotiated_ring_capacity))
    {
        return error.InvalidPoolOffsets;
    }
    return .{ .memory = memory, .regions = regions };
}

pub fn initRuntime() !void {
    return initRuntimeWithRegistrationDeadline(null);
}

/// Bounds the initial registration response wait using CLOCK_MONOTONIC.
/// A timed-out registration is rolled back before another caller can retry.
pub fn initRuntimeWithRegistrationDeadline(deadline_ms: ?u64) !void {
    try ensureAtForkRegistered();
    var waited_for_initializer = false;
    while (true) {
        if (deadline_ms) |deadline| _ = try remainingIpcWaitMs(deadline, monotonicMillis());
        const raw_state = runtime.default_runtime.init_state.load(.acquire);
        switch (@as(runtime.InitState, @enumFromInt(raw_state))) {
            .ready => return,
            .session_lost => return error.IpcSessionLost,
            .closed => return error.IpcSessionClosed,
            .initing => {
                waited_for_initializer = true;
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
                continue;
            },
            .uninit, .failed => {
                if (waited_for_initializer and @as(runtime.InitState, @enumFromInt(raw_state)) == .failed) return error.InitializationFailed;
                if (runtime.default_runtime.init_state.cmpxchgStrong(raw_state, @intFromEnum(runtime.InitState.initing), .acq_rel, .acquire) == null) break;
            },
        }
    }
    errdefer {
        rollbackPreReadyInit();
        runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.failed), .release);
    }

    runtime.loadRuntimeConfig(std.heap.c_allocator);

    // Initialize the fixed array before any allocation so rollback may safely
    // deinitialize every entry, including entries not yet capacity-reserved.
    for (0..128) |i| {
        worker_epoll.g_worker_states[i] = .{
            .event_queue = .empty,
            .mutex = .{},
            .wait_mutex = .{},
        };
    }
    for (0..128) |i| {
        // 预分配事件队列容量，避免高并发 accept/recv_ready 突发下每次
        // append 触发 realloc；OOM由外层事务回滚并返回给调用方。
        worker_epoll.g_worker_states[i].event_queue = try std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 4096);
    }

    // 创建主 UDS 连接（用于 register_app + 控制面消息）。
    ipc.default_ipc.uds_fd = ipc.connectUnixSeqpacket(ipcSocketPath()) catch |err| {
        std.log.err("initRuntime: connect to zlstackd failed: {any}", .{err});
        return err;
    };
    ipc.createBackendPoller() catch |err| {
        std.log.err("initRuntime: backend epoll setup failed: {any}", .{err});
        return err;
    };
    ipc.default_ipc.ipc_connected = true;
    worker_epoll.ensureWorkerEpolls();

    // P1-OPT: 创建附加 UDS 连接（用于并行 accept_conn IPC）。
    // 每个连接被 zlstackd 分配到不同 UDS worker（按 fd 哈希），
    // 实现跨 worker 并行 IPC 消息处理。
    ipc.default_ipc.ipc_connections[0] = .{ .uds_fd = ipc.default_ipc.uds_fd, .ipc_connected = true, .backend_epoll_fd = ipc.default_ipc.backend_epoll_fd, .queue_eventfd = ipc.default_ipc.queue_eventfd };
    ipc.default_ipc.ipc_connection_count = 1;
    const extra_conns = @min(ipc.MAX_IPC_CONNECTIONS - 1, 3);
    for (1..extra_conns + 1) |i| {
        const extra_fd = ipc.connectUnixSeqpacket(ipcSocketPath()) catch |err| {
            std.log.warn("initRuntime: extra UDS connection {} failed: {any}, continuing with {} connections", .{ i, err, i });
            break;
        };
        ipc.default_ipc.ipc_connections[i] = .{ .uds_fd = extra_fd, .ipc_connected = true };
        ipc.createConnectionEpoll(&ipc.default_ipc.ipc_connections[i]) catch |err| {
            std.log.warn("initRuntime: extra connection {} epoll failed: {any}, continuing", .{ i, err });
            _ = std.os.linux.close(extra_fd);
            ipc.default_ipc.ipc_connections[i] = .{};
            break;
        };
        ipc.default_ipc.ipc_connection_count = i + 1;
        std.log.info("initRuntime: extra UDS connection {} created, fd={}", .{ i, extra_fd });
    }

    // Keep the control mutex limited to the synchronous register_app command.
    // SHM pool open/mmap and local ring-pointer setup below are process-local
    // work; holding the mutex across them blocks the main thread's
    // listenOnAllShards call during startup.
    const resp = blk: {
        runtime.lockControlMutex("initRuntime.register_app");
        defer runtime.default_runtime.control_mutex.unlock();
        break :blk registerAppOnFd(ipc.default_ipc.uds_fd, std.os.linux.getpid(), @intCast(runtime.default_runtime.worker_count), deadline_ms) catch |err| {
            std.log.err("initRuntime: register app failed: {any}", .{err});
            return err;
        };
    };

    if (resp.status != 0) {
        std.log.err("initRuntime: register app failed, status: {d}", .{resp.status});
        return error.RegisterAppFailed;
    }

    // All components use the ownership protocol. Refuse an incomplete
    // negotiation before mapping or publishing any shared pool pointers.
    try requireUdpOwnershipCapabilities(resp.negotiated_capabilities);

    worker_epoll.registerAppRxEventfdInWorkerEpolls();

    const mapped = try mapRegisteredPool(resp);
    errdefer {
        clearPoolPointers();
        std.posix.munmap(mapped.memory);
    }
    const reg = mapped.regions;
    const header: *shm.ShmPoolHeader = @ptrCast(@alignCast(mapped.memory.ptr));
    const base_addr = @intFromPtr(mapped.memory.ptr);
    const buffer_count = header.buffer_count;
    const max_lend_entries = reg.max_lend_entries;

    // 此后的指针发布不可失败；校验错误不会留下指向已撤销映射的全局状态。
    shm.default_context.pool_header = header;

    shm.default_context.rx_ring = @as([*]shm.ShmSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.rx_ring)))));
    shm.default_context.tx_ring = @as([*]shm.ShmSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.tx_ring)))));
    shm.default_context.ref_counts = @as([*]std.atomic.Value(u32), @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.ref_counts)))));
    shm.default_context.free_stack = @as([*]u32, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.free_stack)))));
    shm.default_context.lend_stack = @as([*]u64, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.lend_stack)))))[0..max_lend_entries];
    shm.default_context.accept_ring = @as([*]shm.ShmAcceptSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.accept_ring)))));
    shm.default_context.close_ring = @as([*]shm.ShmCloseSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.close_ring)))));
    shm.default_context.udp_rx_ring = @as([*]zabi.shm_pool.ShmUdpDesc, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.udp_rx_ring)))));
    shm.default_context.buffers = @as([*]u8, @ptrFromInt(base_addr + reg.buffers));
    shm.default_context.buffer_count = buffer_count;
    shm.default_context.buffer_size = header.buffer_size;
    shm.default_context.control_shm = @ptrCast(@alignCast(mapped.memory[reg.control_shm..].ptr));

    dns_config_supported.store(resp.negotiated_capabilities & zabi.ipc.NEG_CAP_DNS_CONFIG != 0, .release);
    udp_auto_supported.store(resp.negotiated_capabilities & zabi.ipc.NEG_CAP_UDP_AUTO != 0, .release);
    const ownership_caps = zabi.ipc.NEG_CAP_UDP_OWNERSHIP_PREPARE | zabi.ipc.NEG_CAP_UDP_OWNERSHIP_ACTIVATE;
    const ownership_supported = (resp.negotiated_capabilities & ownership_caps) == ownership_caps;
    udp_ownership_prepare_supported.store(ownership_supported, .release);

    if (ownership_supported) {
        const mapping = prepareUdpOwnershipInternal() catch |err| {
            std.log.warn("prepareUdpOwnership failed during init: {any}", .{err});
            rollbackPreReadyInit();
            return err;
        };
        shm.default_context.udp_ownership_mapping = mapping;
        shm.default_context.udp_ownership_table = mapping.table;
        activateUdpOwnershipInternal(mapping.table.header.pool_incarnation) catch |err| {
            std.log.warn("activateUdpOwnership failed during init: {any}", .{err});
            if (shm.default_context.udp_ownership_mapping) |*m| m.deinit();
            shm.default_context.udp_ownership_mapping = null;
            shm.default_context.udp_ownership_table = null;
            rollbackPreReadyInit();
            return err;
        };
    }
    registered_pool_memory = mapped.memory;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    // Task 5.1: 记录协商后的控制环 ABI 信息，便于运维诊断容量是否匹配预期
    if (shm.default_context.control_shm != null) {
        std.log.info("SDK client initialized: pool_size={} MB, buffers={d}, control_ring abi=v{} cap={} caps=0x{x}", .{ resp.pool_size / (1024 * 1024), buffer_count, resp.negotiated_abi_version, resp.negotiated_ring_capacity, resp.negotiated_capabilities });
    } else {
        std.log.info("SDK client initialized: pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), buffer_count });
    }
}

/// 检查 fd 是否属于任一 UDS 连接。
pub fn isUdsFd(fd: i32) bool {
    if (fd == ipc.default_ipc.uds_fd) return true;
    for (ipc.default_ipc.ipc_connections[0..ipc.default_ipc.ipc_connection_count]) |c| {
        if (c.uds_fd == fd) return true;
    }
    return false;
}

/// pumpIpc: drain MAIN UDS connection (connection 0), dispatching async events and routing
/// sync responses to the global in-flight command slot (used by non-accept IPC).
pub fn pumpIpc() !bool {
    if (!ipc.default_ipc.ipc_connected or ipc.default_ipc.uds_fd < 0) return error.NotConnected;
    var read_any = false;
    const fd = ipc.default_ipc.uds_fd;
    while (try ipc.recvIpcRecordNonBlocking(fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            // 单条 async_event 入队失败不得中断整个 pumpIpc 批处理：否则该
            // UDS 连接上后续所有 async_event（accept_ready/recv_ready）都被
            // 丢弃，高并发建连时 accept_ready 事件链断裂（App 卡死）。
            event_queue.queueAsyncEvent(&record) catch {
                record.closeFds();
            };
            continue;
        }
        // 每条记录都重新窥视槽位：本轮 pump 期间槽位可能被占用或释放。
        const maybe_pending = peekInFlight();
        if (record.header.msg_type == .close_conn or record.header.msg_type == .close_conn_batch) {
            if (maybe_pending == null or (maybe_pending.?.expected_type != .close_conn and maybe_pending.?.expected_type != .close_conn_batch)) {
                record.closeFds();
                continue;
            }
        }
        const pending = maybe_pending orelse {
            std.log.warn("pumpIpc: in-flight slot is empty, discarding msg_type={any}", .{record.header.msg_type});
            record.closeFds();
            continue;
        };
        if (record.header.msg_type != pending.expected_type or pending.hasResponse()) {
            std.log.warn("pumpIpc: discarding stale/mismatched msg: got={any} expected={any}", .{ record.header.msg_type, pending.expected_type });
            record.closeFds();
            continue;
        }
        pending.setResponse(record);
    }
    return read_any;
}

/// P0-PERF: pumpIpcOnConn — drain a SINGLE connection's fd, dispatching
/// only to that connection's own pending command.
/// Used by the parallel accept path to avoid cross-connection response routing.
fn pumpIpcOnConn(c: *ipc.IpcConnection, pending: *PendingCommand) !bool {
    const fd = c.uds_fd;
    if (fd < 0) return error.NotConnected;
    var read_any = false;
    while (try ipc.recvIpcRecordNonBlocking(fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            // Async events received on accept connections are enqueued globally.
            event_queue.queueAsyncEvent(&record) catch {
                record.closeFds();
            };
            continue;
        }
        if (record.header.msg_type == .close_conn or record.header.msg_type == .close_conn_batch) {
            if (pending.expected_type != .close_conn and pending.expected_type != .close_conn_batch) {
                record.closeFds();
                continue;
            }
        }
        if (record.header.msg_type != pending.expected_type or pending.hasResponse()) {
            std.log.warn("pumpIpcOnConn: discarding stale/mismatched msg: got={any} expected={any}", .{ record.header.msg_type, pending.expected_type });
            record.closeFds();
            continue;
        }
        pending.setResponse(record);
    }
    return read_any;
}

pub fn waitForIpcResponse(pending: *PendingCommand) !void {
    return waitForIpcResponseWithDeadline(pending, null);
}

fn monotonicMillis() u64 {
    return @intCast(runtime.monotonicNowMs());
}

fn remainingIpcWaitMs(deadline_ms: u64, now_ms: u64) !usize {
    if (deadline_ms <= now_ms) return error.IpcTimeout;
    return @intCast(@min(deadline_ms - now_ms, 30000));
}

fn waitForIpcResponseWithDeadline(pending: *PendingCommand, deadline_ms: ?u64) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    while (!pending.hasResponse()) {
        // Debug builds can spend several seconds creating listeners across all
        // AF_XDP shards. Keep the control socket alive long enough for the
        // synchronous response instead of timing out and closing the UDS.
        const wait_ms = if (deadline_ms) |deadline| try remainingIpcWaitMs(deadline, monotonicMillis()) else 30000;
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(ipc.default_ipc.backend_epoll_fd), @intFromPtr(&events), events.len, wait_ms);
        const err = std.os.linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.IpcWaitFailed;
        if (rc == 0) return error.IpcTimeout;
        _ = try pumpIpc();
    }
}

/// P0-PERF: waitForIpcResponseOnConn — wait on a specific connection's dedicated
/// epoll fd. This avoids contention on the shared backend_epoll_fd and lets
/// multiple accept() calls proceed concurrently, each waiting on its own fd.
pub fn waitForIpcResponseOnConn(c: *ipc.IpcConnection, pending: *PendingCommand) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    const epoll_fd = c.backend_epoll_fd;
    if (epoll_fd < 0) {
        // Fallback: connection has no dedicated epoll, spin on recv.
        return waitForIpcResponse(pending);
    }
    while (!pending.hasResponse()) {
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(epoll_fd), @intFromPtr(&events), events.len, 30000);
        const err = std.os.linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.IpcWaitFailed;
        if (rc == 0) return error.IpcTimeout;
        _ = try pumpIpcOnConn(c, pending);
    }
}

// The record owns its descriptors until both requested outputs are populated.
// On error, the caller's closeFds defer retains responsibility for every fd.
pub fn decodeCommandResponse(comptime Resp: type, msg_type: IpcMsgType, record: *ipc.IpcRecord, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    if (rx_fd_out) |out| out.* = -1;
    if (tx_fd_out) |out| out.* = -1;
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    if (msg_type == .register_app) {
        if (comptime Resp != RegisterAppResp) return error.InvalidResponse;
        // Legacy registration may legitimately use per-connection eventfds.
        if (response.status == 0) {
            if (record.fd_count != 0 and record.fd_count != 2) return error.InvalidResponse;
        } else if (record.fd_count != 0) return error.InvalidResponse;
    }
    if (record.fd_count != 0) {
        if (record.fd_count != 2) return error.InvalidResponse;
        const rx = rx_fd_out orelse return error.InvalidResponse;
        const tx = tx_fd_out orelse return error.InvalidResponse;
        if (rx == tx or record.fds[0] < 0 or record.fds[1] < 0 or record.fds[0] == record.fds[1]) return error.InvalidResponse;
        rx.* = record.fds[0];
        tx.* = record.fds[1];
        record.fd_count = 0;
    }
    return response.*;
}

/// P0-PERF: issueIpcCommandOnConn — issue an IPC command on a SPECIFIC connection
/// using that connection's per-connection mutex.
/// This allows concurrent accept() calls on different UDS connections.
pub fn issueIpcCommandOnConn(
    c: *ipc.IpcConnection,
    comptime Resp: type,
    msg_type: IpcMsgType,
    req: anytype,
    rx_fd_out: ?*i32,
    tx_fd_out: ?*i32,
) !Resp {
    if (!ipc.default_ipc.ipc_connected or c.uds_fd < 0) return error.NotConnected;
    if (c.backend_epoll_fd < 0 or c.uds_fd == ipc.default_ipc.uds_fd) {
        return issueIpcCommand(c.uds_fd, Resp, msg_type, req, rx_fd_out, tx_fd_out);
    }
    c.mutex.lock();
    defer c.mutex.unlock();

    var pending = PendingCommand{ .expected_type = msg_type };
    ipc.sendIpcRecord(c.uds_fd, msg_type, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueIpcCommandOnConn: UDS send failed err={any}; invalidating accept connection", .{err});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            __ipc_client_accept.invalidateAcceptConnection(c);
        }
        return err;
    };
    waitForIpcResponseOnConn(c, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueIpcCommandOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            __ipc_client_accept.invalidateAcceptConnection(c);
        }
        return err;
    };
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    return decodeCommandResponse(Resp, msg_type, &record, rx_fd_out, tx_fd_out);
}

// accept / acceptBatch 相关逻辑已拆分至 ipc_client_accept.zig

pub fn issueIpcCommand(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    return issueIpcCommandWithDeadline(fd, Resp, msg_type, req, rx_fd_out, tx_fd_out, null);
}

fn issueIpcCommandWithDeadline(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32, deadline_ms: ?u64) !Resp {
    if (!ipc.default_ipc.ipc_connected or !isUdsFd(fd)) return error.NotConnected;
    if (deadline_ms) |deadline| _ = try remainingIpcWaitMs(deadline, monotonicMillis());
    var pending = PendingCommand{ .expected_type = msg_type };
    // P0-fix: 槽位被占用是"控制面繁忙"，不是"未连接"；错误类型混淆会让
    // 上层把瞬态竞争当断连处理。
    if (!claimInFlight(&pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlight();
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
            std.log.err("issueIpcCommand: UDS send failed err={any}; closing session (daemon likely restarted)", .{err});
            closeIpcConnection();
        }
        return err;
    };
    waitForIpcResponseWithDeadline(&pending, deadline_ms) catch |err| {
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
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    return decodeCommandResponse(Resp, msg_type, &record, rx_fd_out, tx_fd_out);
}

test "ipc_client: registration waits within the remaining deadline" {
    try std.testing.expectError(error.IpcTimeout, remainingIpcWaitMs(100, 100));
    try std.testing.expectEqual(@as(usize, 1), try remainingIpcWaitMs(100, 99));
    try std.testing.expectEqual(@as(usize, 30000), try remainingIpcWaitMs(60000, 100));
}

pub fn testPrepareIpcPump(fd: i32, expected_type: IpcMsgType) void {
    worker_epoll.initTestWorkers();
    ipc.default_ipc.uds_fd = fd;
    ipc.default_ipc.ipc_connected = true;
    ipc.default_ipc.queue_eventfd = -1;
    test_pending_command = .{ .expected_type = expected_type };
    releaseInFlight();
    _ = claimInFlight(&test_pending_command);
}

pub fn testPumpIpc() !void {
    _ = try pumpIpc();
}

pub fn testTakeResponse(comptime Resp: type) !Resp {
    var record = test_pending_command.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    return response.*;
}

pub fn testFinishIpcPump() void {
    test_pending_command.discardResponse();
    releaseInFlight();
    ipc.default_ipc.uds_fd = -1;
    ipc.default_ipc.ipc_connected = false;
}

/// P0-TASK15: 请求 daemon 共享 UMEM memfd，mmap 后供直接 UMEM 借出零拷贝 TX。
/// 幂等：已映射则直接返回。失败（UMEM 未就绪/借出池禁用/无 memfd）返回错误，
/// sendLent 据此回退拷贝路径。必须在数据面就绪（bind 完成）后调用。
pub fn enableZeroCopyTx() !void {
    if (shm.hasUmemMapped()) return;
    if (!ipc.default_ipc.ipc_connected or ipc.default_ipc.uds_fd < 0) return error.NotConnected;

    runtime.lockControlMutex("enableZeroCopyTx");
    defer runtime.default_runtime.control_mutex.unlock();

    return enableZeroCopyTxLocked();
}

/// Phase 8 / Task 12.5: Throttled enablement for the send hot path. A failed
/// enablement (UMEM not yet lazily allocated right after restart) used to be
/// retried on EVERY send — each retry a full UDS round trip. With the daemon
/// handler now failing fast (10ms probe), a 100ms failure cooldown turns the
/// post-restart window into at most ~10 probes/second while send() keeps
/// serving through the copy path; activation latency stays in the same order.
var last_zc_enable_fail_ms = std.atomic.Value(i64).init(0);

/// Returns true when UMEM is mapped (or a fresh enable attempt succeeded);
/// false means "stay on the copy path for now" (cooldown or fresh failure).
pub fn enableZeroCopyTxThrottled() bool {
    if (shm.hasUmemMapped()) return true;
    const now = runtime.monotonicNowMs();
    const last = last_zc_enable_fail_ms.load(.acquire);
    if (last != 0 and now - last < 100) return false;
    enableZeroCopyTx() catch {
        last_zc_enable_fail_ms.store(now, .release);
        return false;
    };
    return true;
}

pub fn enableZeroCopyTxLocked() !void {
    if (shm.hasUmemMapped()) return;
    if (!ipc.default_ipc.ipc_connected or ipc.default_ipc.uds_fd < 0) return error.NotConnected;
    const header = shm.default_context.pool_header orelse return error.BackendUnavailable;
    const queue_count: u32 = if (header.lend_queue_count > 0)
        @min(header.lend_queue_count, zabi.shm_pool.MAX_AF_XDP_QUEUES)
    else
        1;

    var q: u32 = 0;
    while (q < queue_count) : (q += 1) {
        const msg_type = zabi.ipc.IpcMsgType.share_umem;
        const req = zabi.ipc.ShareUmemReq{ .queue_id = q };
        var pending = PendingCommand{ .expected_type = msg_type };
        if (!claimInFlight(&pending)) return error.WouldBlock;
        defer {
            pending.discardResponse();
            releaseInFlight();
        }
        try ipc.sendIpcRecord(ipc.default_ipc.uds_fd, msg_type, std.mem.asBytes(&req));
        try waitForIpcResponse(&pending);
        var record = pending.takeResponse() orelse return error.MissingResponse;
        defer record.closeFds();

        if (record.payload_len != @sizeOf(zabi.ipc.ShareUmemResp)) return error.InvalidResponse;
        const resp: *align(1) const zabi.ipc.ShareUmemResp = @ptrCast(record.payload[0..@sizeOf(zabi.ipc.ShareUmemResp)].ptr);
        if (resp.status != @intFromEnum(zabi.Error.SUCCESS)) return error.BackendUnavailable;
        if (record.fd_count != 1) return error.BackendUnavailable;
        const umem_fd = record.fds[0];
        record.fd_count = 0;

        const mmap_ptr = std.posix.mmap(
            null,
            @intCast(resp.umem_size),
            .{ .READ = true, .WRITE = true },
            .{ .TYPE = .SHARED },
            umem_fd,
            0,
        ) catch |err| {
            _ = std.os.linux.close(umem_fd);
            return err;
        };
        _ = std.os.linux.close(umem_fd);
        errdefer std.posix.munmap(mmap_ptr);
        try std.posix.madvise(mmap_ptr.ptr, mmap_ptr.len, std.os.linux.MADV.DONTFORK);
        try ensureAtForkRegistered();

        umem_memory[q] = mmap_ptr;
        shm.default_context.umem_maps[q] = @ptrCast(mmap_ptr.ptr);
        if (q == 0) {
            shm.default_context.umem_map = @ptrCast(mmap_ptr.ptr);
            shm.default_context.umem_chunk_size = resp.umem_chunk_size;
            shm.default_context.lend_chunk_base = header.lend_chunk_base;
            shm.default_context.lend_chunk_count = header.lend_chunk_count;
        }
        std.log.info("enableZeroCopyTx: queue {} UMEM mapped size={} chunk_size={}", .{
            q, resp.umem_size, resp.umem_chunk_size,
        });
    }
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    runtime.lockControlMutex("registerWorker");
    defer runtime.default_runtime.control_mutex.unlock();

    const req = zabi.ipc.RegisterWorkerReq{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    };
    const resp = try issueIpcCommand(ipc.default_ipc.uds_fd, zabi.ipc.RegisterWorkerResp, .register_worker, req, null, null);

    if (resp.status != 0) {
        // P0-fix: 原实现失败时返回 0——0 恰是合法 queue_id，调用方无法识别，
        // worker 会带着错误队列 id 上线。改为 fail-closed 透传 daemon 错误。
        std.log.err("registerWorker: daemon rejected registration, status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }
    _ = runtime.default_runtime.registered_worker_count.fetchAdd(1, .release);
    runtime.default_runtime.worker_count = @max(runtime.default_runtime.worker_count, @as(usize, @intCast(config.worker_id)) + 1);
    return resp.queue_id;
}

/// The zlwebserver main thread calls this before binding its listener.  The
/// worker thread must finish its first daemon-side queue registration first;
/// otherwise listenOnAllShards competes with register_worker for the process
/// control mutex during startup.
pub fn waitForWorkerCount(n: usize) void {
    _ = waitForWorkerCountTimeout(n, 10_000);
}

/// P0-fix: 有界等待。worker 注册失败时计数永不到达 n，原实现永久 yield 自旋。
/// 返回 true 表示达标；false 表示超时（已打 err 日志，调用方可决定是否继续启动）。
pub fn waitForWorkerCountTimeout(n: usize, timeout_ms: u64) bool {
    const deadline = runtime.monotonicNowMs() + @as(i64, @intCast(timeout_ms));
    while (runtime.default_runtime.registered_worker_count.load(.acquire) < n) {
        if (runtime.monotonicNowMs() > deadline) {
            std.log.err("waitForWorkerCount: timed out after {d}ms waiting for {d} workers (registered={d})", .{
                timeout_ms, n, runtime.default_runtime.registered_worker_count.load(.acquire),
            });
            return false;
        }
        std.Thread.yield() catch {
            swallowed.note(.thread_yield);
        };
    }
    return true;
}

/// worker 本地侧注销。zlstack-abi 尚无 worker_unregister 消息（daemon 侧队列
/// 随 app 会话终止回收，落实真正的注销协议需要 abi + daemon 跨仓协同）。
/// 本函数完成本地可控部分：饱和递减注册计数（恢复与 registerWorker 的对称，
/// 使 waitForWorkerCount 语义正确）、回收本线程 SHM Magazine、留观测计数。
pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
    _ = stats.g_worker_unregister_calls.fetchAdd(1, .monotonic);
    while (true) {
        const cur = runtime.default_runtime.registered_worker_count.load(.acquire);
        if (cur == 0) break;
        if (runtime.default_runtime.registered_worker_count.cmpxchgStrong(cur, cur - 1, .acq_rel, .monotonic) != null) continue;
        break;
    }
    _ = shm.shmDrainLocalMagazine();
}

pub fn listen(port: u16) !u64 {
    try initRuntime();

    runtime.lockControlMutex("listen");
    defer runtime.default_runtime.control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(ipc.default_ipc.uds_fd, BindPortResp, .bind_port, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE listen: bind_port resp.status={d} listener_id={}", .{ resp.status, resp.listener_id });
        return mapIpcError(resp.status);
    }

    const c = std.heap.c_allocator.create(conn.Connection) catch |err| {
        // 本地分配失败时回滚 daemon 侧 listener，避免孤儿监听占用端口
        const rollback = zabi.ipc.CloseConnReq{ .conn_id = resp.listener_id };
        _ = issueIpcCommand(ipc.default_ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, rollback, null, null) catch {
            swallowed.note(.ipc_best_effort);
        };
        return err;
    };
    errdefer conn.releaseConn(c);
    c.* = .{
        .conn_id = resp.listener_id,
        .state = .listening,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = .empty,
        .mutex = .{},
        .ipc_owned = true,
    };
    conn.putConnCached(resp.listener_id, c) catch |err| {
        // putConnCached 失败（shard map OOM）同样回滚 daemon 侧 listener
        const rollback = zabi.ipc.CloseConnReq{ .conn_id = resp.listener_id };
        _ = issueIpcCommand(ipc.default_ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, rollback, null, null) catch {
            swallowed.note(.ipc_best_effort);
        };
        return err;
    };
    return resp.listener_id;
}

/// Finish the local half of a daemon-side listener bind. If local allocation
/// or cache publication fails, close the daemon listener while the caller
/// still owns control_mutex.
fn cacheBoundListener(listener_id: u64, ops: anytype) !u64 {
    const local = ops.allocate() catch |err| {
        ops.rollback(listener_id) catch |rollback_err| {
            std.log.err("listenOnAllShards: rollback listener {} after allocation error failed: {any}", .{ listener_id, rollback_err });
        };
        return err;
    };
    ops.initialize(local, listener_id);
    ops.cache(local) catch |err| {
        ops.release(local);
        ops.rollback(listener_id) catch |rollback_err| {
            std.log.err("listenOnAllShards: rollback listener {} after cache error failed: {any}", .{ listener_id, rollback_err });
        };
        return err;
    };
    return listener_id;
}

const BoundListenerCacheOps = struct {
    fn allocate(_: *const @This()) !*conn.Connection {
        const local = std.heap.c_allocator.create(conn.Connection) catch return error.OutOfMemory;
        local.* = .{
            .conn_id = 0,
            .state = .listening,
            .rx_eventfd = -1,
            .tx_eventfd = -1,
            .rx_descs = .empty,
            .mutex = .{},
            .ipc_owned = true,
        };
        return local;
    }

    fn initialize(_: *const @This(), local: *conn.Connection, listener_id: u64) void {
        local.conn_id = listener_id;
    }

    fn cache(_: *const @This(), local: *conn.Connection) !void {
        try conn.putConnCached(local.conn_id, local);
    }

    fn release(_: *const @This(), local: *conn.Connection) void {
        conn.releaseConn(local);
    }

    fn rollback(_: *const @This(), listener_id: u64) !void {
        const req = zabi.ipc.CloseConnReq{ .conn_id = listener_id };
        const resp = try issueIpcCommand(ipc.default_ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, req, null, null);
        if (resp.status != 0) return error.ListenerRollbackFailed;
    }
};

pub fn listenOnAllShards(port: u16) !u64 {
    std.log.debug("listenOnAllShards ENTRY: port={} uds_fd={}", .{ port, ipc.default_ipc.uds_fd });
    try initRuntime();

    runtime.lockControlMutex("listenOnAllShards");
    defer runtime.default_runtime.control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(ipc.default_ipc.uds_fd, BindPortResp, .bind_port_all, req, null, null);

    std.log.debug("listenOnAllShards RESP: port={} status={} listener_id={}", .{ port, resp.status, resp.listener_id });

    if (resp.status != 0) {
        std.log.err("ZLCORE listenOnAllShards: bind_port_all resp.status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    const listener_id = try cacheBoundListener(resp.listener_id, &BoundListenerCacheOps{});

    std.log.info("listenOnAllShards SUCCESS: port={} listener_id={}", .{ port, resp.listener_id });
    enableZeroCopyTxLocked() catch |err| {
        std.log.warn("listenOnAllShards: enableZeroCopyTx auto-init warning: {any}", .{err});
    };
    return listener_id;
}

pub fn handoffTakeover(old_pid: i32, port: u16) !u32 {
    try initRuntime();

    runtime.lockControlMutex("handoffTakeover");
    defer runtime.default_runtime.control_mutex.unlock();

    const my_pid = std.os.linux.getpid();
    const req = zabi.ipc.HandoffTakeoverReq{
        .old_pid = old_pid,
        .new_pid = @intCast(my_pid),
        .port = port,
    };
    const resp = try issueIpcCommand(ipc.default_ipc.uds_fd, zabi.ipc.HandoffTakeoverResp, .handoff_takeover, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE handoffTakeover failed: status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    std.log.info("ZLCORE handoffTakeover SUCCESS: old_pid={} new_pid={} port={} active_conns={}", .{
        old_pid, my_pid, port, resp.active_conn_count,
    });
    return resp.active_conn_count;
}

pub const accept = __ipc_client_accept.accept;
pub const acceptOn = __ipc_client_accept.acceptOn;
pub const hasPendingAccepts = __ipc_client_accept.hasPendingAccepts;
pub const peekPendingAcceptListenerId = __ipc_client_accept.peekPendingAcceptListenerId;
pub const acceptBatch = __ipc_client_accept.acceptBatch;
pub const acceptBatchLocal = __ipc_client_accept.acceptBatchLocal;

// Task 7.2: connect / resolveHost / mapIpcError moved to ipc_client_conn.zig
pub const connect = __ipc_client_conn.connect;
pub const connectIp = __ipc_client_conn.connectIp;
pub const mapIpcError = __ipc_client_conn.mapIpcError;

pub fn testCacheBoundListener(listener_id: u64, ops: anytype) !u64 {
    return cacheBoundListener(listener_id, ops);
}

const ipc_client_ext = @import("ipc_client_ext.zig");
pub const getDnsConfig = ipc_client_ext.getDnsConfig;
pub const prepareUdpOwnershipInternal = ipc_client_ext.prepareUdpOwnershipInternal;
pub const prepareUdpOwnership = ipc_client_ext.prepareUdpOwnership;
pub const activateUdpOwnershipInternal = ipc_client_ext.activateUdpOwnershipInternal;
pub const activateUdpOwnership = ipc_client_ext.activateUdpOwnership;
pub const decodePreparedUdpOwnership = ipc_client_ext.decodePreparedUdpOwnership;
pub const supportsUdpAuto = ipc_client_ext.supportsUdpAuto;

pub fn sendSyncRecord(msg_type: IpcMsgType, payload: []const u8) !ipc.IpcRecord {
    if (!ipc.default_ipc.ipc_connected or !isUdsFd(ipc.default_ipc.uds_fd)) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = msg_type };
    if (!claimInFlight(&pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlight();
    }
    ipc.sendIpcRecord(ipc.default_ipc.uds_fd, msg_type, payload) catch |err| {
        if (err == error.SendFailed) closeIpcConnection();
        return err;
    };
    waitForIpcResponse(&pending) catch |err| {
        if (err == error.Eof) closeIpcConnection();
        return err;
    };
    return pending.takeResponse() orelse return error.MissingResponse;
}

comptime {
    _ = ipc_client_ext;
    if (builtin.is_test) _ = @import("ipc_client_test.zig");
}

