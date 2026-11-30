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
    runtime.control_mutex.unlock();
}

fn atforkChild() callconv(.c) void {
    runtime.control_mutex.unlock();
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
const RegisterAppResp = zabi.ipc.RegisterAppResp;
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
const PendingCommand = struct {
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
    fn takeResponse(self: *PendingCommand) ?ipc.IpcRecord {
        if (!self.has_response.load(.acquire)) return null;
        const record = self.response;
        self.response = undefined;
        self.has_response.store(false, .release);
        return record;
    }

    /// 丢弃残留响应并关闭随附 fd，防止错误路径 fd 泄漏。
    fn discardResponse(self: *PendingCommand) void {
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
fn claimInFlight(pending: *PendingCommand) bool {
    return in_flight_slot.cmpxchgStrong(0, @intFromPtr(pending), .acq_rel, .acquire) == null;
}

fn releaseInFlight() void {
    in_flight_slot.store(0, .release);
}

var test_pending_command: PendingCommand = undefined;
var dns_config_supported = std.atomic.Value(bool).init(false);
var udp_auto_supported = std.atomic.Value(bool).init(false);
var udp_ownership_prepare_supported = std.atomic.Value(bool).init(false);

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
    return issueIpcCommandWithDeadline(fd, RegisterAppResp, .register_app, req, &ipc.app_rx_eventfd, &ipc.app_tx_eventfd, deadline_ms);
}

pub fn closeIpcConnection() void {
    closeIpcConnectionWithCause(.lost);
}

pub fn closeIpcConnectionGracefully() void {
    closeIpcConnectionWithCause(.graceful);
}

const CloseCause = enum { lost, graceful };
var ipc_close_mutex = Mutex{};
// The primary descriptors can still be in a concurrent wait set on
// disconnect. The quiesced SDK teardown is their final owner.
var retired_primary_epoll: i32 = -1;
var retired_primary_queue: i32 = -1;

fn markIpcClosed(cause: CloseCause) bool {
    // Publish the terminal state before closing fds, so a poller awakened by
    // our own close cannot mistake it for a daemon disconnect. A prior real
    // disconnect keeps session_lost and its diagnostic counter.
    const next_state: runtime.InitState = if (cause == .graceful) .closed else .session_lost;
    const changed = runtime.init_state.cmpxchgStrong(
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
    for (ipc.ipc_connections[0..ipc.ipc_connection_count]) |*c| {
        if (c.uds_fd >= 0) {
            ipc.epollDel(c.uds_fd);
            _ = std.os.linux.close(c.uds_fd);
        }
        c.uds_fd = -1;
        c.ipc_connected = false;
        if (c.backend_epoll_fd >= 0 and c.backend_epoll_fd != ipc.backend_epoll_fd) {
            _ = std.os.linux.close(c.backend_epoll_fd);
        }
        if (c.queue_eventfd >= 0 and c.queue_eventfd != ipc.queue_eventfd) {
            _ = std.os.linux.close(c.queue_eventfd);
        }
    }
    if (ipc.backend_epoll_fd >= 0) retired_primary_epoll = ipc.backend_epoll_fd;
    if (ipc.queue_eventfd >= 0) retired_primary_queue = ipc.queue_eventfd;
    ipc.uds_fd = -1;
    ipc.backend_epoll_fd = -1;
    ipc.queue_eventfd = -1;
    ipc.ipc_connected = false;
    ipc.ipc_connection_count = 0;
    // The command owner discards its pending response in its own defer.
    // Reaching into that thread's stack here would race with its completion.
    _ = shm.shmDrainLocalMagazine();
    if (shm.g_udp_ownership_mapping) |*mapping| {
        mapping.deinit();
        shm.g_udp_ownership_mapping = null;
        shm.g_udp_ownership_table = null;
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
    const app_rx = ipc.app_rx_eventfd;
    const app_tx = ipc.app_tx_eventfd;
    if (app_rx >= 0) _ = std.os.linux.close(app_rx);
    if (app_tx >= 0 and app_tx != app_rx) _ = std.os.linux.close(app_tx);
    if (retired_primary_epoll >= 0) _ = std.os.linux.close(retired_primary_epoll);
    if (retired_primary_queue >= 0) _ = std.os.linux.close(retired_primary_queue);
    ipc.app_rx_eventfd = -1;
    ipc.app_tx_eventfd = -1;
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
    const empty: shm.ShmContext = .{};
    empty.syncToGlobals();
    shm.default_context = .{};
}

fn rollbackPreReadyInit() void {
    // No worker may use these globals before runtime publishes .ready.
    releaseWorkerEpolls();

    for (ipc.ipc_connections[0..ipc.ipc_connection_count]) |*c| {
        if (c.uds_fd >= 0 and c.uds_fd != ipc.uds_fd) _ = std.os.linux.close(c.uds_fd);
        if (c.backend_epoll_fd >= 0 and c.backend_epoll_fd != ipc.backend_epoll_fd) _ = std.os.linux.close(c.backend_epoll_fd);
        if (c.queue_eventfd >= 0 and c.queue_eventfd != ipc.queue_eventfd) _ = std.os.linux.close(c.queue_eventfd);
        c.* = .{};
    }
    if (ipc.uds_fd >= 0) _ = std.os.linux.close(ipc.uds_fd);
    if (ipc.backend_epoll_fd >= 0) _ = std.os.linux.close(ipc.backend_epoll_fd);
    if (ipc.queue_eventfd >= 0) _ = std.os.linux.close(ipc.queue_eventfd);
    if (ipc.app_rx_eventfd >= 0) _ = std.os.linux.close(ipc.app_rx_eventfd);
    if (ipc.app_tx_eventfd >= 0 and ipc.app_tx_eventfd != ipc.app_rx_eventfd) _ = std.os.linux.close(ipc.app_tx_eventfd);

    ipc.uds_fd = -1;
    ipc.backend_epoll_fd = -1;
    ipc.queue_eventfd = -1;
    ipc.app_rx_eventfd = -1;
    ipc.app_tx_eventfd = -1;
    ipc.ipc_connected = false;
    ipc.ipc_connection_count = 0;
    ipc.ipc_connections = [_]ipc.IpcConnection{.{}} ** ipc.MAX_IPC_CONNECTIONS;
    if (peekInFlight()) |pending| pending.discardResponse();
}

const RegisteredPoolMapping = struct {
    memory: []align(std.heap.page_size_min) u8,
    regions: zabi.shm_pool.ShmPool.PoolRegionOffsets,
};

fn requireUdpOwnershipCapabilities(capabilities: u64) !void {
    const required = zabi.ipc.NEG_CAP_UDP_OWNERSHIP_PREPARE | zabi.ipc.NEG_CAP_UDP_OWNERSHIP_ACTIVATE;
    if ((capabilities & required) != required) return error.UnsupportedUdpOwnershipProtocol;
}

// 映射与校验完成前不发布全局指针；失败由本函数撤销映射和 fd，
// 上层 initRuntime 的回滚负责关闭 UDS，使 daemon 能撤销本次注册。
fn mapRegisteredPool(resp: RegisterAppResp) !RegisteredPoolMapping {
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
        const raw_state = runtime.init_state.load(.acquire);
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
                if (runtime.init_state.cmpxchgStrong(raw_state, @intFromEnum(runtime.InitState.initing), .acq_rel, .acquire) == null) break;
            },
        }
    }
    errdefer {
        rollbackPreReadyInit();
        runtime.init_state.store(@intFromEnum(runtime.InitState.failed), .release);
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
    ipc.uds_fd = ipc.connectUnixSeqpacket(ipcSocketPath()) catch |err| {
        std.log.err("initRuntime: connect to zlstackd failed: {any}", .{err});
        return err;
    };
    ipc.createBackendPoller() catch |err| {
        std.log.err("initRuntime: backend epoll setup failed: {any}", .{err});
        return err;
    };
    ipc.ipc_connected = true;
    worker_epoll.ensureWorkerEpolls();

    // P1-OPT: 创建附加 UDS 连接（用于并行 accept_conn IPC）。
    // 每个连接被 zlstackd 分配到不同 UDS worker（按 fd 哈希），
    // 实现跨 worker 并行 IPC 消息处理。
    ipc.ipc_connections[0] = .{ .uds_fd = ipc.uds_fd, .ipc_connected = true, .backend_epoll_fd = ipc.backend_epoll_fd, .queue_eventfd = ipc.queue_eventfd };
    ipc.ipc_connection_count = 1;
    const extra_conns = @min(ipc.MAX_IPC_CONNECTIONS - 1, 3);
    for (1..extra_conns + 1) |i| {
        const extra_fd = ipc.connectUnixSeqpacket(ipcSocketPath()) catch |err| {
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
        runtime.lockControlMutex("initRuntime.register_app");
        defer runtime.control_mutex.unlock();
        break :blk registerAppOnFd(ipc.uds_fd, std.os.linux.getpid(), @intCast(runtime.g_worker_count), deadline_ms) catch |err| {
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
    shm.g_pool_header = header;

    shm.g_rx_ring = @as([*]shm.ShmSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.rx_ring)))));
    shm.g_tx_ring = @as([*]shm.ShmSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.tx_ring)))));
    shm.g_ref_counts = @as([*]std.atomic.Value(u32), @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.ref_counts)))));
    shm.g_free_stack = @as([*]u32, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.free_stack)))));
    shm.g_lend_stack = @as([*]u64, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.lend_stack)))))[0..max_lend_entries];
    shm.g_accept_ring = @as([*]shm.ShmAcceptSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.accept_ring)))));
    shm.g_close_ring = @as([*]shm.ShmCloseSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.close_ring)))));
    shm.g_udp_rx_ring = @as([*]zabi.shm_pool.ShmUdpDesc, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.udp_rx_ring)))));
    shm.g_buffers = @as([*]u8, @ptrFromInt(base_addr + reg.buffers));
    shm.g_buffer_count = buffer_count;
    shm.g_buffer_size = header.buffer_size;
    shm.g_control_shm = @ptrCast(@alignCast(mapped.memory[reg.control_shm..].ptr));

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
        shm.g_udp_ownership_mapping = mapping;
        shm.g_udp_ownership_table = mapping.table;
        activateUdpOwnershipInternal(mapping.table.header.pool_incarnation) catch |err| {
            std.log.warn("activateUdpOwnership failed during init: {any}", .{err});
            if (shm.g_udp_ownership_mapping) |*m| m.deinit();
            shm.g_udp_ownership_mapping = null;
            shm.g_udp_ownership_table = null;
            rollbackPreReadyInit();
            return err;
        };
    }
    registered_pool_memory = mapped.memory;
    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    // Task 5.1: 记录协商后的控制环 ABI 信息，便于运维诊断容量是否匹配预期
    if (shm.g_control_shm != null) {
        std.log.info("SDK client initialized: pool_size={} MB, buffers={d}, control_ring abi=v{} cap={} caps=0x{x}", .{ resp.pool_size / (1024 * 1024), buffer_count, resp.negotiated_abi_version, resp.negotiated_ring_capacity, resp.negotiated_capabilities });
    } else {
        std.log.info("SDK client initialized: pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), buffer_count });
    }
}

/// 检查 fd 是否属于任一 UDS 连接。
pub fn isUdsFd(fd: i32) bool {
    if (fd == ipc.uds_fd) return true;
    for (ipc.ipc_connections[0..ipc.ipc_connection_count]) |c| {
        if (c.uds_fd == fd) return true;
    }
    return false;
}

/// pumpIpc: drain MAIN UDS connection (connection 0), dispatching async events and routing
/// sync responses to the global in-flight command slot (used by non-accept IPC).
pub fn pumpIpc() !bool {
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

fn waitForIpcResponse(pending: *PendingCommand) !void {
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
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(ipc.backend_epoll_fd), @intFromPtr(&events), events.len, wait_ms);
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
fn waitForIpcResponseOnConn(c: *ipc.IpcConnection, pending: *PendingCommand) !void {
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
fn decodeCommandResponse(comptime Resp: type, msg_type: IpcMsgType, record: *ipc.IpcRecord, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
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
fn issueIpcCommandOnConn(
    c: *ipc.IpcConnection,
    comptime Resp: type,
    msg_type: IpcMsgType,
    req: anytype,
    rx_fd_out: ?*i32,
    tx_fd_out: ?*i32,
) !Resp {
    if (!ipc.ipc_connected or c.uds_fd < 0) return error.NotConnected;
    if (c.backend_epoll_fd < 0 or c.uds_fd == ipc.uds_fd) {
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
            invalidateAcceptConnection(c);
        }
        return err;
    };
    waitForIpcResponseOnConn(c, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueIpcCommandOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(c);
        }
        return err;
    };
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    return decodeCommandResponse(Resp, msg_type, &record, rx_fd_out, tx_fd_out);
}

/// Atomic round-robin counter for accept connection selection.
var accept_conn_rr: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

fn invalidateAcceptConnection(c: *ipc.IpcConnection) void {
    // The main UDS connection owns registration, bind, connect, and async
    // events. Only retire a dedicated accept connection here; losing it must
    // never tear down the App or the physical IO plane.
    if (c == &ipc.ipc_connections[0]) return;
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
        const c = &ipc.ipc_connections[idx];
        if (c.ipc_connected and c.uds_fd >= 0 and c.backend_epoll_fd >= 0) return c;
    }
    // A transiently lost accept pool is recoverable through the main UDS
    // connection. The next process initialization can repopulate the pool.
    return &ipc.ipc_connections[0];
}

fn issueAcceptConn(req: AcceptConnReq, rx_fd_out: *i32, tx_fd_out: *i32) !AcceptConnResp {
    var c = pickAcceptConn();
    return issueIpcCommandOnConn(c, AcceptConnResp, .accept_conn, req, rx_fd_out, tx_fd_out) catch |err| {
        if (c != &ipc.ipc_connections[0]) {
            invalidateAcceptConnection(c);
            c = &ipc.ipc_connections[0];
            return issueIpcCommandOnConn(c, AcceptConnResp, .accept_conn, req, rx_fd_out, tx_fd_out) catch return err;
        }
        return err;
    };
}

pub fn issueIpcCommand(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    return issueIpcCommandWithDeadline(fd, Resp, msg_type, req, rx_fd_out, tx_fd_out, null);
}

fn issueIpcCommandWithDeadline(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32, deadline_ms: ?u64) !Resp {
    if (!ipc.ipc_connected or !isUdsFd(fd)) return error.NotConnected;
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
    ipc.uds_fd = fd;
    ipc.ipc_connected = true;
    ipc.queue_eventfd = -1;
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
    ipc.uds_fd = -1;
    ipc.ipc_connected = false;
}

/// P0-TASK15: 请求 daemon 共享 UMEM memfd，mmap 后供直接 UMEM 借出零拷贝 TX。
/// 幂等：已映射则直接返回。失败（UMEM 未就绪/借出池禁用/无 memfd）返回错误，
/// sendLent 据此回退拷贝路径。必须在数据面就绪（bind 完成）后调用。
pub fn enableZeroCopyTx() !void {
    if (shm.hasUmemMapped()) return;
    if (!ipc.ipc_connected or ipc.uds_fd < 0) return error.NotConnected;

    runtime.lockControlMutex("enableZeroCopyTx");
    defer runtime.control_mutex.unlock();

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
    if (!ipc.ipc_connected or ipc.uds_fd < 0) return error.NotConnected;
    const header = shm.g_pool_header orelse return error.BackendUnavailable;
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
        try ipc.sendIpcRecord(ipc.uds_fd, msg_type, std.mem.asBytes(&req));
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
        shm.g_umem_maps[q] = @ptrCast(mmap_ptr.ptr);
        if (q == 0) {
            shm.g_umem_map = @ptrCast(mmap_ptr.ptr);
            shm.g_umem_chunk_size = resp.umem_chunk_size;
            shm.g_lend_chunk_base = header.lend_chunk_base;
            shm.g_lend_chunk_count = header.lend_chunk_count;
        }
        std.log.info("enableZeroCopyTx: queue {} UMEM mapped size={} chunk_size={}", .{
            q, resp.umem_size, resp.umem_chunk_size,
        });
    }
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    runtime.lockControlMutex("registerWorker");
    defer runtime.control_mutex.unlock();

    const req = zabi.ipc.RegisterWorkerReq{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    };
    const resp = try issueIpcCommand(ipc.uds_fd, zabi.ipc.RegisterWorkerResp, .register_worker, req, null, null);

    if (resp.status != 0) {
        // P0-fix: 原实现失败时返回 0——0 恰是合法 queue_id，调用方无法识别，
        // worker 会带着错误队列 id 上线。改为 fail-closed 透传 daemon 错误。
        std.log.err("registerWorker: daemon rejected registration, status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }
    _ = runtime.registered_worker_count.fetchAdd(1, .release);
    runtime.g_worker_count = @max(runtime.g_worker_count, @as(usize, @intCast(config.worker_id)) + 1);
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
    while (runtime.registered_worker_count.load(.acquire) < n) {
        if (runtime.monotonicNowMs() > deadline) {
            std.log.err("waitForWorkerCount: timed out after {d}ms waiting for {d} workers (registered={d})", .{
                timeout_ms, n, runtime.registered_worker_count.load(.acquire),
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
        const cur = runtime.registered_worker_count.load(.acquire);
        if (cur == 0) break;
        if (runtime.registered_worker_count.cmpxchgStrong(cur, cur - 1, .acq_rel, .monotonic) != null) continue;
        break;
    }
    _ = shm.shmDrainLocalMagazine();
}

pub fn listen(port: u16) !u64 {
    try initRuntime();

    runtime.lockControlMutex("listen");
    defer runtime.control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_port, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE listen: bind_port resp.status={d} listener_id={}", .{ resp.status, resp.listener_id });
        return mapIpcError(resp.status);
    }

    const c = std.heap.c_allocator.create(conn.Connection) catch |err| {
        // 本地分配失败时回滚 daemon 侧 listener，避免孤儿监听占用端口
        const rollback = zabi.ipc.CloseConnReq{ .conn_id = resp.listener_id };
        _ = issueIpcCommand(ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, rollback, null, null) catch {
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
        _ = issueIpcCommand(ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, rollback, null, null) catch {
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
        const resp = try issueIpcCommand(ipc.uds_fd, zabi.ipc.CloseConnResp, .close_conn, req, null, null);
        if (resp.status != 0) return error.ListenerRollbackFailed;
    }
};

pub fn listenOnAllShards(port: u16) !u64 {
    std.log.debug("listenOnAllShards ENTRY: port={} uds_fd={}", .{ port, ipc.uds_fd });
    try initRuntime();

    runtime.lockControlMutex("listenOnAllShards");
    defer runtime.control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_port_all, req, null, null);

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
    defer runtime.control_mutex.unlock();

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
    return acceptOn(listener_id, conn.eventQueueProjection(listener_id));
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
    var mixed = runtime.g_conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
    mixed ^= mixed >> 17;
    mixed ^= mixed >> 31;
    const total_workers = @max(runtime.registered_worker_count.load(.acquire), @max(runtime.g_worker_count, 1));
    const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(total_workers)));

    const c = conn.allocConn() catch {
        close_queue.enqueuePendingClose(resp.conn_id);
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
        worker_epoll.connEpollAddOwner(conn_owner, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
            _ = std.os.linux.close(rx_fd);
            _ = std.os.linux.close(tx_fd);
            rx_fd = -1;
            tx_fd = -1;
            c.rx_eventfd = -1;
            c.tx_eventfd = -1;
            conn.releaseConn(c);
            close_queue.enqueuePendingClose(resp.conn_id);
            return err;
        };
    }
    conn.putConnCached(resp.conn_id, c) catch |err| {
        if (rx_fd >= 0) {
            worker_epoll.connEpollDelOwner(conn_owner, rx_fd);
            _ = std.os.linux.close(rx_fd);
        }
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
        rx_fd = -1;
        tx_fd = -1;
        c.rx_eventfd = -1;
        c.tx_eventfd = -1;
        conn.releaseConn(c);
        close_queue.enqueuePendingClose(resp.conn_id);
        return err;
    };
    rx_fd = -1;
    tx_fd = -1;
    if (pending_rx.hasPendingRx(resp.conn_id)) {
        pending_rx.replayPendingRxForConn(resp.conn_id);
    }
    runtime.recordAcceptActivity();
    return resp.conn_id;
}

pub inline fn hasPendingAccepts() bool {
    if (shm.g_control_shm) |ctrl| {
        return ctrl.getAcceptDepth() > 0;
    }
    return false;
}

pub inline fn peekPendingAcceptListenerId() ?u64 {
    if (shm.g_control_shm) |ctrl| {
        return ctrl.peekAcceptListenerId();
    }
    return null;
}

var accept_batch_mutex = Mutex{};

/// 一次 IPC 往返批量接受多个连接，替代逐连接 accept_conn 串行链。
/// 返回实际接受的连接数；out_conns 前 count 项为已建立的 conn_id。
/// count == 0 表示 listener 当前无待接受连接（daemon 已回空响应）。
/// 安装一条已从 SHM accept 环弹出的连接到本地连接缓存（新旧两条 accept
/// 路径共用）。所有失败路径统一以 enqueuePendingClose 补偿：daemon 侧连接
/// 已弹出且不会有人再本地承载，不投递 close 就会成为无人清理的孤儿连接。
/// 返回安装是否成功；调用方只把成功的 conn_id 压实写入 out_conns 并计入返回值。
inline fn installShmAcceptedConn(conn_id: u64, queue_id: u16) bool {
    var mixed = runtime.g_conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
    mixed ^= mixed >> 17;
    mixed ^= mixed >> 31;
    const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(@max(runtime.g_worker_count, 1))));

    const c = conn.allocConn() catch {
        // OOM: 环上已弹出的 daemon 侧连接无法本地承载，异步 close 回收。
        close_queue.enqueuePendingClose(conn_id);
        return false;
    };
    c.conn_id = conn_id;
    c.setState(.connected);
    c.rx_eventfd = -1;
    c.tx_eventfd = ipc.app_tx_eventfd;
    c.partial_desc = null;
    c.mutex = .{};
    c.ipc_owned = true;
    c.owner_worker_id = conn_owner;
    c.queue_id = @intCast(queue_id);
    conn.putConnCached(conn_id, c) catch {
        conn.releaseConn(c);
        // 此前只 releaseConn：本地不再持有该连接，daemon 侧连接成为无主孤儿。
        close_queue.enqueuePendingClose(conn_id);
        return false;
    };
    if (pending_rx.hasPendingRx(conn_id)) {
        pending_rx.replayPendingRxForConn(conn_id);
    }
    return true;
}

pub fn acceptBatch(listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    return acceptBatchImpl(listener_id, max_count, out_conns, true);
}

/// The Poller deadline covers readiness waiting, so its SHM path cannot
/// enter a synchronous UDS accept when a wake hint has no queued connection.
pub fn acceptBatchLocal(listener_id: u64, max_count: usize, out_conns: []u64) !usize {
    return acceptBatchImpl(listener_id, max_count, out_conns, false);
}

fn acceptBatchImpl(listener_id: u64, max_count: usize, out_conns: []u64, allow_ipc: bool) !usize {
    accept_batch_mutex.lock();
    defer accept_batch_mutex.unlock();

    if (ipc.ipc_connection_count == 0 or ipc.uds_fd == -1) return error.NotConnected;
    const want: u32 = @intCast(@min(max_count, zabi.ipc.ACCEPT_BATCH_MAX));

    // 方案 01: 优先尝试从 AppControlShm 无锁弹出就绪连接（完全绕开 UDS IPC）
    if (shm.g_control_shm) |ctrl| {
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
                if (installShmAcceptedConn(e.conn_id, e.queue_id)) {
                    out_conns[installed] = e.conn_id;
                    installed += 1;
                }
            }
            if (installed > 0) {
                runtime.recordAcceptActivity();
                return installed;
            }
            // 全部安装失败（补偿 close 已投递）：落入后续路径取新连接，而非返回幽灵计数。
        }
    }

    // P0-PERF: 其次尝试从旧版 SHM Accept Ring 无锁弹出就绪连接
    if (ipc.app_rx_eventfd >= 0 and shm.g_accept_ring != null) {
        var slots: [zabi.ipc.ACCEPT_BATCH_MAX]shm.ShmAcceptSlot = undefined;
        const popped = shm.poolAcceptPopBatch(slots[0..want]);
        if (popped > 0) {
            var installed: usize = 0;
            for (slots[0..popped]) |s| {
                if (installShmAcceptedConn(s.conn_id, s.queue_id)) {
                    out_conns[installed] = s.conn_id;
                    installed += 1;
                }
            }
            if (installed > 0) {
                runtime.recordAcceptActivity();
                return installed;
            }
            // 全部安装失败：继续走 UDS 命令路径。
        }
    }

    if (!allow_ipc) return 0;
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
            if (conn.getConn(out_conns[installed])) |c| {
                c.mutex.lock();
                if (c.rx_eventfd >= 0) {
                    worker_epoll.connEpollDelOwner(c.owner_worker_id, c.rx_eventfd);
                    _ = std.os.linux.close(c.rx_eventfd);
                }
                if (c.tx_eventfd >= 0 and c.tx_eventfd != ipc.app_tx_eventfd) _ = std.os.linux.close(c.tx_eventfd);
                c.mutex.unlock();
                _ = conn.removeConnCached(out_conns[installed]);
                conn.releaseConn(c);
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

        var mixed = runtime.g_conn_owner_counter.fetchAdd(1, .monotonic) ^ 0x9E3779B97F4A7C15;
        mixed ^= mixed >> 17;
        mixed ^= mixed >> 31;
        const conn_owner: u16 = @intCast(mixed % @as(u64, @intCast(@max(runtime.g_worker_count, 1))));

        const c = conn.allocConn() catch |err| {
            // OOM: daemon 侧该连接已建立（eventfds 已送达本进程），通过 close
            // 队列异步回收（record.closeFds() 由 defer 兜底清理未安装的 fd）。
            // 保持失败前缀语义：返回错误后调用方下轮重试。
            close_queue.enqueuePendingClose(conn_id);
            return err;
        };
        var conn_installed = false;
        errdefer if (!conn_installed) {
            conn.releaseConn(c);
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
                worker_epoll.connEpollAddOwner(conn_owner, rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
                    _ = std.os.linux.close(rx_fd);
                    _ = std.os.linux.close(tx_fd);
                    rx_fd = -1;
                    tx_fd = -1;
                    return err;
                };
            }
        }
        try conn.putConnCached(conn_id, c);
        conn_installed = true;
        rx_fd = -1;
        tx_fd = -1;
        installed += 1;
        if (pending_rx.hasPendingRx(conn_id)) {
            pending_rx.replayPendingRxForConn(conn_id);
        }
    }
    if (count > 0) runtime.recordAcceptActivity();
    return count;
}

/// 在指定 accept 连接上执行一次批量 accept IPC，返回原始 IpcRecord（调用方负责 closeFds）。
fn issueAcceptBatch(req: AcceptBatchReq) !ipc.IpcRecord {
    var c = pickAcceptConn();
    return issueAcceptBatchOnConn(c, req) catch |err| {
        // P0-PERF 2026-09-01: 锁被其他 worker 持有（并发 accept 池忙）时
        // 快速失败，不自旋。daemon 在 batch 处理后若仍有 pending 会 re-notify，
        // app 下轮 waitOn 会再次尝试，不会丢连接。
        if (err == error.WouldBlock) return err;
        if (c != &ipc.ipc_connections[0]) {
            invalidateAcceptConnection(c);
            c = &ipc.ipc_connections[0];
            return issueAcceptBatchOnConn(c, req) catch return err;
        }
        return err;
    };
}

fn issueAcceptBatchOnConn(c: *ipc.IpcConnection, req: AcceptBatchReq) !ipc.IpcRecord {
    if (!ipc.ipc_connected or c.uds_fd < 0) return error.NotConnected;
    if (c.backend_epoll_fd < 0 or c.uds_fd == ipc.uds_fd) {
        return issueAcceptBatchMain(req);
    }
    // P0-PERF 2026-09-01: tryLock 而非阻塞 lock。8 worker 抢 3-4 个 accept
    // IPC 连接锁时，阻塞自旋曾占 ~48% CPU（perf 实测 Mutex.lock）。批量 accept
    // 一次取多个连接，单 worker 即可排空 listener，其他 worker 快速失败即可。
    if (!c.mutex.tryLock()) return error.WouldBlock;
    defer c.mutex.unlock();

    var pending = PendingCommand{ .expected_type = .accept_conn_batch };
    ipc.sendIpcRecord(c.uds_fd, .accept_conn_batch, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueAcceptBatchOnConn: UDS send failed err={any}; invalidating accept connection", .{err});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(c);
        }
        return err;
    };
    waitForIpcResponseOnConn(c, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueAcceptBatchOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            invalidateAcceptConnection(c);
        }
        return err;
    };
    const record = pending.takeResponse() orelse return error.MissingResponse;
    return record;
}

/// 主 UDS 连接上的批量 accept（并发 accept 池不可用时的兜底路径）。
fn issueAcceptBatchMain(req: AcceptBatchReq) !ipc.IpcRecord {
    if (!ipc.ipc_connected or !isUdsFd(ipc.uds_fd)) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = .accept_conn_batch };
    // P0-fix: 槽位被占用是"控制面繁忙"，不是"未连接"；错误类型混淆会让
    // 上层把瞬态竞争当断连处理。
    if (!claimInFlight(&pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlight();
    }
    ipc.sendIpcRecord(ipc.uds_fd, .accept_conn_batch, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.err("issueAcceptBatchMain: UDS send failed err={any}; closing session (daemon likely restarted)", .{err});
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
    const record = pending.takeResponse() orelse return error.MissingResponse;
    return record;
}

// Task 7.2: connect / resolveHost / mapIpcError moved to ipc_client_conn.zig
pub const connect = __ipc_client_conn.connect;
pub const connectIp = __ipc_client_conn.connectIp;
pub const mapIpcError = __ipc_client_conn.mapIpcError;

pub fn testCacheBoundListener(listener_id: u64, ops: anytype) !u64 {
    return cacheBoundListener(listener_id, ops);
}

test "ipc_client: in-flight command slot enforces single-owner acquisition" {
    releaseInFlight();
    var pending = PendingCommand{ .expected_type = .close_conn };
    try std.testing.expect(peekInFlight() == null);
    try std.testing.expect(claimInFlight(&pending));
    try std.testing.expect(peekInFlight().? == &pending);

    // 第二个占用者必须失败：修复前 "判空 → 赋值" 会让它静默覆盖栈帧指针。
    var other = PendingCommand{ .expected_type = .close_conn };
    try std.testing.expect(!claimInFlight(&other));

    releaseInFlight();
    try std.testing.expect(peekInFlight() == null);
    try std.testing.expect(claimInFlight(&other));
    releaseInFlight();
}

test "ipc_client: graceful close and daemon loss retain distinct terminal states" {
    const saved_state = runtime.init_state.load(.acquire);
    const saved_count = stats.g_ipc_session_lost.load(.monotonic);
    defer {
        runtime.init_state.store(saved_state, .release);
        stats.g_ipc_session_lost.store(saved_count, .monotonic);
    }

    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    closeIpcConnectionGracefully();
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.closed), runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count, stats.g_ipc_session_lost.load(.monotonic));
    try std.testing.expectError(error.IpcSessionClosed, initRuntime());

    // A delayed EOF from our own fd close must not relabel the shutdown.
    try std.testing.expect(!markIpcClosed(.lost));
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.closed), runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count, stats.g_ipc_session_lost.load(.monotonic));

    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    try std.testing.expect(markIpcClosed(.lost));
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.session_lost), runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count + 1, stats.g_ipc_session_lost.load(.monotonic));
    try std.testing.expectError(error.IpcSessionLost, initRuntime());

    // Shutdown after a detected failure must not erase the failure.
    closeIpcConnectionGracefully();
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.session_lost), runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count + 1, stats.g_ipc_session_lost.load(.monotonic));
}

test "ipc_client: repeated graceful close does not close a reused fd" {
    const saved_state = runtime.init_state.load(.acquire);
    const saved_connection = ipc.ipc_connections[0];
    const saved_count = ipc.ipc_connection_count;
    const saved_uds = ipc.uds_fd;
    const saved_epoll = ipc.backend_epoll_fd;
    const saved_queue = ipc.queue_eventfd;
    const saved_connected = ipc.ipc_connected;
    defer {
        runtime.init_state.store(saved_state, .release);
        ipc.ipc_connections[0] = saved_connection;
        ipc.ipc_connection_count = saved_count;
        ipc.uds_fd = saved_uds;
        ipc.backend_epoll_fd = saved_epoll;
        ipc.queue_eventfd = saved_queue;
        ipc.ipc_connected = saved_connected;
    }

    const first_raw = std.os.linux.eventfd(0, 0);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(first_raw));
    const first_fd: i32 = @intCast(first_raw);
    ipc.ipc_connections[0] = .{ .uds_fd = first_fd, .ipc_connected = true };
    ipc.ipc_connection_count = 1;
    ipc.uds_fd = first_fd;
    ipc.ipc_connected = true;
    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    closeIpcConnectionGracefully();

    const reused_raw = std.os.linux.eventfd(0, 0);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(reused_raw));
    const reused_fd: i32 = @intCast(reused_raw);
    defer _ = std.os.linux.close(reused_fd);
    try std.testing.expectEqual(first_fd, reused_fd);
    closeIpcConnectionGracefully();
    var one: u64 = 1;
    try std.testing.expectEqual(@as(usize, 8), std.os.linux.write(reused_fd, std.mem.asBytes(&one).ptr, 8));
}

// ==== P1-4 盲区确定性单测（2026-10-27 第二轮评估）====

test "ipc_client: acceptBatch SHM fast path installs connections and compacts the returned prefix" {
    const testing = std.testing;
    const id_a: u64 = 94101;
    const id_b: u64 = 94102;

    const saved_count = ipc.ipc_connection_count;
    const saved_uds = ipc.uds_fd;
    const saved_ctrl = shm.g_control_shm;
    ipc.ipc_connection_count = 1;
    ipc.uds_fd = 0; // 入口校验要求已连接；SHM 快路径不触碰 fd（fd 0 非 socket，误走 UDS 必报硬错）。
    shm.g_control_shm = null;
    defer {
        ipc.ipc_connection_count = saved_count;
        ipc.uds_fd = saved_uds;
        shm.g_control_shm = saved_ctrl;
    }

    var ctrl: zabi.AppControlShm = undefined;
    ctrl.init();
    shm.g_control_shm = &ctrl;

    var entries: [2]zabi.AppAcceptEntry = .{
        std.mem.zeroes(zabi.AppAcceptEntry),
        std.mem.zeroes(zabi.AppAcceptEntry),
    };
    entries[0].conn_id = id_a;
    entries[0].queue_id = 3;
    entries[1].conn_id = id_b;
    entries[1].queue_id = 4;
    try testing.expectEqual(@as(usize, 2), ctrl.pushAcceptBatch(&entries));

    var out: [4]u64 = undefined;
    const n = try acceptBatch(0, 4, &out);
    // 压实语义：返回值只计安装成功的连接，两条都成功 → 2 且顺序保持。
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(id_a, out[0]);
    try testing.expectEqual(id_b, out[1]);

    const ca = conn.getConn(id_a) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(id_a, ca.conn_id);
    try testing.expect(ca.ipc_owned);
    try testing.expectEqual(@as(u8, 3), ca.queue_id);
    const cb = conn.getConnCached(id_b) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 4), cb.queue_id);

    // 环已排空：不得返回幽灵计数。无 control shm / 旧 accept ring 时只能落
    // UDS 路径，而 fd 0 非 socket → 必须硬失败而非假成功。
    shm.g_control_shm = null;
    if (acceptBatch(0, 4, &out)) |_| {
        return error.TestUnexpectedResult; // 关键断言在成功分支：空环绝不允许成功返回计数。
    } else |_| {
        // 失败形态不限（fd 0 非 socket / NotConnected），只要求「不可能成功」。
    }

    if (conn.removeConnCached(id_a)) |c| conn.releaseConn(c);
    if (conn.removeConnCached(id_b)) |c| conn.releaseConn(c);
}

/// Returns the daemon DNS settings without probing old daemons.
pub fn getDnsConfig() !zabi.ipc.GetDnsConfigResp {
    try initRuntime();
    if (!dns_config_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutex("getDnsConfig");
    defer runtime.control_mutex.unlock();
    const resp = try issueIpcCommand(ipc.uds_fd, zabi.ipc.GetDnsConfigResp, .get_dns_config, zabi.ipc.GetDnsConfigReq{}, null, null);
    if (resp.status != 0) return mapIpcError(resp.status);
    try validateDnsConfig(resp);
    return resp;
}

test "ipc_client: DNS config does not probe an unsupported daemon" {
    const old_state = runtime.init_state.load(.acquire);
    const old_capability = dns_config_supported.load(.acquire);
    defer {
        runtime.init_state.store(old_state, .release);
        dns_config_supported.store(old_capability, .release);
    }
    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    dns_config_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, getDnsConfig());
}

fn validateDnsConfig(resp: zabi.ipc.GetDnsConfigResp) !void {
    if (resp.version != 1 or resp.server_count > resp.servers.len or resp.timeout_ms < 100 or resp.timeout_ms > 5000 or resp.attempts == 0 or resp.attempts > 3) return error.InvalidDnsConfig;
    for (resp.servers[0..resp.server_count]) |server| {
        if (server.port == 0 or server.reserved != 0 or server.ipv4[0] == 0 or server.ipv4[0] == 127 or server.ipv4[0] >= 224) return error.InvalidDnsConfig;
    }
}

test "ipc_client: DNS settings reject malformed daemon responses" {
    var resp = zabi.ipc.GetDnsConfigResp{ .server_count = 1, .timeout_ms = 1000, .attempts = 2 };
    resp.servers[0] = .{ .ipv4 = .{ 192, 0, 2, 53 }, .port = 53 };
    try validateDnsConfig(resp);
    resp.servers[0].ipv4[0] = 127;
    try std.testing.expectError(error.InvalidDnsConfig, validateDnsConfig(resp));
    resp.servers[0].ipv4[0] = 192;
    resp.servers[0].reserved = 1;
    try std.testing.expectError(error.InvalidDnsConfig, validateDnsConfig(resp));
    resp.servers[0].reserved = 0;
    resp.server_count = 3;
    try std.testing.expectError(error.InvalidDnsConfig, validateDnsConfig(resp));
}

/// Only call after initRuntime; absent capability means an older daemon.
/// Prepare an inert sidecar only after the daemon advertises this command.
/// The caller owns the returned mapping; this does not activate UDP ownership.
fn prepareUdpOwnershipInternal() !zabi.udp_ownership.Mapping {
    if (!udp_ownership_prepare_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutex("prepareUdpOwnership");
    defer runtime.control_mutex.unlock();
    if (!ipc.ipc_connected or !isUdsFd(ipc.uds_fd)) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = .prepare_udp_ownership };
    if (!claimInFlight(&pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlight();
    }
    const req = zabi.ipc.PrepareUdpOwnershipReq{};
    ipc.sendIpcRecord(ipc.uds_fd, .prepare_udp_ownership, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) closeIpcConnection();
        return err;
    };
    waitForIpcResponse(&pending) catch |err| {
        if (err == error.Eof) closeIpcConnection();
        return err;
    };
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    return decodePreparedUdpOwnership(&record, shm.g_buffer_count);
}

pub fn prepareUdpOwnership() !zabi.udp_ownership.Mapping {
    try initRuntime();
    return prepareUdpOwnershipInternal();
}

fn activateUdpOwnershipInternal(incarnation: [16]u8) !void {
    if (!udp_ownership_prepare_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutex("activateUdpOwnership");
    defer runtime.control_mutex.unlock();
    if (!ipc.ipc_connected or !isUdsFd(ipc.uds_fd)) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = .activate_udp_ownership };
    if (!claimInFlight(&pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlight();
    }
    const req = zabi.ipc.ActivateUdpOwnershipReq{ .incarnation = incarnation };
    ipc.sendIpcRecord(ipc.uds_fd, .activate_udp_ownership, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) closeIpcConnection();
        return err;
    };
    waitForIpcResponse(&pending) catch |err| {
        if (err == error.Eof) closeIpcConnection();
        return err;
    };
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(zabi.ipc.ActivateUdpOwnershipResp)) return error.InvalidResponse;
    const resp: *align(1) const zabi.ipc.ActivateUdpOwnershipResp = @ptrCast(record.payload[0..@sizeOf(zabi.ipc.ActivateUdpOwnershipResp)].ptr);
    if (resp.status != 0) return mapIpcError(resp.status);
    if (resp.version != 1 or resp.reserved != 0 or !std.mem.eql(u8, &resp.incarnation, &incarnation)) {
        return error.InvalidResponse;
    }
}

pub fn activateUdpOwnership(incarnation: [16]u8) !void {
    try initRuntime();
    return activateUdpOwnershipInternal(incarnation);
}

fn decodePreparedUdpOwnership(record: *ipc.IpcRecord, expected_count: u32) !zabi.udp_ownership.Mapping {
    if (record.payload_len != @sizeOf(zabi.ipc.PrepareUdpOwnershipResp)) return error.InvalidResponse;
    const resp: *align(1) const zabi.ipc.PrepareUdpOwnershipResp = @ptrCast(record.payload[0..@sizeOf(zabi.ipc.PrepareUdpOwnershipResp)].ptr);
    if (resp.status != 0) {
        if (record.fd_count != 0) return error.InvalidResponse;
        return mapIpcError(resp.status);
    }
    if (record.fd_count != 1 or record.fds[0] < 0 or resp.version != 1 or resp.reserved != 0 or resp.entry_count != expected_count) return error.InvalidResponse;
    const size = zabi.udp_ownership.Table.requiredBytes(expected_count) catch return error.InvalidResponse;
    if (resp.mapped_bytes != size) return error.InvalidResponse;
    return zabi.udp_ownership.Mapping.attach(record.fds[0], expected_count, resp.incarnation) catch return error.InvalidResponse;
}

pub fn supportsUdpAuto() bool {
    return udp_auto_supported.load(.acquire);
}

test "ipc_client: automatic UDP bind does not probe an older daemon" {
    const old_state = runtime.init_state.load(.acquire);
    const old_capability = udp_auto_supported.load(.acquire);
    defer {
        runtime.init_state.store(old_state, .release);
        udp_auto_supported.store(old_capability, .release);
    }
    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    udp_auto_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, @import("udp.zig").udpOpenAuto());
}

// 普通 tmpfs 文件即可覆盖客户端真实 open/statx/mmap，不依赖 hugepage。
// O_EXCL 先占名，绝不截断或清理其他测试/进程的文件。
fn testRegisteredPool(tag: []const u8, version: u32) !zabi.shm_pool.ShmPool {
    var path_buf: [128:0]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&path_buf, "/dev/shm/zlcore-ipc-{d}-{s}-v{d}", .{ std.os.linux.getpid(), tag, version });
    const raw = std.os.linux.open(path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (std.os.linux.errno(raw) != .SUCCESS) return error.TestPoolCreateFailed;
    defer _ = std.os.linux.close(@intCast(raw));
    errdefer _ = std.os.linux.unlink(path);
    return zabi.shm_pool.ShmPool.createOrOpenWithControlCapacity(path, 8, 64, 8, if (version == 1) 32768 else 65536, version, true);
}

fn testRegisterResponse(pool: *const zabi.shm_pool.ShmPool) RegisterAppResp {
    const base = @intFromPtr(pool.header);
    var resp = RegisterAppResp{
        .status = 0,
        .hugepage_path = @splat(0),
        .pool_size = pool.header.pool_size,
        .rx_ring_offset = @intFromPtr(pool.rx_ring.ptr) - base,
        .tx_ring_offset = @intFromPtr(pool.tx_ring.ptr) - base,
        .control_shm_offset = @intFromPtr(pool.control_shm) - base,
        .control_shm_size = zabi.AppControlShm.calculateTotalSize(pool.control_shm.ring_capacity),
        .negotiated_abi_version = pool.control_shm.abi_version,
        .negotiated_ring_capacity = pool.control_shm.ring_capacity,
    };
    @memcpy(resp.hugepage_path[0..pool.hugepage_path.len], pool.hugepage_path);
    return resp;
}

const TestShmSnapshot = struct {
    globals: shm.ShmContext,
    default_context: shm.ShmContext,

    fn capture() TestShmSnapshot {
        var globals: shm.ShmContext = .{};
        globals.syncFromGlobals();
        return .{ .globals = globals, .default_context = shm.default_context };
    }

    fn expectUnchanged(self: TestShmSnapshot) !void {
        const after = capture();
        // 比较指针身份（不解引用可能失效的旧指针），也覆盖数量与 UMEM 状态。
        try std.testing.expect(std.meta.eql(self.globals, after.globals));
        try std.testing.expect(std.meta.eql(self.default_context, after.default_context));
    }
};

const TestProcResources = struct {
    fds: usize,
    mappings: usize,

    fn capture(path: []const u8) !TestProcResources {
        const dir = std.c.opendir("/proc/self/fd") orelse return error.TestProcOpenFailed;
        var fds: usize = 0;
        {
            defer _ = std.c.closedir(dir);
            while (std.c.readdir(dir)) |entry| {
                const name = std.mem.sliceTo(&entry.name, 0);
                if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..")) fds += 1;
            }
        }
        const raw = std.os.linux.open("/proc/self/maps", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (std.os.linux.errno(raw) != .SUCCESS) return error.TestProcOpenFailed;
        const fd: i32 = @intCast(raw);
        defer _ = std.os.linux.close(fd);
        var contents: [256 * 1024]u8 = undefined;
        var used: usize = 0;
        while (true) {
            // 不允许截断后误报“无泄漏”。
            if (used == contents.len) return error.TestMapsTooLarge;
            const n = std.os.linux.read(fd, contents[used..].ptr, contents.len - used);
            if (std.os.linux.errno(n) != .SUCCESS) return error.TestProcReadFailed;
            if (n == 0) break;
            used += n;
        }
        var mappings: usize = 0;
        var lines = std.mem.splitScalar(u8, contents[0..used], '\n');
        while (lines.next()) |line| {
            if (std.mem.endsWith(u8, line, path)) mappings += 1;
        }
        return .{ .fds = fds, .mappings = mappings };
    }
};

fn testRejectedMapping(resp: RegisterAppResp, path: []const u8, expected: anyerror) !void {
    const before = try TestProcResources.capture(path);
    const snapshot = TestShmSnapshot.capture();
    for (0..8) |_| {
        if (mapRegisteredPool(resp)) |mapped| {
            std.posix.munmap(mapped.memory);
            return error.TestUnexpectedResult;
        } else |err| {
            try std.testing.expectEqual(expected, err);
        }
        try std.testing.expectEqual(before, try TestProcResources.capture(path));
        try snapshot.expectUnchanged();
    }
}

test "ipc_client: registered v1 and v2 files map creator regions without publishing globals" {
    for ([_]u32{ 1, 2 }) |version| {
        var pool = try testRegisteredPool("valid", version);
        defer pool.close();
        defer pool.unlink();
        const resp = testRegisterResponse(&pool);
        const before = try TestProcResources.capture(pool.hugepage_path);
        try std.testing.expectEqual(@as(usize, 1), before.mappings);
        const snapshot = TestShmSnapshot.capture();
        {
            const mapped = try mapRegisteredPool(resp);
            defer std.posix.munmap(mapped.memory);
            try std.testing.expectEqual(pool.mapped_size, mapped.memory.len);
            try std.testing.expect(mapped.memory.ptr != @as([*]u8, @ptrCast(pool.header)));
            const after = try TestProcResources.capture(pool.hugepage_path);
            try std.testing.expectEqual(before.fds, after.fds);
            try std.testing.expectEqual(before.mappings + 1, after.mappings);
            // 期望来自 creator 的实际指针，不用被测 helper 的偏移自证。
            const base = @intFromPtr(pool.header);
            inline for (.{ "rx_ring", "tx_ring", "ref_counts", "free_stack", "lend_stack", "accept_ring", "close_ring", "udp_rx_ring", "buffers" }) |field| {
                try std.testing.expectEqual(@intFromPtr(@field(pool, field).ptr) - base, @field(mapped.regions, field));
            }
            try std.testing.expectEqual(@intFromPtr(pool.control_shm) - base, mapped.regions.control_shm);
            const control: *const zabi.AppControlShm = @ptrCast(@alignCast(mapped.memory[resp.control_shm_offset..].ptr));
            try std.testing.expectEqual(version, control.abi_version);
            try std.testing.expectEqual(pool.control_shm.ring_capacity, control.ring_capacity);
            // 双向可见性证明重新打开的是同一 backing，而非匿名/缓存映射。
            pool.buffers[0] = 0x5a;
            const buffer_offset = @intFromPtr(pool.buffers.ptr) - base;
            try std.testing.expectEqual(@as(u8, 0x5a), mapped.memory[buffer_offset]);
            mapped.memory[buffer_offset + 1] = 0xa5;
            try std.testing.expectEqual(@as(u8, 0xa5), pool.buffers[1]);
            try snapshot.expectUnchanged();
        }
        try std.testing.expectEqual(before, try TestProcResources.capture(pool.hugepage_path));
    }
}

test "ipc_client: malformed registered files and responses leave no fd mapping or global changes" {
    for ([_]u32{ 1, 2 }) |version| {
        var pool = try testRegisteredPool("invalid", version);
        defer pool.close();
        defer pool.unlink();
        const resp = testRegisterResponse(&pool);
        inline for (.{
            .{ "layout_hash", 0, error.LayoutMismatch },
            .{ "layout_hash", pool.header.layout_hash ^ 1, error.LayoutMismatch },
            .{ "pool_size", pool.header.pool_size - 1, error.SizeMismatch },
            .{ "ring_capacity", 0, error.InvalidRingCapacity },
            .{ "ring_capacity", 6, error.InvalidRingCapacity },
            .{ "ring_mask", 0, error.RingParamMismatch },
            .{ "sub_ring_capacity", 0, error.RingParamMismatch },
            .{ "lifecycle_ring_mask", 0, error.RingParamMismatch },
            .{ "udp_sub_ring_mask", 0, error.RingParamMismatch },
        }) |case| {
            const saved = @field(pool.header, case[0]);
            defer @field(pool.header, case[0]) = saved;
            @field(pool.header, case[0]) = @intCast(case[1]);
            try testRejectedMapping(resp, pool.hugepage_path, case[2]);
        }
        inline for (.{
            .{ "pool_size", 0, error.ShmTooSmall },
            .{ "pool_size", resp.pool_size - 1, error.SizeMismatch },
            .{ "pool_size", resp.pool_size + 1, error.ShmTooSmall },
            .{ "rx_ring_offset", resp.pool_size, error.InvalidPoolOffsets },
            .{ "rx_ring_offset", resp.rx_ring_offset + 1, error.InvalidPoolOffsets },
            .{ "tx_ring_offset", std.math.maxInt(u64), error.InvalidPoolOffsets },
            .{ "tx_ring_offset", resp.tx_ring_offset + 1, error.InvalidPoolOffsets },
            .{ "control_shm_offset", resp.pool_size, error.InvalidPoolOffsets },
            .{ "control_shm_offset", resp.control_shm_offset + 1, error.InvalidPoolOffsets },
            .{ "control_shm_size", std.math.maxInt(u64), error.InvalidPoolOffsets },
            .{ "control_shm_size", resp.control_shm_size - 1, error.InvalidPoolOffsets },
            .{ "negotiated_abi_version", 3, error.InvalidControlHeader },
            .{ "negotiated_ring_capacity", 3, error.InvalidRingCapacity },
        }) |case| {
            var bad = resp;
            @field(bad, case[0]) = @intCast(case[1]);
            try testRejectedMapping(bad, pool.hugepage_path, case[2]);
        }
        // 合法版本/容量也必须与文件内控制头匹配。
        inline for (.{ "abi_version", "ring_capacity", "ring_mask" }) |field| {
            const saved = @field(pool.control_shm, field);
            defer @field(pool.control_shm, field) = saved;
            @field(pool.control_shm, field) = if (std.mem.eql(u8, field, "abi_version")) 3 - version else saved / 2;
            try testRejectedMapping(resp, pool.hugepage_path, error.InvalidControlHeader);
        }
        for (0..3) |path_case| {
            var bad = resp;
            switch (path_case) {
                0 => bad.hugepage_path = @splat(0),
                1 => bad.hugepage_path[0] = '.',
                else => bad.hugepage_path = @splat('/'),
            }
            try testRejectedMapping(bad, pool.hugepage_path, error.InvalidPoolPath);
        }
        // 最后缩到零；此后不再访问 creator 映射，避免测试本身触发 SIGBUS。
        try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.ftruncate(pool.fd, 0)));
        try testRejectedMapping(resp, pool.hugepage_path, error.ShmTooSmall);
    }
}

test "ipc client: registration response enforces descriptor ownership and count" {
    const Factory = struct {
        fn record(status: i32, count: u8) !ipc.IpcRecord {
            var result = ipc.IpcRecord{
                .header = .{ .msg_type = .register_app, .len = @sizeOf(RegisterAppResp) },
                .payload_len = @sizeOf(RegisterAppResp),
            };
            errdefer result.closeFds();
            var response = std.mem.zeroes(RegisterAppResp);
            response.status = status;
            @memcpy(result.payload[0..@sizeOf(RegisterAppResp)], std.mem.asBytes(&response));
            while (result.fd_count < count) {
                const raw = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
                if (std.os.linux.errno(raw) != .SUCCESS) return error.EventfdFailed;
                result.fds[result.fd_count] = @intCast(raw);
                result.fd_count += 1;
            }
            return result;
        }
    };
    for ([_]struct { status: i32, count: u8 }{
        .{ .status = 0, .count = 1 },
        .{ .status = 0, .count = 3 },
        .{ .status = -1, .count = 2 },
    }) |case| {
        var record = try Factory.record(case.status, case.count);
        const fds = record.fds;
        var rx: i32 = 111;
        var tx: i32 = 222;
        try std.testing.expectError(error.InvalidResponse, decodeCommandResponse(RegisterAppResp, .register_app, &record, &rx, &tx));
        try std.testing.expectEqual(@as(i32, -1), rx);
        try std.testing.expectEqual(@as(i32, -1), tx);
        record.closeFds();
        for (fds[0..case.count]) |fd| try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0)));
    }
    var legacy = try Factory.record(0, 0);
    defer legacy.closeFds();
    var legacy_rx: i32 = 111;
    var legacy_tx: i32 = 222;
    _ = try decodeCommandResponse(RegisterAppResp, .register_app, &legacy, &legacy_rx, &legacy_tx);
    try std.testing.expectEqual(@as(i32, -1), legacy_rx);
    try std.testing.expectEqual(@as(i32, -1), legacy_tx);
    var success = try Factory.record(0, 2);
    defer success.closeFds();
    var rx: i32 = -1;
    var tx: i32 = -1;
    _ = try decodeCommandResponse(RegisterAppResp, .register_app, &success, &rx, &tx);
    try std.testing.expectEqual(@as(u8, 0), success.fd_count);
    try std.testing.expect(rx >= 0 and tx >= 0 and rx != tx);
    _ = std.os.linux.close(rx);
    _ = std.os.linux.close(tx);
    var failure = try Factory.record(-1, 0);
    defer failure.closeFds();
    _ = try decodeCommandResponse(RegisterAppResp, .register_app, &failure, &rx, &tx);
    try std.testing.expectEqual(@as(i32, -1), rx);
    try std.testing.expectEqual(@as(i32, -1), tx);
}

test "ipc client: unsolicited descriptors stay owned by the record" {
    const raw_a = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(raw_a) != .SUCCESS) return error.EventfdFailed;
    const fd_a: i32 = @intCast(raw_a);
    const raw_b = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(raw_b) != .SUCCESS) {
        _ = std.os.linux.close(fd_a);
        return error.EventfdFailed;
    }
    const fd_b: i32 = @intCast(raw_b);
    var record = ipc.IpcRecord{ .header = .{ .msg_type = .get_dns_config, .len = @sizeOf(zabi.ipc.GetDnsConfigResp) }, .payload_len = @sizeOf(zabi.ipc.GetDnsConfigResp), .fd_count = 2 };
    defer record.closeFds();
    record.fds[0] = fd_a;
    record.fds[1] = fd_b;
    @memset(record.payload[0..record.payload_len], 0);
    try std.testing.expectError(error.InvalidResponse, decodeCommandResponse(zabi.ipc.GetDnsConfigResp, .get_dns_config, &record, null, null));
    record.closeFds();
    try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(fd_a, std.os.linux.F.GETFD, 0)));
    try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(fd_b, std.os.linux.F.GETFD, 0)));
}

test "ipc client: ownership prepare refuses an unadvertised command" {
    const old_state = runtime.init_state.load(.acquire);
    const old_supported = udp_ownership_prepare_supported.load(.acquire);
    defer {
        runtime.init_state.store(old_state, .release);
        udp_ownership_prepare_supported.store(old_supported, .release);
    }
    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    udp_ownership_prepare_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, prepareUdpOwnership());
}

test "ipc client: ownership response checks metadata and transfers exactly one fd" {
    var source = try zabi.udp_ownership.Mapping.create(8);
    defer source.deinit();
    const duplicate_raw = std.os.linux.fcntl(source.fd, std.os.linux.F.DUPFD_CLOEXEC, 0);
    if (std.os.linux.errno(duplicate_raw) != .SUCCESS) return error.TestDuplicateFailed;
    var record = ipc.IpcRecord{
        .header = .{ .msg_type = .prepare_udp_ownership, .len = @sizeOf(zabi.ipc.PrepareUdpOwnershipResp) },
        .payload_len = @sizeOf(zabi.ipc.PrepareUdpOwnershipResp),
        .fd_count = 1,
    };
    defer record.closeFds();
    record.fds[0] = @intCast(duplicate_raw);
    var response = zabi.ipc.PrepareUdpOwnershipResp{
        .entry_count = 8,
        .mapped_bytes = source.memory.len,
        .incarnation = source.table.header.pool_incarnation,
    };
    @memcpy(record.payload[0..@sizeOf(@TypeOf(response))], std.mem.asBytes(&response));
    record.fd_count = 0;
    try std.testing.expectError(error.InvalidResponse, decodePreparedUdpOwnership(&record, 8));
    record.fd_count = 1;
    response.version = 2;
    @memcpy(record.payload[0..@sizeOf(@TypeOf(response))], std.mem.asBytes(&response));
    try std.testing.expectError(error.InvalidResponse, decodePreparedUdpOwnership(&record, 8));
    response.version = 1;
    response.mapped_bytes -= 1;
    @memcpy(record.payload[0..@sizeOf(@TypeOf(response))], std.mem.asBytes(&response));
    try std.testing.expectError(error.InvalidResponse, decodePreparedUdpOwnership(&record, 8));
    response.mapped_bytes += 1;
    @memcpy(record.payload[0..@sizeOf(@TypeOf(response))], std.mem.asBytes(&response));
    try std.testing.expectError(error.InvalidResponse, decodePreparedUdpOwnership(&record, 7));
    response.incarnation[0] ^= 1;
    @memcpy(record.payload[0..@sizeOf(@TypeOf(response))], std.mem.asBytes(&response));
    try std.testing.expectError(error.InvalidResponse, decodePreparedUdpOwnership(&record, 8));
    response.incarnation[0] ^= 1;
    @memcpy(record.payload[0..@sizeOf(@TypeOf(response))], std.mem.asBytes(&response));
    var received = try decodePreparedUdpOwnership(&record, 8);
    defer received.deinit();
    record.closeFds();
    const generation = try (try source.table.cell(1)).begin();
    try (try source.table.cell(1)).publish(generation);
    try (try received.table.cell(1)).claim(generation);
    try (try received.table.cell(1)).release(generation);
}

test "ipc client: ownership activate refuses an unadvertised command" {
    const old_state = runtime.init_state.load(.acquire);
    const old_supported = udp_ownership_prepare_supported.load(.acquire);
    defer {
        runtime.init_state.store(old_state, .release);
        udp_ownership_prepare_supported.store(old_supported, .release);
    }
    runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    udp_ownership_prepare_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, activateUdpOwnership([_]u8{0} ** 16));
}

test "ipc client: ownership requires both prepare and activate capabilities" {
    const ownership_caps = zabi.ipc.NEG_CAP_UDP_OWNERSHIP_PREPARE | zabi.ipc.NEG_CAP_UDP_OWNERSHIP_ACTIVATE;
    const prepare_only = zabi.ipc.NEG_CAP_UDP_OWNERSHIP_PREPARE;
    const activate_only = zabi.ipc.NEG_CAP_UDP_OWNERSHIP_ACTIVATE;
    try std.testing.expectError(error.UnsupportedUdpOwnershipProtocol, requireUdpOwnershipCapabilities(0));
    try std.testing.expectError(error.UnsupportedUdpOwnershipProtocol, requireUdpOwnershipCapabilities(prepare_only));
    try std.testing.expectError(error.UnsupportedUdpOwnershipProtocol, requireUdpOwnershipCapabilities(activate_only));
    try requireUdpOwnershipCapabilities(ownership_caps);
}
