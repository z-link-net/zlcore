//! 面向 daemon 的控制面 IPC 客户端（注册、监听与命令派发）。
const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;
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

var g_atfork_registered: std.atomic.Value(bool) = .init(false);

const MAX_FORK_CONTEXTS = 8;
var fork_context_slots: [MAX_FORK_CONTEXTS]std.atomic.Value(usize) = [_]std.atomic.Value(usize){std.atomic.Value(usize).init(0)} ** MAX_FORK_CONTEXTS;

fn registerForkContext(zlctx: *ZlstackContext) void {
    const raw = @intFromPtr(zlctx);
    for (&fork_context_slots) |*slot| {
        const current = slot.load(.acquire);
        if (current == raw) return;
        if (current == 0 and slot.cmpxchgStrong(0, raw, .acq_rel, .acquire) == null) return;
    }
}

fn unregisterForkContext(zlctx: *ZlstackContext) void {
    const raw = @intFromPtr(zlctx);
    for (&fork_context_slots) |*slot| {
        if (slot.load(.acquire) == raw) {
            _ = slot.cmpxchgStrong(raw, 0, .acq_rel, .acquire);
            return;
        }
    }
}

fn atforkPrepare() callconv(.c) void {
    for (&fork_context_slots) |*slot| {
        const raw = slot.load(.acquire);
        if (raw != 0) runtime.lockControlMutexIn(@as(*ZlstackContext, @ptrFromInt(raw)).runtime_ctx, "atforkPrepare");
    }
}

fn atforkParent() callconv(.c) void {
    for (&fork_context_slots) |*slot| {
        const raw = slot.load(.acquire);
        if (raw != 0) @as(*ZlstackContext, @ptrFromInt(raw)).runtime_ctx.control_mutex.unlock();
    }
}

fn atforkChild() callconv(.c) void {
    for (&fork_context_slots) |*slot| {
        const raw = slot.load(.acquire);
        if (raw != 0) {
            const zlctx: *ZlstackContext = @ptrFromInt(raw);
            zlctx.runtime_ctx.control_mutex.unlock();
            zlctx.shm_ctx.abandonForkMappings();
        }
    }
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

// Task 7.2: connect / resolveHost / mapIpcError 已移至 ipc_client_conn.zig
const __ipc_client_conn = @import("ipc_client_conn.zig");
const __ipc_client_accept = @import("ipc_client_accept.zig");

const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;

/// 应用侧 IPC UDS 路径：与 zlstackd 的 ZLSTACK_IPC_PATH 保持一致，
/// 默认沿用历史约定 /var/run/zlstack.sock。
fn ipcSocketPath() []const u8 {
    // 空串视为未设置，回退历史默认路径：避免 getenv 返回 "" 时拼出空 socket 路径直接连接失败。
    if (std.c.getenv(zabi.contract.paths.env_app_ipc)) |ptr| {
        const span = std.mem.span(ptr);
        if (span.len != 0) return span;
    }
    return defaultIpcPath();
}

/// 来自契约清单的规范默认 App IPC 路径。
pub fn defaultIpcPath() []const u8 {
    return zabi.contract.paths.app_ipc;
}

/// 覆盖 App IPC 路径的环境变量名。
pub const ipc_path_env = zabi.contract.paths.env_app_ipc;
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

/// 全局唯一在途命令槽位（0 = 空闲）（P3-15）。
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
/// 无锁窥视：仅供 poll/pump 判断当前是否有在途命令，不要据此写 *pending。
pub inline fn peekInFlightIn(ipc_ctx: *ipc.IpcContext) ?*PendingCommand {
    const raw = ipc_ctx.in_flight_slot.load(.acquire);
    if (raw == 0) return null;
    return @ptrFromInt(raw);
}

pub inline fn peekInFlight() ?*PendingCommand {
    return peekInFlightIn(&ipc.default_ipc);
}

/// 占用在途槽位；已被占用返回 false，由调用方按 NotConnected/WouldBlock 处理。
pub fn claimInFlightIn(ipc_ctx: *ipc.IpcContext, pending: *PendingCommand) bool {
    return ipc_ctx.in_flight_slot.cmpxchgStrong(0, @intFromPtr(pending), .acq_rel, .acquire) == null;
}

pub fn claimInFlight(pending: *PendingCommand) bool {
    return claimInFlightIn(&ipc.default_ipc, pending);
}

pub fn releaseInFlightIn(ipc_ctx: *ipc.IpcContext) void {
    ipc_ctx.in_flight_slot.store(0, .release);
}

pub fn releaseInFlight() void {
    releaseInFlightIn(&ipc.default_ipc);
}

var test_pending_command: PendingCommand = undefined;

fn registerAppOnFdIn(zlctx: *ZlstackContext, fd: i32, pid: i32, worker_count: u32, deadline_ms: ?u64) !RegisterAppResp {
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
        // Stage3-①: 请求 per-worker RX 唤醒 eventfd（旧 daemon 忽略更高版本值，
        // peer_passthrough_v2 判定为 >=3 仍然成立）。
        // D1.6: 同时请求 ABI v5 以协商 Shard-Direct 独立 region；旧 daemon 忽略更高版本。
        .requested_abi_version = zabi.ipc.ABI_VERSION_REQUEST_SHARD_DIRECT,
    };
    return issueIpcCommandWithDeadlineIn(zlctx, fd, RegisterAppResp, .register_app, req, &zlctx.ipc_ctx.app_rx_eventfd, &zlctx.ipc_ctx.app_tx_eventfd, deadline_ms);
}

fn registerAppOnFd(fd: i32, pid: i32, worker_count: u32, deadline_ms: ?u64) !RegisterAppResp {
    return registerAppOnFdIn(default_zlstack_context, fd, pid, worker_count, deadline_ms);
}

pub fn closeIpcConnection() void {
    closeIpcConnectionWithCauseIn(default_zlstack_context, .lost);
}

pub fn closeIpcConnectionIn(zlctx: *ZlstackContext) void {
    closeIpcConnectionWithCauseIn(zlctx, .lost);
}

pub fn closeIpcConnectionGracefully() void {
    closeIpcConnectionWithCauseIn(default_zlstack_context, .graceful);
}

pub const CloseCause = enum { lost, graceful };

pub fn markIpcClosedIn(runtime_ctx: *runtime.RuntimeContext, cause: CloseCause) bool {
    // 在关闭 fd 前发布终止状态，使被自身 close 唤醒的
    // 轮询者不会误判为 daemon 断开。此前真正的
    // 断开仍保留 session_lost 及其诊断计数。
    const next_state: runtime.InitState = if (cause == .graceful) .closed else .session_lost;
    const changed = runtime_ctx.init_state.cmpxchgStrong(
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

pub fn markIpcClosed(cause: CloseCause) bool {
    return markIpcClosedIn(&runtime.default_runtime, cause);
}

fn closeIpcConnectionWithCauseIn(zlctx: *ZlstackContext, cause: CloseCause) void {
    zlctx.ipc_ctx.close_mutex.lock();
    defer zlctx.ipc_ctx.close_mutex.unlock();
    if (markIpcClosedIn(zlctx.runtime_ctx, cause)) {
        std.log.err("ZLCORE_SESSION_LOST: main UDS closed; control plane disabled until process restart", .{});
    }
    // P1-OPT: 关闭所有 UDS 连接。
    for (zlctx.ipc_ctx.ipc_connections[0..zlctx.ipc_ctx.ipc_connection_count]) |*c| {
        if (c.uds_fd >= 0) {
            ipc.epollDelIn(zlctx.ipc_ctx, c.uds_fd);
            _ = std.os.linux.close(c.uds_fd);
        }
        c.uds_fd = -1;
        c.ipc_connected = false;
        if (c.backend_epoll_fd >= 0 and c.backend_epoll_fd != zlctx.ipc_ctx.backend_epoll_fd) {
            _ = std.os.linux.close(c.backend_epoll_fd);
        }
        if (c.queue_eventfd >= 0 and c.queue_eventfd != zlctx.ipc_ctx.queue_eventfd) {
            _ = std.os.linux.close(c.queue_eventfd);
        }
    }
    if (zlctx.ipc_ctx.backend_epoll_fd >= 0) zlctx.ipc_ctx.retired_primary_epoll = zlctx.ipc_ctx.backend_epoll_fd;
    if (zlctx.ipc_ctx.queue_eventfd >= 0) zlctx.ipc_ctx.retired_primary_queue = zlctx.ipc_ctx.queue_eventfd;
    zlctx.ipc_ctx.uds_fd = -1;
    zlctx.ipc_ctx.backend_epoll_fd = -1;
    zlctx.ipc_ctx.queue_eventfd = -1;
    zlctx.ipc_ctx.ipc_connected = false;
    zlctx.ipc_ctx.ipc_connection_count = 0;
    // 命令所有者在自己的 defer 中丢弃待处理响应。
    // 在此访问该线程栈会与其完成过程竞争。
    zlctx.releaseShardDirect();
    _ = shm.shmDrainLocalMagazine();
}

fn closeIpcConnectionWithCause(cause: CloseCause) void {
    closeIpcConnectionWithCauseIn(default_zlstack_context, cause);
}

fn releaseWorkerEpollsIn(worker_ctx: *worker_epoll.WorkerContext) void {
    for (&worker_ctx.states) |*ws| {
        if (ws.epoll_fd >= 0) _ = std.os.linux.close(ws.epoll_fd);
        if (ws.queue_eventfd >= 0) _ = std.os.linux.close(ws.queue_eventfd);
        ws.epoll_fd = -1;
        ws.queue_eventfd = -1;
        ws.event_queue.deinit(std.heap.c_allocator);
        ws.event_queue = .empty;
        ws.event_head = 0;
    }
}

fn releaseWorkerEpolls() void {
    releaseWorkerEpollsIn(&worker_epoll.default_worker_context);
}

/// 仅由 SDK 在所有轮询及其他 IPC 调用方静默后调用。
/// 调用方持有的活动借出会使本地映射保留到进程退出。
pub fn destroyQuiescedRuntimeIn(zlctx: *ZlstackContext, release_mappings: bool) void {
    destroyQuiescedRuntimeInWithUdp(zlctx, &udp.default_udp_table, release_mappings);
}

/// 显式 UDP 表版本：多实例调用方传入自己的 UdpTableContext。
pub fn destroyQuiescedRuntimeInWithUdp(zlctx: *ZlstackContext, udp_table: *udp.UdpTableContext, release_mappings: bool) void {
    unregisterForkContext(zlctx);
    if (zlctx.runtime_ctx.isReady()) _ = shm.shmDrainLocalMagazine();
    closeIpcConnectionWithCauseIn(zlctx, .graceful);
    zlctx.ipc_ctx.close_mutex.lock();

    conn.closeQuiescedSocketsIn(zlctx.conn_ctx);
    udp.closeQuiescedSocketsIn(udp_table);
    releaseWorkerEpollsIn(zlctx.worker_ctx);
    if (zlctx.ipc_ctx.retired_primary_epoll >= 0) _ = std.os.linux.close(zlctx.ipc_ctx.retired_primary_epoll);
    if (zlctx.ipc_ctx.retired_primary_queue >= 0) _ = std.os.linux.close(zlctx.ipc_ctx.retired_primary_queue);
    zlctx.ipc_ctx.retired_primary_epoll = -1;
    zlctx.ipc_ctx.retired_primary_queue = -1;
    // 先释放锁再 deinit：deinit 会把 close_mutex 一起复位。
    zlctx.ipc_ctx.close_mutex.unlock();
    zlctx.ipc_ctx.deinit();

    if (!release_mappings) return;
    zlctx.shm_ctx.deinit(true);
}

pub fn destroyQuiescedRuntime(release_mappings: bool) void {
    destroyQuiescedRuntimeIn(default_zlstack_context, release_mappings);
}

/// 显式聚合上下文拆除入口。
pub fn destroyQuiescedRuntimeWithContext(zlctx: *ZlstackContext, release_mappings: bool) void {
    destroyQuiescedRuntimeIn(zlctx, release_mappings);
}

fn rollbackPreReadyInitIn(zlctx: *ZlstackContext) void {
    unregisterForkContext(zlctx);
    // 在 runtime 发布 .ready 之前，任何 worker 都不得使用这些全局。
    releaseWorkerEpollsIn(zlctx.worker_ctx);
    zlctx.ipc_ctx.deinit();
    if (peekInFlightIn(zlctx.ipc_ctx)) |pending| pending.discardResponse();
}

fn rollbackPreReadyInit() void {
    rollbackPreReadyInitIn(default_zlstack_context);
}

pub const RegisteredPoolMapping = struct {
    memory: []align(std.heap.page_size_min) u8,
    regions: zabi.shm_pool.ShmPool.PoolRegionOffsets,
};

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
    return initRuntimeWithRegistrationDeadlineIn(default_zlstack_context, null);
}

/// 显式聚合上下文入口：调用方持有 ZlstackContext 时使用。
pub fn initRuntimeWithContext(zlctx: *ZlstackContext) !void {
    return initRuntimeWithRegistrationDeadlineIn(zlctx, null);
}

/// 使用 CLOCK_MONOTONIC 限制初始注册响应的等待时间。
/// 超时的注册会在其他调用方重试前回滚。
pub fn initRuntimeWithRegistrationDeadlineIn(zlctx: *ZlstackContext, deadline_ms: ?u64) !void {
    try ensureAtForkRegistered();
    registerForkContext(zlctx);
    var waited_for_initializer = false;
    while (true) {
        if (deadline_ms) |deadline| _ = try remainingIpcWaitMs(deadline, monotonicMillis());
        const raw_state = zlctx.runtime_ctx.init_state.load(.acquire);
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
                if (zlctx.runtime_ctx.init_state.cmpxchgStrong(raw_state, @intFromEnum(runtime.InitState.initing), .acq_rel, .acquire) == null) break;
            },
        }
    }
    errdefer {
        rollbackPreReadyInitIn(zlctx);
        zlctx.runtime_ctx.init_state.store(@intFromEnum(runtime.InitState.failed), .release);
    }

    runtime.loadRuntimeConfigIn(zlctx.runtime_ctx, std.heap.c_allocator);

    // 在分配前初始化固定数组，使回滚可以安全地
    // 反初始化每个条目，包括尚未预留容量的条目。
    for (0..128) |i| {
        zlctx.worker_ctx.states[i] = .{
            .event_queue = .empty,
            .mutex = .{},
            .wait_mutex = .{},
        };
    }
    for (0..128) |i| {
        // 预分配事件队列容量，避免高并发 accept/recv_ready 突发下每次
        // append 触发 realloc；OOM由外层事务回滚并返回给调用方。
        zlctx.worker_ctx.states[i].event_queue = try std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 4096);
    }

    // 创建主 UDS 连接（用于 register_app + 控制面消息）。
    zlctx.ipc_ctx.uds_fd = ipc.connectUnixSeqpacket(zlctx.socket_path orelse ipcSocketPath()) catch |err| {
        std.log.err("initRuntime: connect to zlstackd failed: {any}", .{err});
        return err;
    };
    ipc.createBackendPollerIn(zlctx.ipc_ctx) catch |err| {
        std.log.err("initRuntime: backend epoll setup failed: {any}", .{err});
        return err;
    };
    zlctx.ipc_ctx.ipc_connected = true;
    worker_epoll.ensureWorkerEpollsIn(zlctx.worker_ctx);

    // P1-OPT: 创建附加 UDS 连接（用于并行 accept_conn IPC）。
    // 每个连接被 zlstackd 分配到不同 UDS worker（按 fd 哈希），
    // 实现跨 worker 并行 IPC 消息处理。
    zlctx.ipc_ctx.ipc_connections[0] = .{ .uds_fd = zlctx.ipc_ctx.uds_fd, .ipc_connected = true, .backend_epoll_fd = zlctx.ipc_ctx.backend_epoll_fd, .queue_eventfd = zlctx.ipc_ctx.queue_eventfd };
    zlctx.ipc_ctx.ipc_connection_count = 1;
    const extra_conns = @min(ipc.MAX_IPC_CONNECTIONS - 1, 3);
    for (1..extra_conns + 1) |i| {
        const extra_fd = ipc.connectUnixSeqpacket(zlctx.socket_path orelse ipcSocketPath()) catch |err| {
            std.log.warn("initRuntime: extra UDS connection {} failed: {any}, continuing with {} connections", .{ i, err, i });
            break;
        };
        zlctx.ipc_ctx.ipc_connections[i] = .{ .uds_fd = extra_fd, .ipc_connected = true };
        ipc.createConnectionEpoll(&zlctx.ipc_ctx.ipc_connections[i]) catch |err| {
            std.log.warn("initRuntime: extra connection {} epoll failed: {any}, continuing", .{ i, err });
            _ = std.os.linux.close(extra_fd);
            zlctx.ipc_ctx.ipc_connections[i] = .{};
            break;
        };
        zlctx.ipc_ctx.ipc_connection_count = i + 1;
        std.log.info("initRuntime: extra UDS connection {} created, fd={}", .{ i, extra_fd });
    }

    // 控制互斥锁只覆盖同步 register_app 命令。
    // 下方的 SHM 池打开/mmap 与本地环指针设置是进程内
    // 工作；跨这些操作持锁会阻塞主线程启动期间的
    // listenOnAllShards 调用。
    const resp = blk: {
        runtime.lockControlMutexIn(zlctx.runtime_ctx, "initRuntime.register_app");
        defer zlctx.runtime_ctx.control_mutex.unlock();
        break :blk registerAppOnFdIn(zlctx, zlctx.ipc_ctx.uds_fd, std.os.linux.getpid(), @intCast(zlctx.runtime_ctx.worker_count), deadline_ms) catch |err| {
            std.log.err("initRuntime: register app failed: {any}", .{err});
            return err;
        };
    };

    if (resp.status != 0) {
        std.log.err("initRuntime: register app failed, status: {d}", .{resp.status});
        return error.RegisterAppFailed;
    }

    worker_epoll.registerAppRxEventfdInWorkerEpollsIn(zlctx.worker_ctx);

    const mapped = try mapRegisteredPool(resp);
    errdefer {
        zlctx.shm_ctx.deinit(false);
        std.posix.munmap(mapped.memory);
    }
    const reg = mapped.regions;
    const header: *shm.ShmPoolHeader = @ptrCast(@alignCast(mapped.memory.ptr));
    const base_addr = @intFromPtr(mapped.memory.ptr);
    const buffer_count = header.buffer_count;
    const max_lend_entries = reg.max_lend_entries;

    // 此后的指针发布不可失败；校验错误不会留下指向已撤销映射的全局状态。
    zlctx.shm_ctx.pool_header = header;
    const shard_count: usize = header.shard_count;
    zlctx.shm_ctx.shard_count = shard_count;
    zlctx.shm_ctx.rx_sub_rings = @as([*]zabi.shm_pool.ShmSubRing, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.rx_sub_rings)))))[0..shard_count].ptr;
    zlctx.shm_ctx.udp_rx_sub_rings = @as([*]zabi.shm_pool.ShmSubRing, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.udp_rx_sub_rings)))))[0..shard_count].ptr;

    zlctx.shm_ctx.rx_ring = @as([*]shm.ShmSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.rx_ring)))));
    zlctx.shm_ctx.tx_ring = @as([*]shm.ShmSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.tx_ring)))));
    zlctx.shm_ctx.ref_counts = @as([*]std.atomic.Value(u32), @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.ref_counts)))));
    zlctx.shm_ctx.free_stack = @as([*]u32, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.free_stack)))));
    zlctx.shm_ctx.lend_stack = @as([*]u64, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.lend_stack)))))[0..max_lend_entries];
    zlctx.shm_ctx.close_ring = @as([*]shm.ShmCloseSlot, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.close_ring)))));
    zlctx.shm_ctx.udp_rx_ring = @as([*]zabi.shm_pool.ShmUdpDesc, @ptrCast(@alignCast(@as([*]u8, @ptrFromInt(base_addr + reg.udp_rx_ring)))));
    zlctx.shm_ctx.buffers = @as([*]u8, @ptrFromInt(base_addr + reg.buffers));
    zlctx.shm_ctx.buffer_count = buffer_count;
    zlctx.shm_ctx.buffer_size = header.buffer_size;
    zlctx.shm_ctx.control_shm = @ptrCast(@alignCast(mapped.memory[reg.control_shm..].ptr));

    zlctx.ipc_ctx.dns_config_supported.store(resp.negotiated_capabilities & zabi.ipc.NEG_CAP_DNS_CONFIG != 0, .release);
    zlctx.ipc_ctx.udp_auto_supported.store(resp.negotiated_capabilities & zabi.ipc.NEG_CAP_UDP_AUTO != 0, .release);
    zlctx.ipc_ctx.peer_passthrough_supported.store(resp.negotiated_capabilities & zabi.ipc.NEG_CAP_PEER_PASSTHROUGH_V2 != 0, .release);
    zlctx.shm_ctx.registered_pool_memory = mapped.memory;
    if (resp.negotiated_capabilities & zabi.ipc.NEG_CAP_SHARD_DIRECT == 0) {
        std.log.err("initRuntime: daemon does not support shard-direct; legacy data path has been removed", .{});
        return error.NotSupported;
    }
    _ = attachShardDirectIn(zlctx, zlctx.ipc_ctx.uds_fd, deadline_ms) catch |err| {
        zlctx.releaseShardDirect();
        std.log.err("initRuntime: shard_direct attach failed: {any}", .{err});
        return err;
    };
    zlctx.runtime_ctx.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    // Task 5.1: 记录协商后的控制环 ABI 信息，便于运维诊断容量是否匹配预期
    if (zlctx.shm_ctx.control_shm != null) {
        std.log.info("SDK client initialized: pool_size={} MB, buffers={d}, control_ring abi=v{} cap={} caps=0x{x}", .{ resp.pool_size / (1024 * 1024), buffer_count, resp.negotiated_abi_version, resp.negotiated_ring_capacity, resp.negotiated_capabilities });
    } else {
        std.log.info("SDK client initialized: pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), buffer_count });
    }
}

pub fn initRuntimeWithRegistrationDeadline(deadline_ms: ?u64) !void {
    return initRuntimeWithRegistrationDeadlineIn(default_zlstack_context, deadline_ms);
}

/// D1.5/D1.6 客户端 attach：请求独立 Shard-Direct region、接收 memfd、校验并映射。
pub fn attachShardDirectIn(zlctx: *ZlstackContext, fd: i32, deadline_ms: ?u64) !zabi.ipc.ShardDirectAttachResp {
    if (!zlctx.ipc_ctx.ipc_connected or !isUdsFdIn(zlctx.ipc_ctx, fd)) return error.NotConnected;
    const req = zabi.ipc.ShardDirectAttachReq{};
    var region_fd: i32 = -1;
    const resp = try issueIpcCommandWithDeadlineIn(
        zlctx,
        fd,
        zabi.ipc.ShardDirectAttachResp,
        .shard_direct_attach,
        req,
        &region_fd,
        null,
        deadline_ms,
    );
    if (resp.status != @intFromEnum(zabi.Error.SUCCESS)) {
        if (region_fd >= 0) _ = std.os.linux.close(region_fd);
        return error.ShardDirectAttachFailed;
    }
    if (region_fd < 0 or resp.region_size == 0) {
        if (region_fd >= 0) _ = std.os.linux.close(region_fd);
        return error.InvalidResponse;
    }
    const mapped = std.os.linux.mmap(
        null,
        @intCast(resp.region_size),
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .SHARED },
        region_fd,
        0,
    );
    if (std.os.linux.errno(mapped) != .SUCCESS) {
        _ = std.os.linux.close(region_fd);
        return error.MmapFailed;
    }
    const mapped_ptr: [*]align(4096) u8 = @ptrFromInt(@as(usize, @bitCast(mapped)));
    const mapping = mapped_ptr[0..@intCast(resp.region_size)];
    const header: *zabi.shard_direct_shm.ShardDirectRegionHeader = @ptrCast(@alignCast(mapping.ptr));
    const layout = zabi.shard_direct_shm.validateHeader(header, mapping.len) catch |err| {
        std.posix.munmap(mapping);
        _ = std.os.linux.close(region_fd);
        return err;
    };
    if (layout.worker_count != resp.worker_count or
        layout.shard_count != resp.shard_count or
        layout.lane_count != @as(usize, @intCast(resp.lane_count)) or
        layout.ring_capacity != resp.ring_capacity or
        layout.slot_stride != resp.slot_stride or
        layout.total_size != @as(usize, @intCast(resp.region_size)) or
        layout.layout_hash != resp.layout_hash or
        layout.lanes_offset != @as(usize, @intCast(resp.lanes_offset)) or
        layout.slots_offset != @as(usize, @intCast(resp.slots_offset)))
    {
        std.posix.munmap(mapping);
        _ = std.os.linux.close(region_fd);
        return error.InvalidResponse;
    }
    zlctx.releaseShardDirect();
    zlctx.shard_direct_fd = region_fd;
    zlctx.shard_direct_mapping = mapping;
    zlctx.shard_direct_header = header;
    zlctx.shard_direct_layout = layout;
    zlctx.shm_ctx.shard_direct_region = mapping;
    zlctx.shm_ctx.shard_direct_header = header;
    zlctx.shm_ctx.shard_direct_layout = layout;
    return resp;
}

/// 检查 fd 是否属于任一 UDS 连接。
pub fn isUdsFdIn(ipc_ctx: *ipc.IpcContext, fd: i32) bool {
    if (fd == ipc_ctx.uds_fd) return true;
    for (ipc_ctx.ipc_connections[0..ipc_ctx.ipc_connection_count]) |c| {
        if (c.uds_fd == fd) return true;
    }
    return false;
}

pub fn isUdsFd(fd: i32) bool {
    return isUdsFdIn(&ipc.default_ipc, fd);
}

/// pumpIpc：排空主 UDS 连接（连接 0），派发异步事件并
/// 将同步响应路由到全局在途命令槽位（供非 accept IPC 使用）。
pub fn pumpIpcIn(zlctx: *ZlstackContext) !bool {
    if (!zlctx.ipc_ctx.ipc_connected or zlctx.ipc_ctx.uds_fd < 0) return error.NotConnected;
    var read_any = false;
    const fd = zlctx.ipc_ctx.uds_fd;
    while (try ipc.recvIpcRecordNonBlocking(fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            // 单条 async_event 入队失败不得中断整个 pumpIpc 批处理：否则该
            // UDS 连接上后续所有 async_event（accept_ready/recv_ready）都被
            // 丢弃，高并发建连时 accept_ready 事件链断裂（App 卡死）。
            event_queue.queueAsyncEventIn(zlctx, &record) catch {
                record.closeFds();
            };
            continue;
        }
        // 每条记录都重新窥视槽位：本轮 pump 期间槽位可能被占用或释放。
        const maybe_pending = peekInFlightIn(zlctx.ipc_ctx);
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

pub fn pumpIpc() !bool {
    return pumpIpcIn(default_zlstack_context);
}

/// pumpIpcOnConn —— 排空单个连接的 fd，并派发（P0-PERF）
/// 仅派发到该连接自身的待处理命令。
/// 并行 accept 路径用它避免跨连接响应路由。
fn pumpIpcOnConn(c: *ipc.IpcConnection, pending: *PendingCommand) !bool {
    const fd = c.uds_fd;
    if (fd < 0) return error.NotConnected;
    var read_any = false;
    while (try ipc.recvIpcRecordNonBlocking(fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            // 在 accept 连接上收到的异步事件会全局入队。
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

pub fn waitForIpcResponseIn(zlctx: *ZlstackContext, pending: *PendingCommand) !void {
    return waitForIpcResponseWithDeadlineIn(zlctx, pending, null);
}

pub fn waitForIpcResponse(pending: *PendingCommand) !void {
    return waitForIpcResponseIn(default_zlstack_context, pending);
}

fn monotonicMillis() u64 {
    return @intCast(runtime.monotonicNowMs());
}

fn remainingIpcWaitMs(deadline_ms: u64, now_ms: u64) !usize {
    if (deadline_ms <= now_ms) return error.IpcTimeout;
    return @intCast(@min(deadline_ms - now_ms, 30000));
}

fn waitForIpcResponseWithDeadlineIn(zlctx: *ZlstackContext, pending: *PendingCommand, deadline_ms: ?u64) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    while (!pending.hasResponse()) {
        // Debug 构建在所有 AF_XDP 分片上创建监听器可能耗时数秒。
        // 保持控制 socket 存活足够久以接收
        // 同步响应，避免超时并关闭 UDS。
        const wait_ms = if (deadline_ms) |deadline| try remainingIpcWaitMs(deadline, monotonicMillis()) else 30000;
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(zlctx.ipc_ctx.backend_epoll_fd), @intFromPtr(&events), events.len, wait_ms);
        const err = std.os.linux.errno(rc);
        if (err == .INTR) continue;
        if (err != .SUCCESS) return error.IpcWaitFailed;
        if (rc == 0) return error.IpcTimeout;
        _ = try pumpIpcIn(zlctx);
    }
}

fn waitForIpcResponseWithDeadline(pending: *PendingCommand, deadline_ms: ?u64) !void {
    return waitForIpcResponseWithDeadlineIn(default_zlstack_context, pending, deadline_ms);
}

/// waitForIpcResponseOnConn —— 等待某个连接专用的（P0-PERF）
/// epoll fd。这避免在共享 backend_epoll_fd 上竞争，并让
/// 多个 accept() 调用并发进行，各自等待自己的 fd。
pub fn waitForIpcResponseOnConn(c: *ipc.IpcConnection, pending: *PendingCommand) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    const epoll_fd = c.backend_epoll_fd;
    if (epoll_fd < 0) {
        // 回退：连接没有专用 epoll，改为自旋 recv。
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

// 在请求的两个输出都填充前，record 持有其描述符。
// 出错时，由调用方的 closeFds defer 负责每个 fd。
pub fn decodeCommandResponse(comptime Resp: type, msg_type: IpcMsgType, record: *ipc.IpcRecord, rx_fd_out: ?*i32, tx_fd_out: ?*i32, ipc_ctx_in: ?*ipc.IpcContext) !Resp {
    if (rx_fd_out) |out| out.* = -1;
    if (tx_fd_out) |out| out.* = -1;
    var legacy_storage: Resp = undefined;
    var response_storage: Resp = undefined;
    const is_legacy = record.payload_len != @sizeOf(Resp);
    if (is_legacy) {
        const accepted = if (comptime Resp == zabi.ipc.AcceptConnResp)
            (record.payload_len == zabi.ipc.ACCEPT_CONN_RESP_LEGACY_SIZE)
        else if (comptime Resp == zabi.ipc.AcceptBatchResp)
            (record.payload_len == zabi.ipc.ACCEPT_BATCH_RESP_LEGACY_SIZE)
        else
            false;
        if (!accepted) return error.InvalidResponse;
        legacy_storage = std.mem.zeroes(Resp);
        @memcpy(std.mem.asBytes(&legacy_storage)[0..record.payload_len], record.payload[0..record.payload_len]);
    } else {
        response_storage = @as(*align(1) const Resp, @ptrCast(record.payload[0..@sizeOf(Resp)].ptr)).*;
    }
    const response: *const Resp = if (is_legacy) &legacy_storage else &response_storage;
    if (msg_type == .register_app) {
        if (comptime Resp != RegisterAppResp) return error.InvalidResponse;
        // 旧版注册可以合法地使用每连接 eventfd。
        if (response.status == 0) {
            if (record.fd_count != 0 and record.fd_count < 2) return error.InvalidResponse;
            if (record.fd_count > 2 + zabi.ipc.MAX_WORKER_RX_EFDS) return error.InvalidResponse;
        } else if (record.fd_count != 0) return error.InvalidResponse;
    }
    if (msg_type == .shard_direct_attach) {
        if (comptime Resp != zabi.ipc.ShardDirectAttachResp) return error.InvalidResponse;
        if (response.status == @intFromEnum(zabi.Error.SUCCESS)) {
            if (record.fd_count != 1) return error.InvalidResponse;
            const out = rx_fd_out orelse return error.InvalidResponse;
            if (record.fds[0] < 0) return error.InvalidResponse;
            out.* = record.fds[0];
            record.fd_count = 0;
        } else if (record.fd_count != 0) return error.InvalidResponse;
        return response.*;
    }
    if (record.fd_count != 0) {
        if (record.fd_count < 2) return error.InvalidResponse;
        const rx = rx_fd_out orelse return error.InvalidResponse;
        const tx = tx_fd_out orelse return error.InvalidResponse;
        if (rx == tx or record.fds[0] < 0 or record.fds[1] < 0 or record.fds[0] == record.fds[1]) return error.InvalidResponse;
        rx.* = record.fds[0];
        tx.* = record.fds[1];
        // Stage3-①: register_app 响应 fd[2..] 为 per-worker RX eventfd，
        // 仅当 daemon 宣告 NEG_CAP_WORKER_RX_EFD 时安装；多余/未协商 fd 关闭。
        if (comptime Resp == RegisterAppResp) {
            const extra: usize = record.fd_count - 2;
            if (extra > 0) {
                const granted = (response.negotiated_capabilities & zabi.ipc.NEG_CAP_WORKER_RX_EFD) != 0;
                var consumed = false;
                if (granted) {
                    if (ipc_ctx_in) |ic| {
                        if (extra <= ic.app_rx_worker_eventfds.len) {
                            for (0..extra) |i| ic.app_rx_worker_eventfds[i] = record.fds[2 + i];
                            ic.app_rx_worker_count = @intCast(extra);
                            consumed = true;
                        }
                    }
                }
                if (!consumed) {
                    for (0..extra) |i| _ = std.os.linux.close(record.fds[2 + i]);
                }
            }
        }
        record.fd_count = 0;
    }
    return response.*;
}

/// issueIpcCommandOnConn —— 在指定连接上发起 IPC 命令，（P0-PERF）
/// 使用该连接的每连接互斥锁。
/// 这允许不同 UDS 连接上的 accept() 并发调用。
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
    return decodeCommandResponse(Resp, msg_type, &record, rx_fd_out, tx_fd_out, null);
}

pub fn issueIpcCommandOnConnIn(
    zlctx: *ZlstackContext,
    c: *ipc.IpcConnection,
    comptime Resp: type,
    msg_type: IpcMsgType,
    req: anytype,
    rx_fd_out: ?*i32,
    tx_fd_out: ?*i32,
) !Resp {
    if (!zlctx.ipc_ctx.ipc_connected or c.uds_fd < 0) return error.NotConnected;
    if (c.backend_epoll_fd < 0 or c.uds_fd == zlctx.ipc_ctx.uds_fd) {
        return issueIpcCommandIn(zlctx, c.uds_fd, Resp, msg_type, req, rx_fd_out, tx_fd_out);
    }
    c.mutex.lock();
    defer c.mutex.unlock();

    var pending = PendingCommand{ .expected_type = msg_type };
    ipc.sendIpcRecord(c.uds_fd, msg_type, std.mem.asBytes(&req)) catch |err| {
        if (err == error.SendFailed) {
            std.log.warn("issueIpcCommandOnConn: UDS send failed err={any}; invalidating accept connection", .{err});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            __ipc_client_accept.invalidateAcceptConnectionIn(zlctx, c);
        }
        return err;
    };
    waitForIpcResponseOnConn(c, &pending) catch |err| {
        if (err == error.Eof) {
            std.log.warn("issueIpcCommandOnConn: received EOF on accept connection", .{});
        }
        if (err == error.Eof or err == error.ReceiveFailed or err == error.SendFailed or err == error.IpcWaitFailed) {
            __ipc_client_accept.invalidateAcceptConnectionIn(zlctx, c);
        }
        return err;
    };
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    return decodeCommandResponse(Resp, msg_type, &record, rx_fd_out, tx_fd_out, null);
}

// accept / acceptBatch 相关逻辑已拆分至 ipc_client_accept.zig

pub fn issueIpcCommand(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    return issueIpcCommandWithDeadline(fd, Resp, msg_type, req, rx_fd_out, tx_fd_out, null);
}

pub fn issueIpcCommandIn(zlctx: *ZlstackContext, fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    return issueIpcCommandWithDeadlineIn(zlctx, fd, Resp, msg_type, req, rx_fd_out, tx_fd_out, null);
}

fn issueIpcCommandWithDeadlineIn(zlctx: *ZlstackContext, fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32, deadline_ms: ?u64) !Resp {
    if (!zlctx.ipc_ctx.ipc_connected or !isUdsFdIn(zlctx.ipc_ctx, fd)) return error.NotConnected;
    if (deadline_ms) |deadline| _ = try remainingIpcWaitMs(deadline, monotonicMillis());
    var pending = PendingCommand{ .expected_type = msg_type };
    // P0-fix: 槽位被占用是"控制面繁忙"，不是"未连接"；错误类型混淆会让
    // 上层把瞬态竞争当断连处理。
    if (!claimInFlightIn(zlctx.ipc_ctx, &pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlightIn(zlctx.ipc_ctx);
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
            closeIpcConnectionWithCauseIn(zlctx, .lost);
        }
        return err;
    };
    waitForIpcResponseWithDeadlineIn(zlctx, &pending, deadline_ms) catch |err| {
        // P0-FIX: 不在超时或瞬态错误时关闭 UDS 连接。
        // IpcTimeout = zlstackd 5 秒内未响应（高负载下正常）
        // IpcWaitFailed = epoll_wait 失败（可恢复）
        // 这些错误不应导致 UDS 连接断开。
        // 只有 pumpIpc 检测到 EOF 才表示真正的断连。
        if (err == error.Eof) {
            std.log.warn("issueIpcCommand: received EOF, closing UDS connection", .{});
            closeIpcConnectionWithCauseIn(zlctx, .lost);
        }
        return err;
    };
    var record = pending.takeResponse() orelse return error.MissingResponse;
    defer record.closeFds();
    return decodeCommandResponse(Resp, msg_type, &record, rx_fd_out, tx_fd_out, if (msg_type == .register_app) zlctx.ipc_ctx else null);
}

fn issueIpcCommandWithDeadline(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32, deadline_ms: ?u64) !Resp {
    return issueIpcCommandWithDeadlineIn(default_zlstack_context, fd, Resp, msg_type, req, rx_fd_out, tx_fd_out, deadline_ms);
}

test "ipc_client: registration waits within the remaining deadline" {
    try std.testing.expectError(error.IpcTimeout, remainingIpcWaitMs(100, 100));
    try std.testing.expectEqual(@as(usize, 1), try remainingIpcWaitMs(100, 99));
    try std.testing.expectEqual(@as(usize, 30000), try remainingIpcWaitMs(60000, 100));
}

pub fn testPrepareIpcPump(fd: i32, expected_type: IpcMsgType) void {
    worker_epoll.initTestWorkers();
    event_queue.testResetPendingAccepts();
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
    event_queue.testResetPendingAccepts();
}

/// 直接 UMEM 借出（零拷贝 TX）是 AF_XDP 专属能力：DPDK 后端使用自己的
/// mempool/mbuf，没有共享 UMEM。启动脚本会设置 ZLSTACK_BACKEND；未设置时保持
/// 旧行为（尝试启用，由 daemon 的 share_umem 返回真实能力）。
/// 这里提前短路，避免 DPDK 每次 listen/发送都发起一次注定失败的 UDS 探测，
/// 也避免把“后端不支持”误报成 error.BackendUnavailable。
pub fn zeroCopyLendSupportedByBackend() bool {
    const raw = std.c.getenv("ZLSTACK_BACKEND") orelse return true;
    const backend = std.mem.span(raw);
    return std.mem.eql(u8, backend, "af_xdp");
}

/// 请求 daemon 共享 UMEM memfd，mmap 后供直接 UMEM 借出零拷贝 TX（历史任务 15）。
/// 幂等：已映射则直接返回。失败（UMEM 未就绪/借出池禁用/无 memfd）返回错误，
/// sendLent 据此回退拷贝路径。必须在数据面就绪（bind 完成）后调用。
pub fn enableZeroCopyTxIn(zlctx: *ZlstackContext) !void {
    if (zlctx.shm_ctx.hasUmemMapped()) return;
    if (!zeroCopyLendSupportedByBackend()) return error.BackendUnsupported;
    if (!zlctx.ipc_ctx.ipc_connected or zlctx.ipc_ctx.uds_fd < 0) return error.NotConnected;

    runtime.lockControlMutexIn(zlctx.runtime_ctx, "enableZeroCopyTx");
    defer zlctx.runtime_ctx.control_mutex.unlock();

    return enableZeroCopyTxLockedIn(zlctx);
}

pub fn enableZeroCopyTx() !void {
    return enableZeroCopyTxIn(default_zlstack_context);
}

/// Phase 8 / Task 12.5: 发送热路径的限流启用。一次失败的
/// 启用（重启后 UMEM 尚未惰性分配）过去会在
/// 每次发送时重试——每次重试都是一次完整 UDS 往返。由于 daemon
/// 处理程序现在快速失败（10ms 探测），100ms 的失败冷却把
/// 重启后窗口限制为每秒最多约 10 次探测，同时 send() 继续
/// 通过拷贝路径服务；激活延迟保持同一量级。
var last_zc_enable_fail_ms = std.atomic.Value(i64).init(0);

/// 当 UMEM 已映射（或新的启用尝试成功）时返回 true；
/// false 表示“暂时留在拷贝路径”（冷却中或刚失败）。
pub fn enableZeroCopyTxThrottledIn(zlctx: *ZlstackContext) bool {
    if (zlctx.shm_ctx.hasUmemMapped()) return true;
    const now = runtime.monotonicNowMs();
    const last = last_zc_enable_fail_ms.load(.acquire);
    if (last != 0 and now - last < 100) return false;
    enableZeroCopyTx() catch {
        last_zc_enable_fail_ms.store(now, .release);
        return false;
    };
    return true;
}

pub fn enableZeroCopyTxThrottled() bool {
    return enableZeroCopyTxThrottledIn(default_zlstack_context);
}

pub fn enableZeroCopyTxLockedIn(zlctx: *ZlstackContext) !void {
    if (zlctx.shm_ctx.hasUmemMapped()) return;
    if (!zlctx.ipc_ctx.ipc_connected or zlctx.ipc_ctx.uds_fd < 0) return error.NotConnected;
    const header = zlctx.shm_ctx.pool_header orelse return error.BackendUnavailable;
    const queue_count: u32 = if (header.lend_queue_count > 0)
        @min(header.lend_queue_count, zabi.shm_pool.MAX_AF_XDP_QUEUES)
    else
        1;

    var q: u32 = 0;
    while (q < queue_count) : (q += 1) {
        const msg_type = zabi.ipc.IpcMsgType.share_umem;
        const req = zabi.ipc.ShareUmemReq{ .queue_id = q };
        var pending = PendingCommand{ .expected_type = msg_type };
        if (!claimInFlightIn(zlctx.ipc_ctx, &pending)) return error.WouldBlock;
        defer {
            pending.discardResponse();
            releaseInFlightIn(zlctx.ipc_ctx);
        }
        try ipc.sendIpcRecord(zlctx.ipc_ctx.uds_fd, msg_type, std.mem.asBytes(&req));
        try waitForIpcResponseIn(zlctx, &pending);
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
        registerForkContext(zlctx);

        zlctx.shm_ctx.umem_memory[q] = mmap_ptr;
        zlctx.shm_ctx.umem_maps[q] = @ptrCast(mmap_ptr.ptr);
        if (q == 0) {
            zlctx.shm_ctx.umem_map = @ptrCast(mmap_ptr.ptr);
            zlctx.shm_ctx.umem_chunk_size = resp.umem_chunk_size;
            zlctx.shm_ctx.lend_chunk_base = header.lend_chunk_base;
            zlctx.shm_ctx.lend_chunk_count = header.lend_chunk_count;
        }
        std.log.info("enableZeroCopyTx: queue {} UMEM mapped size={} chunk_size={}", .{
            q, resp.umem_size, resp.umem_chunk_size,
        });
    }
}

pub fn enableZeroCopyTxLocked() !void {
    return enableZeroCopyTxLockedIn(default_zlstack_context);
}

pub fn registerWorkerIn(zlctx: *ZlstackContext, config: WorkerConfig) !u32 {
    runtime.lockControlMutexIn(zlctx.runtime_ctx, "registerWorker");
    defer zlctx.runtime_ctx.control_mutex.unlock();

    const req = zabi.ipc.RegisterWorkerReq{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    };
    const resp = try issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, zabi.ipc.RegisterWorkerResp, .register_worker, req, null, null);

    if (resp.status != 0) {
        // P0-fix: 原实现失败时返回 0——0 恰是合法 queue_id，调用方无法识别，
        // worker 会带着错误队列 id 上线。改为 fail-closed 透传 daemon 错误。
        std.log.err("registerWorker: daemon rejected registration, status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }
    _ = zlctx.runtime_ctx.registered_worker_count.fetchAdd(1, .release);
    zlctx.runtime_ctx.worker_count = @max(zlctx.runtime_ctx.worker_count, @as(usize, @intCast(config.worker_id)) + 1);
    return resp.queue_id;
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    return registerWorkerIn(default_zlstack_context, config);
}

/// zlwebserver 主线程在绑定监听器前调用此函数。
/// worker 线程必须先完成其首次 daemon 侧队列注册；
/// 否则 listenOnAllShards 会在启动期间与 register_worker
/// 争抢进程控制互斥锁。
pub fn waitForWorkerCountIn(zlctx: *ZlstackContext, n: usize) void {
    _ = waitForWorkerCountTimeoutIn(zlctx, n, 10_000);
}

pub fn waitForWorkerCount(n: usize) void {
    waitForWorkerCountIn(default_zlstack_context, n);
}

/// 有界等待。worker 注册失败时计数永不到达 n，原实现永久 yield 自旋（P0-fix）。
/// 返回 true 表示达标；false 表示超时（已打 err 日志，调用方可决定是否继续启动）。
pub fn waitForWorkerCountTimeoutIn(zlctx: *ZlstackContext, n: usize, timeout_ms: u64) bool {
    const deadline = runtime.monotonicNowMs() + @as(i64, @intCast(timeout_ms));
    while (zlctx.runtime_ctx.registered_worker_count.load(.acquire) < n) {
        if (runtime.monotonicNowMs() > deadline) {
            std.log.err("waitForWorkerCount: timed out after {d}ms waiting for {d} workers (registered={d})", .{
                timeout_ms, n, zlctx.runtime_ctx.registered_worker_count.load(.acquire),
            });
            return false;
        }
        std.Thread.yield() catch {
            swallowed.note(.thread_yield);
        };
    }
    return true;
}

pub fn waitForWorkerCountTimeout(n: usize, timeout_ms: u64) bool {
    return waitForWorkerCountTimeoutIn(default_zlstack_context, n, timeout_ms);
}

/// worker 本地侧注销。zlstack-abi 尚无 worker_unregister 消息（daemon 侧队列
/// 随 app 会话终止回收，落实真正的注销协议需要 abi + daemon 跨仓协同）。
/// 本函数完成本地可控部分：饱和递减注册计数（恢复与 registerWorker 的对称，
/// 使 waitForWorkerCount 语义正确）、回收本线程 SHM Magazine、留观测计数。
pub fn unregisterWorkerIn(zlctx: *ZlstackContext, queue_id: u32) void {
    _ = queue_id;
    _ = stats.g_worker_unregister_calls.fetchAdd(1, .monotonic);
    while (true) {
        const cur = zlctx.runtime_ctx.registered_worker_count.load(.acquire);
        if (cur == 0) break;
        if (zlctx.runtime_ctx.registered_worker_count.cmpxchgStrong(cur, cur - 1, .acq_rel, .monotonic) != null) continue;
        break;
    }
    _ = shm.shmDrainLocalMagazine();
}

pub fn unregisterWorker(queue_id: u32) void {
    unregisterWorkerIn(default_zlstack_context, queue_id);
}

pub fn listenIn(zlctx: *ZlstackContext, port: u16) !u64 {
    try initRuntimeWithContext(zlctx);

    runtime.lockControlMutexIn(zlctx.runtime_ctx, "listen");
    defer zlctx.runtime_ctx.control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, BindPortResp, .bind_port, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE listen: bind_port resp.status={d} listener_id={}", .{ resp.status, resp.listener_id });
        return mapIpcError(resp.status);
    }

    const c = std.heap.c_allocator.create(conn.Connection) catch |err| {
        // 本地分配失败时回滚 daemon 侧 listener，避免孤儿监听占用端口
        const rollback = zabi.ipc.CloseConnReq{ .conn_id = resp.listener_id };
        _ = issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, zabi.ipc.CloseConnResp, .close_conn, rollback, null, null) catch {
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
        _ = issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, zabi.ipc.CloseConnResp, .close_conn, rollback, null, null) catch {
            swallowed.note(.ipc_best_effort);
        };
        return err;
    };
    return resp.listener_id;
}

pub fn listen(port: u16) !u64 {
    return listenIn(default_zlstack_context, port);
}

/// 完成 daemon 侧监听器绑定的本地部分。若本地分配
/// 或缓存发布失败，则在调用方仍持有 control_mutex 时
/// 关闭 daemon 监听器。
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
    zlctx: *ZlstackContext = default_zlstack_context,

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

    fn rollback(self: *const @This(), listener_id: u64) !void {
        const req = zabi.ipc.CloseConnReq{ .conn_id = listener_id };
        const resp = try issueIpcCommandIn(self.zlctx, self.zlctx.ipc_ctx.uds_fd, zabi.ipc.CloseConnResp, .close_conn, req, null, null);
        if (resp.status != 0) return error.ListenerRollbackFailed;
    }
};

pub fn listenOnAllShardsIn(zlctx: *ZlstackContext, port: u16) !u64 {
    std.log.debug("listenOnAllShards ENTRY: port={} uds_fd={}", .{ port, zlctx.ipc_ctx.uds_fd });
    try initRuntimeWithContext(zlctx);

    runtime.lockControlMutexIn(zlctx.runtime_ctx, "listenOnAllShards");
    defer zlctx.runtime_ctx.control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, BindPortResp, .bind_port_all, req, null, null);

    std.log.debug("listenOnAllShards RESP: port={} status={} listener_id={}", .{ port, resp.status, resp.listener_id });

    if (resp.status != 0) {
        std.log.err("ZLCORE listenOnAllShards: bind_port_all resp.status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    const listener_id = try cacheBoundListener(resp.listener_id, &BoundListenerCacheOps{ .zlctx = zlctx });

    std.log.info("listenOnAllShards SUCCESS: port={} listener_id={}", .{ port, resp.listener_id });
    if (zeroCopyLendSupportedByBackend()) {
        enableZeroCopyTxLockedIn(zlctx) catch |err| {
            std.log.warn("listenOnAllShards: enableZeroCopyTx auto-init warning: {any}", .{err});
        };
    } else {
        std.log.info("listenOnAllShards: backend has no shared UMEM; TX uses copy path (zero-copy lend is AF_XDP-only)", .{});
    }
    return listener_id;
}

pub fn listenOnAllShards(port: u16) !u64 {
    return listenOnAllShardsIn(default_zlstack_context, port);
}

pub fn handoffTakeoverIn(zlctx: *ZlstackContext, old_pid: i32, port: u16) !u32 {
    try initRuntimeWithContext(zlctx);

    runtime.lockControlMutexIn(zlctx.runtime_ctx, "handoffTakeover");
    defer zlctx.runtime_ctx.control_mutex.unlock();

    const my_pid = std.os.linux.getpid();
    const req = zabi.ipc.HandoffTakeoverReq{
        .old_pid = old_pid,
        .new_pid = @intCast(my_pid),
        .port = port,
    };
    const resp = try issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, zabi.ipc.HandoffTakeoverResp, .handoff_takeover, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE handoffTakeover failed: status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    std.log.info("ZLCORE handoffTakeover SUCCESS: old_pid={} new_pid={} port={} active_conns={}", .{
        old_pid, my_pid, port, resp.active_conn_count,
    });
    return resp.active_conn_count;
}

pub fn handoffTakeover(old_pid: i32, port: u16) !u32 {
    return handoffTakeoverIn(default_zlstack_context, old_pid, port);
}

pub const accept = __ipc_client_accept.accept;
pub const acceptOn = __ipc_client_accept.acceptOn;
pub const acceptIn = __ipc_client_accept.acceptIn;
pub const acceptOnIn = __ipc_client_accept.acceptOnIn;
pub const acceptBatchIn = __ipc_client_accept.acceptBatchIn;
pub const acceptBatchLocalIn = __ipc_client_accept.acceptBatchLocalIn;
pub const hasPendingAcceptsIn = __ipc_client_accept.hasPendingAcceptsIn;
pub const peekPendingAcceptListenerIdIn = __ipc_client_accept.peekPendingAcceptListenerIdIn;
pub const hasPendingAccepts = __ipc_client_accept.hasPendingAccepts;
pub const peekPendingAcceptListenerId = __ipc_client_accept.peekPendingAcceptListenerId;
pub const acceptBatch = __ipc_client_accept.acceptBatch;
pub const acceptBatchLocal = __ipc_client_accept.acceptBatchLocal;

// Task 7.2: connect / resolveHost / mapIpcError 已移至 ipc_client_conn.zig
pub const connect = __ipc_client_conn.connect;
pub const connectIp = __ipc_client_conn.connectIp;
pub const mapIpcError = __ipc_client_conn.mapIpcError;

pub fn testCacheBoundListener(listener_id: u64, ops: anytype) !u64 {
    return cacheBoundListener(listener_id, ops);
}

const ipc_client_ext = @import("ipc_client_ext.zig");
pub const getDnsConfig = ipc_client_ext.getDnsConfig;
pub const getDnsConfigIn = ipc_client_ext.getDnsConfigIn;
pub const supportsUdpAuto = ipc_client_ext.supportsUdpAuto;
pub const supportsUdpAutoIn = ipc_client_ext.supportsUdpAutoIn;

pub fn sendSyncRecordIn(zlctx: *ZlstackContext, msg_type: IpcMsgType, payload: []const u8) !ipc.IpcRecord {
    if (!zlctx.ipc_ctx.ipc_connected or !isUdsFdIn(zlctx.ipc_ctx, zlctx.ipc_ctx.uds_fd)) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = msg_type };
    if (!claimInFlightIn(zlctx.ipc_ctx, &pending)) return error.IpcBusy;
    defer {
        pending.discardResponse();
        releaseInFlightIn(zlctx.ipc_ctx);
    }
    ipc.sendIpcRecord(zlctx.ipc_ctx.uds_fd, msg_type, payload) catch |err| {
        if (err == error.SendFailed) closeIpcConnectionWithCauseIn(zlctx, .lost);
        return err;
    };
    waitForIpcResponseIn(zlctx, &pending) catch |err| {
        if (err == error.Eof) closeIpcConnectionWithCauseIn(zlctx, .lost);
        return err;
    };
    return pending.takeResponse() orelse return error.MissingResponse;
}

pub fn sendSyncRecord(msg_type: IpcMsgType, payload: []const u8) !ipc.IpcRecord {
    return sendSyncRecordIn(default_zlstack_context, msg_type, payload);
}

test "ipc_client: shard_direct_attach decodes one region fd" {
    var record = ipc.IpcRecord{
        .header = .{
            .msg_type = .shard_direct_attach,
            .reserved = 0,
            .len = @sizeOf(zabi.ipc.ShardDirectAttachResp),
        },
        .payload_len = @sizeOf(zabi.ipc.ShardDirectAttachResp),
    };
    const expected = zabi.ipc.ShardDirectAttachResp{
        .status = 0,
        .worker_count = 2,
        .shard_count = 2,
        .lane_count = 8,
        .ring_capacity = 256,
        .slot_stride = 128,
        .region_size = 264_320,
        .layout_hash = 123,
        .lanes_offset = 128,
        .slots_offset = 2176,
    };
    @memcpy(record.payload[0..record.payload_len], std.mem.asBytes(&expected));
    record.fds[0] = 99;
    record.fd_count = 1;
    var region_fd: i32 = -1;
    const decoded = try decodeCommandResponse(
        zabi.ipc.ShardDirectAttachResp,
        .shard_direct_attach,
        &record,
        &region_fd,
        null,
        null,
    );
    try std.testing.expectEqual(@as(i32, 0), decoded.status);
    try std.testing.expectEqual(@as(i32, 99), region_fd);
    try std.testing.expectEqual(@as(u8, 0), record.fd_count);
}

comptime {
    _ = ipc_client_ext;
    if (builtin.is_test) _ = @import("ipc_client_test.zig");
}
