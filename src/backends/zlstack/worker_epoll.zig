//! 每 worker 独立的 epoll 事件循环封装。
const std = @import("std");
const ipc = @import("ipc.zig");
const runtime = @import("runtime.zig");
const socket_traits = @import("../../traits/socket.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;

const SocketEvent = socket_traits.SocketEvent;

pub const WorkerState = struct {
    event_queue: std.ArrayList(SocketEvent),
    /// 事件队列 head 索引，替代 orderedRemove(0)（P0-PERF）。
    event_head: usize = 0,
    /// 跨 waitOn 调用复用 epoll 结果存储。在 Debug 构建中，
    /// 每次调用都会对栈上数组做毒化初始化，即使
    /// epoll_wait 只覆盖返回的前缀。
    events: [512]std.os.linux.epoll_event = undefined,
    mutex: Mutex,
    wait_mutex: Mutex,
    /// 每 worker 独立 epoll 实例。原实现全部 worker 共享（P1-PERF 2026-09-01）
    /// ctx.ipc_ctx.backend_epoll_fd，level-triggered 下任意连接就绪事件会唤醒所有
    /// worker（V6_POLL 实测 8 个 worker 的 wake_rx 完全相同），导致 8x 重复
    /// drainEventfd + drainRxRing。改为每 worker 自己的 epoll fd，且连接
    /// rx/tx eventfd 只注册到 owner worker 的 epoll，惊群消除。
    epoll_fd: i32 = -1,
    /// 每 worker 独立 queue eventfd：enqueueLocalEvent 定向唤醒目标 worker，
    /// 替代共享 ctx.ipc_ctx.queue_eventfd 唤醒全部 worker。
    queue_eventfd: i32 = -1,
    /// 标记当前 worker 是否阻塞在 epoll_wait (内核睡眠)。
    /// 醒着时为 false，enqueueLocalEvent/wakeWorker 跳过 write(queue_eventfd)。
    is_sleeping: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// 优化项 14：busy-poll 系统调用自适应消除跟踪
    busy_empty_streak: u32 = 0,
    busy_skip_quota: u32 = 0,
};

/// 显式 worker 状态上下文：收敛每个 worker 的队列/epoll 状态与 IPC/运行时依赖。
pub const WorkerContext = struct {
    states: [128]WorkerState = undefined,
    states_initialized: bool = false,
    ipc_ctx: *ipc.IpcContext = &ipc.default_ipc,
    runtime_ctx: *runtime.RuntimeContext = &runtime.default_runtime,
};

pub var default_worker_context: WorkerContext = .{};

/// 兼容别名：指向默认 WorkerContext 的状态数组。
pub const g_worker_states: *[128]WorkerState = &default_worker_context.states;

pub fn initTestWorkersIn(ctx: *WorkerContext) void {
    for (0..ctx.states.len) |i| {
        ctx.states[i] = .{
            // 测试辅助路径：容量 0 即空列表，OOM 不应让测试进程崩溃
            .event_queue = .empty,
            .mutex = .{},
            .wait_mutex = .{},
            .is_sleeping = std.atomic.Value(bool).init(false),
        };
    }
    ctx.states_initialized = true;
}

/// 为每个实际 worker 创建独立 epoll 实例 + queue eventfd。
/// worker index = getActualWorkerId(worker_id) % len，many_to_many 模式为
/// queue_count + worker_id。仅在 initRuntime 一次创建，避免惰性创建竞态。
/// 每个 worker epoll 注册：自己的 queue_eventfd + 共享 uds_fd（控制面，
/// pumpIpc 有 in_flight_command 原子保护多 worker 并发，保持行为与现状一致）。
pub fn ensureWorkerEpollsIn(ctx: *WorkerContext) void {
    if (!ctx.states_initialized) initTestWorkersIn(ctx);
    const needed = @min(ctx.states.len, @max(ctx.runtime_ctx.queue_count + ctx.runtime_ctx.worker_count, 32));
    for (0..needed) |i| {
        const ws = &ctx.states[i];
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
        if (ctx.ipc_ctx.uds_fd >= 0) {
            var uevent = std.os.linux.epoll_event{ .events = std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP, .data = .{ .fd = ctx.ipc_ctx.uds_fd } };
            _ = std.os.linux.syscall4(
                std.os.linux.SYS.epoll_ctl,
                @intCast(ws.epoll_fd),
                std.os.linux.EPOLL.CTL_ADD,
                @intCast(ctx.ipc_ctx.uds_fd),
                @intFromPtr(&uevent),
            );
        }
    }
}

/// 将 App 级共享 rx_eventfd 以 EPOLLEXCLUSIVE 注册到所有 Worker 的 epoll。
/// 消除惊群，让任意空闲 Worker 唤醒并驱动共享 SHM RX ring。
///
/// 前 EPOLL_EXCLUSIVE_FREE_WORKERS 个 Worker 故意不加独占标志：
/// 共享 RX ring 需要至少多个消费者保持可唤醒，避免单 Worker 长时间占用
/// eventfd 时其他 Worker 完全收不到通知（独占模式下内核只唤醒一个 waiter）。
/// 其余 Worker 用独占注册抑制惊群，整体形成"少量冗余 + 多数独占"的折中。
const EPOLL_EXCLUSIVE_FREE_WORKERS: usize = 4;

pub fn registerAppRxEventfdInWorkerEpollsIn(ctx: *WorkerContext) void {
    if (ctx.ipc_ctx.app_rx_eventfd < 0) return;
    const needed = @min(ctx.states.len, @max(ctx.runtime_ctx.queue_count + ctx.runtime_ctx.worker_count, 32));
    const EPOLLEXCLUSIVE: u32 = 1 << 28;
    for (0..needed) |i| {
        const ws = &ctx.states[i];
        if (ws.epoll_fd < 0) continue;
        const flags: u32 = if (i < EPOLL_EXCLUSIVE_FREE_WORKERS) 0 else EPOLLEXCLUSIVE;
        var event = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN | flags,
            .data = .{ .fd = ctx.ipc_ctx.app_rx_eventfd },
        };
        _ = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(ws.epoll_fd),
            std.os.linux.EPOLL.CTL_ADD,
            @intCast(ctx.ipc_ctx.app_rx_eventfd),
            @intFromPtr(&event),
        );
    }
    if (ctx.ipc_ctx.backend_epoll_fd >= 0) {
        var event = std.os.linux.epoll_event{
            .events = std.os.linux.EPOLL.IN,
            .data = .{ .fd = ctx.ipc_ctx.app_rx_eventfd },
        };
        _ = std.os.linux.syscall4(
            std.os.linux.SYS.epoll_ctl,
            @intCast(ctx.ipc_ctx.backend_epoll_fd),
            std.os.linux.EPOLL.CTL_ADD,
            @intCast(ctx.ipc_ctx.app_rx_eventfd),
            @intFromPtr(&event),
        );
    }
    // Stage3 per-worker RX eventfd 仅注册进归属 worker 自己的 epoll（单读者、
    // 无惊群）；共享 rx_efd 的注册保留，控制面（accept 等）仍按原广播语义使用。
    const w_n: usize = @intCast(ctx.ipc_ctx.app_rx_worker_count);
    if (w_n > 0) {
        var registered: usize = 0;
        for (0..@min(w_n, ctx.ipc_ctx.app_rx_worker_eventfds.len)) |w| {
            const efd = ctx.ipc_ctx.app_rx_worker_eventfds[w];
            if (efd < 0) continue;
            const actual_id = runtime.getActualWorkerIdIn(ctx.runtime_ctx, @intCast(w));
            const ws = &ctx.states[actual_id % ctx.states.len];
            if (ws.epoll_fd < 0) continue;
            var event = std.os.linux.epoll_event{
                .events = std.os.linux.EPOLL.IN,
                .data = .{ .fd = efd },
            };
            _ = std.os.linux.syscall4(
                std.os.linux.SYS.epoll_ctl,
                @intCast(ws.epoll_fd),
                std.os.linux.EPOLL.CTL_ADD,
                @intCast(efd),
                @intFromPtr(&event),
            );
            registered += 1;
        }
        std.log.info("registerAppRxEventfdInWorkerEpolls: per-worker rx efds registered={}", .{registered});
    }
    std.log.info("registerAppRxEventfdInWorkerEpolls: registered app_rx_eventfd={} into {} worker epolls", .{ ctx.ipc_ctx.app_rx_eventfd, needed });
}

/// 目标 worker 的 epoll fd；未初始化（测试环境）时回退共享 backend_epoll_fd。
pub inline fn epollFdForWorkerIn(ctx: *WorkerContext, worker_id: u16) i32 {
    const actual_id = runtime.getActualWorkerIdIn(ctx.runtime_ctx, worker_id);
    const ws = &ctx.states[actual_id % ctx.states.len];
    if (ws.epoll_fd >= 0) return ws.epoll_fd;
    return ctx.ipc_ctx.backend_epoll_fd;
}

/// 将连接 eventfd 注册到 owner worker 的 epoll（惊群消除）。
/// owner 未知/未初始化时回退共享 backend_epoll_fd（原行为）。
pub fn connEpollAddOwnerIn(ctx: *WorkerContext, owner_worker: u16, fd: i32, events: u32) !void {
    if (fd < 0) return;
    const epoll_fd = epollFdForWorkerIn(ctx, owner_worker);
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
pub fn connEpollDelOwnerIn(ctx: *WorkerContext, owner_worker: u16, fd: i32) void {
    if (fd < 0) return;
    const epoll_fd = epollFdForWorkerIn(ctx, owner_worker);
    if (epoll_fd < 0) return;
    _ = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(epoll_fd),
        std.os.linux.EPOLL.CTL_DEL,
        @intCast(fd),
        0,
    );
}

/// Plan v2.2 裁定：epoll-in-epoll 嵌套挂载专有 Tag，防止与标准 fd 混淆
pub const EPOLL_POSIX_TAG: u64 = 0xAA55_0000_0000_0000;

/// 将 Worker 线程本地的 posix_socket epoll 实例作为 EPOLLIN 项挂载进当前 worker 的 ws.epoll_fd。
/// 内核单阻塞入口：上游 POSIX 就绪时即时唤醒阻塞在 ws.epoll_fd 的 worker，杜绝睡前漏唤醒竞态。
pub fn mountPosixEpollIn(ctx: *WorkerContext, owner_worker: u16, posix_epfd: i32) !void {
    if (posix_epfd < 0) return;
    const epoll_fd = epollFdForWorkerIn(ctx, owner_worker);
    if (epoll_fd < 0) return error.EpollUnavailable;
    var event = std.os.linux.epoll_event{
        .events = std.os.linux.EPOLL.IN,
        .data = .{ .u64 = EPOLL_POSIX_TAG },
    };
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(epoll_fd),
        std.os.linux.EPOLL.CTL_ADD,
        @intCast(posix_epfd),
        @intFromPtr(&event),
    );
    if (std.os.linux.errno(rc) != .SUCCESS) {
        if (std.os.linux.errno(rc) == .EXIST) return;
        return error.EpollMountFailed;
    }
}

pub fn initTestWorkers() void {
    initTestWorkersIn(&default_worker_context);
}

pub fn ensureWorkerEpolls() void {
    ensureWorkerEpollsIn(&default_worker_context);
}

pub fn registerAppRxEventfdInWorkerEpolls() void {
    registerAppRxEventfdInWorkerEpollsIn(&default_worker_context);
}

pub inline fn epollFdForWorker(worker_id: u16) i32 {
    return epollFdForWorkerIn(&default_worker_context, worker_id);
}

pub fn connEpollAddOwner(owner_worker: u16, fd: i32, events: u32) !void {
    return connEpollAddOwnerIn(&default_worker_context, owner_worker, fd, events);
}

pub fn connEpollDelOwner(owner_worker: u16, fd: i32) void {
    connEpollDelOwnerIn(&default_worker_context, owner_worker, fd);
}

pub fn mountPosixEpoll(owner_worker: u16, posix_epfd: i32) !void {
    return mountPosixEpollIn(&default_worker_context, owner_worker, posix_epfd);
}
