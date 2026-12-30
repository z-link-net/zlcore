//! 数据面发送/接收传输路径与零拷贝借出。
const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const runtime = @import("runtime.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const swallowed = @import("../../utils/swallowed.zig");
const conn = @import("conn.zig");
const worker_epoll = @import("worker_epoll.zig");
const close_queue = @import("close_queue.zig");
const socket_traits = @import("../../traits/socket.zig");
const ipc_client = @import("ipc_client.zig");
const event_queue = @import("event_queue.zig");
const shard_direct_tx = @import("shard_direct_tx.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const SendRequest = socket_traits.SendRequest;

fn checkRxTerminal(c: *const conn.Connection) error{ConnectionResetByPeer}!void {
    if (c.rx_failed) return error.ConnectionResetByPeer;
}

/// 线程本地 TX eventfd 通知批量状态（原 5 个分散 threadlocal 合并为单实例）。
const TxNotifyTls = struct {
    pending: usize = 0,
    unique_fds: [16]i32 = [_]i32{-1} ** 16,
    fd_owner: [16]?*conn.ConnTableContext = @splat(null),
    fd_count: usize = 0,
    retained_app_fd: i32 = -1,
};
threadlocal var tx_tls: TxNotifyTls = .{};

pub const TX_NOTIFY_BATCH_THRESHOLD: usize = 64;
const max_notify_interrupts = 16;

/// 非阻塞 eventfd 上的 EAGAIN 表示其计数已饱和，
/// 因而可读。其他失败不是成功唤醒的证据。
fn writeTxEventfd(fd: i32, comptime writeFn: anytype) std.os.linux.E {
    const value: u64 = 1;
    for (0..max_notify_interrupts) |_| {
        const result = writeFn(fd, @as([*]const u8, @ptrCast(&value)), @sizeOf(u64));
        const err = std.os.linux.errno(result);
        switch (err) {
            .SUCCESS => return if (result == @sizeOf(u64)) .SUCCESS else .IO,
            .AGAIN => return .SUCCESS,
            .INTR => continue,
            else => return err,
        }
    }
    return .INTR;
}

/// 把 fd 并入当前线程的待通知集合。集合满 16 个时先落盘再复用槽位：
/// 原实现「满则静默丢弃」会让第 17 个 fd 的唤醒永久丢失，daemon 阻塞在
/// app_tx_eventfd 上时该连接的 TX 包滞留（批量聚合的正确性前提）。
inline fn addPendingTxFd(tx_fd: i32, owner: *conn.ConnTableContext) void {
    if (tx_fd < 0) return;
    for (tx_tls.unique_fds[0..tx_tls.fd_count]) |existing| {
        if (existing == tx_fd) return;
    }
    if (tx_tls.fd_count >= tx_tls.unique_fds.len) {
        flushPendingTxNotify();
    }
    tx_tls.unique_fds[tx_tls.fd_count] = tx_fd;
    tx_tls.fd_owner[tx_tls.fd_count] = owner;
    tx_tls.fd_count += 1;
}

pub fn notifyTxFd(tx_fd: i32) void {
    notifyTxFdIn(&conn.default_conn_table, tx_fd);
}

inline fn shouldDeferSharedTxNotify(owner: *conn.ConnTableContext, tx_fd: i32) bool {
    if (tx_fd < 0 or tx_fd != owner.ipc_ctx.app_tx_eventfd) return false;
    // Shard-Direct：TX 唤醒走共享 lane 唤醒字直达目标 AppShard worker，
    // 旧共享 app_tx_eventfd 路径一律跳过。
    if (owner.shm_ctx.shard_direct_layout != null) return true;
    const header = owner.shm_ctx.pool_header orelse return false;
    const flags = header.flags.load(.seq_cst);
    if ((flags & zabi.shm_pool.ShmWakeFlags.DAEMON_WAKE_AWARE) == 0) return false;
    return (flags & zabi.shm_pool.ShmWakeFlags.DAEMON_SLEEPING) == 0;
}

pub fn notifyTxFdIn(owner: *conn.ConnTableContext, tx_fd: i32) void {
    if (tx_fd < 0) return;
    if (shouldDeferSharedTxNotify(owner, tx_fd)) return;
    addPendingTxFd(tx_fd, owner);
    tx_tls.pending += 1;
    if (tx_tls.pending >= TX_NOTIFY_BATCH_THRESHOLD) {
        flushPendingTxNotify();
    }
}

/// 会话存活期间共享 app fd 的中断仍可重试。
/// 私有或失败的 fd 绝不会在所有者关闭后继续保留。
pub fn flushPendingTxNotify() void {
    flushPendingTxNotifyWith(std.os.linux.write);
}

pub fn hasPendingTxNotify() bool {
    return tx_tls.pending != 0;
}

/// 只判断指定上下文是否仍有未落盘的唤醒，避免多实例互相阻塞。
pub fn hasPendingTxNotifyIn(owner: *conn.ConnTableContext) bool {
    if (tx_tls.pending == 0) return false;
    for (tx_tls.fd_owner[0..tx_tls.fd_count]) |fd_owner| {
        if (fd_owner == owner) return true;
    }
    return false;
}

fn flushPendingTxNotifyWith(comptime writeFn: anytype) void {
    var retained: usize = 0;
    if (tx_tls.pending > 0) {
        for (tx_tls.unique_fds[0..tx_tls.fd_count], 0..) |ufd, idx| {
            const owner = tx_tls.fd_owner[idx];
            const app_fd = if (owner) |o| o.ipc_ctx.app_tx_eventfd else ipc.default_ipc.app_tx_eventfd;
            const session_ready = if (owner) |o| o.runtime_ctx.isReady() else runtime.default_runtime.isReady();
            if (ufd == tx_tls.retained_app_fd and (ufd != app_fd or !session_ready)) {
                // 延迟的共享唤醒绝不能指向 IPC 会话结束后
                // 的替换 fd。
                swallowed.note(.tx_eventfd_notify);
                continue;
            }
            if (owner) |o| {
                if (shouldDeferSharedTxNotify(o, ufd)) continue;
            }
            const err = writeTxEventfd(ufd, writeFn);
            _ = stats.ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
            if (err == .INTR and ufd == app_fd and ufd >= 0) {
                tx_tls.unique_fds[retained] = ufd;
                tx_tls.fd_owner[retained] = owner;
                retained += 1;
                continue;
            }
            if (err != .SUCCESS) {
                const previous = swallowed.notePrev(.tx_eventfd_notify);
                if (previous & 1023 == 0 and !@import("builtin").is_test) std.log.warn("TX eventfd wake failed fd={} errno={} (sampled 1/1024)", .{ ufd, @intFromEnum(err) });
            }
        }
    }
    tx_tls.fd_count = retained;
    tx_tls.pending = retained;
    tx_tls.retained_app_fd = if (retained != 0) tx_tls.unique_fds[0] else -1;
}

test "transfer: interrupted shared wake stays pending until later success" {
    const Fake = struct {
        var interrupted: bool = true;
        fn write(_: i32, _: [*]const u8, _: usize) usize {
            if (interrupted) return @bitCast(-@as(isize, @intFromEnum(std.os.linux.E.INTR)));
            return @sizeOf(u64);
        }
    };
    flushPendingTxNotify();
    const saved_fd = ipc.default_ipc.app_tx_eventfd;
    defer ipc.default_ipc.app_tx_eventfd = saved_fd;
    const saved_state = runtime.default_runtime.init_state.swap(@intFromEnum(runtime.InitState.ready), .acq_rel);
    defer runtime.default_runtime.init_state.store(saved_state, .release);
    ipc.default_ipc.app_tx_eventfd = 123456;
    Fake.interrupted = true;
    notifyTxFd(ipc.default_ipc.app_tx_eventfd);
    notifyTxFd(123457); // private fd must not survive a close/reuse boundary
    const dropped_before = swallowed.count(.tx_eventfd_notify);
    flushPendingTxNotifyWith(Fake.write);
    try std.testing.expect(hasPendingTxNotify());
    try std.testing.expectEqual(@as(usize, 1), tx_tls.fd_count);
    try std.testing.expectEqual(ipc.default_ipc.app_tx_eventfd, tx_tls.unique_fds[0]);
    try std.testing.expectEqual(dropped_before + 1, swallowed.count(.tx_eventfd_notify));
    Fake.interrupted = false;
    flushPendingTxNotifyWith(Fake.write);
    try std.testing.expect(!hasPendingTxNotify());
    try std.testing.expectEqual(@as(usize, 0), tx_tls.fd_count);
}

test "transfer: deferred shared wake is discarded after session ends" {
    const Fake = struct {
        var attempts: usize = 0;
        fn interrupt(_: i32, _: [*]const u8, _: usize) usize {
            attempts += 1;
            return @bitCast(-@as(isize, @intFromEnum(std.os.linux.E.INTR)));
        }
    };
    flushPendingTxNotify();
    const saved_fd = ipc.default_ipc.app_tx_eventfd;
    defer ipc.default_ipc.app_tx_eventfd = saved_fd;
    const saved_state = runtime.default_runtime.init_state.swap(@intFromEnum(runtime.InitState.ready), .acq_rel);
    defer runtime.default_runtime.init_state.store(saved_state, .release);
    ipc.default_ipc.app_tx_eventfd = 123456;
    Fake.attempts = 0;
    notifyTxFd(ipc.default_ipc.app_tx_eventfd);
    flushPendingTxNotifyWith(Fake.interrupt);
    try std.testing.expect(hasPendingTxNotify());
    const before = Fake.attempts;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.closed), .release);
    flushPendingTxNotifyWith(Fake.interrupt);
    try std.testing.expect(!hasPendingTxNotify());
    try std.testing.expectEqual(before, Fake.attempts);
}

test "transfer: deferred wake cannot hit a reused eventfd after session close" {
    const Fake = struct {
        fn interrupt(_: i32, _: [*]const u8, _: usize) usize {
            return @bitCast(-@as(isize, @intFromEnum(std.os.linux.E.INTR)));
        }
    };
    flushPendingTxNotify();
    const saved_fd = ipc.default_ipc.app_tx_eventfd;
    defer ipc.default_ipc.app_tx_eventfd = saved_fd;
    const saved_state = runtime.default_runtime.init_state.swap(@intFromEnum(runtime.InitState.ready), .acq_rel);
    defer runtime.default_runtime.init_state.store(saved_state, .release);
    const first = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(first));
    const fd: i32 = @intCast(first);
    ipc.default_ipc.app_tx_eventfd = fd;
    notifyTxFd(fd);
    flushPendingTxNotifyWith(Fake.interrupt);
    try std.testing.expect(hasPendingTxNotify());
    _ = std.os.linux.close(fd);
    const replacement = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(replacement));
    const new_fd: i32 = @intCast(replacement);
    defer _ = std.os.linux.close(new_fd);
    try std.testing.expectEqual(fd, new_fd);
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.closed), .release);
    flushPendingTxNotify();
    try std.testing.expect(!hasPendingTxNotify());
    var value: u64 = 0;
    const result = std.os.linux.read(new_fd, @ptrCast(&value), @sizeOf(u64));
    try std.testing.expectEqual(std.os.linux.E.AGAIN, std.os.linux.errno(result));
}

test "transfer: shared app tx wake defers while daemon is awake and flushes while sleeping" {
    const Fake = struct {
        var attempts: usize = 0;
        fn write(_: i32, _: [*]const u8, _: usize) usize {
            attempts += 1;
            return @sizeOf(u64);
        }
    };
    flushPendingTxNotify();
    Fake.attempts = 0;
    var header = std.mem.zeroes(zabi.shm_pool.ShmPoolHeader);
    header.flags = std.atomic.Value(u32).init(zabi.shm_pool.ShmWakeFlags.DAEMON_WAKE_AWARE);
    const saved_header = shm.default_context.pool_header;
    defer shm.default_context.pool_header = saved_header;
    const saved_fd = ipc.default_ipc.app_tx_eventfd;
    defer ipc.default_ipc.app_tx_eventfd = saved_fd;
    const saved_state = runtime.default_runtime.init_state.swap(@intFromEnum(runtime.InitState.ready), .acq_rel);
    defer runtime.default_runtime.init_state.store(saved_state, .release);
    ipc.default_ipc.app_tx_eventfd = 123456;
    shm.default_context.pool_header = &header;

    notifyTxFdIn(&conn.default_conn_table, 123456);
    try std.testing.expect(!hasPendingTxNotify());
    flushPendingTxNotifyWith(Fake.write);
    try std.testing.expectEqual(@as(usize, 0), Fake.attempts);

    _ = header.flags.fetchOr(zabi.shm_pool.ShmWakeFlags.DAEMON_SLEEPING, .seq_cst);
    notifyTxFdIn(&conn.default_conn_table, 123456);
    try std.testing.expect(hasPendingTxNotify());
    flushPendingTxNotifyWith(Fake.write);
    try std.testing.expectEqual(@as(usize, 1), Fake.attempts);
    try std.testing.expect(!hasPendingTxNotify());
}

test "transfer: shard-direct always defers legacy eventfd wake to direct lane wake" {
    const Fake = struct {
        var attempts: usize = 0;
        fn write(_: i32, _: [*]const u8, _: usize) usize {
            attempts += 1;
            return @sizeOf(u64);
        }
    };
    flushPendingTxNotify();
    Fake.attempts = 0;
    var header = std.mem.zeroes(zabi.shm_pool.ShmPoolHeader);
    header.flags = std.atomic.Value(u32).init(zabi.shm_pool.ShmWakeFlags.DAEMON_WAKE_AWARE);
    const saved_header = shm.default_context.pool_header;
    defer shm.default_context.pool_header = saved_header;
    const saved_layout = shm.default_context.shard_direct_layout;
    defer shm.default_context.shard_direct_layout = saved_layout;
    const saved_fd = ipc.default_ipc.app_tx_eventfd;
    defer ipc.default_ipc.app_tx_eventfd = saved_fd;
    const saved_state = runtime.default_runtime.init_state.swap(@intFromEnum(runtime.InitState.ready), .acq_rel);
    defer runtime.default_runtime.init_state.store(saved_state, .release);
    ipc.default_ipc.app_tx_eventfd = 123456;
    shm.default_context.pool_header = &header;
    shm.default_context.shard_direct_layout = std.mem.zeroes(zabi.shard_direct_shm.Layout);

    // 无论 AppShard worker 是否睡眠，旧共享 eventfd 均被直接唤醒路径取代。
    notifyTxFdIn(&conn.default_conn_table, 123456);
    try std.testing.expect(!hasPendingTxNotify());
    const sleep_bit = zabi.shm_pool.ShmWakeFlags.appWorkerSleepingBit(1) orelse return error.TestUnexpectedResult;
    _ = header.flags.fetchOr(sleep_bit, .seq_cst);
    notifyTxFdIn(&conn.default_conn_table, 123456);
    try std.testing.expect(!hasPendingTxNotify());
    flushPendingTxNotifyWith(Fake.write);
    try std.testing.expectEqual(@as(usize, 0), Fake.attempts);
}

test "transfer: interrupted eventfd wake retries and reports exhaustion" {
    const Fake = struct {
        var attempts: usize = 0;
        var always_interrupt: bool = false;
        fn write(_: i32, _: [*]const u8, _: usize) usize {
            attempts += 1;
            if (always_interrupt or attempts == 1) return @bitCast(-@as(isize, @intFromEnum(std.os.linux.E.INTR)));
            return @sizeOf(u64);
        }
    };
    Fake.attempts = 0;
    Fake.always_interrupt = false;
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, writeTxEventfd(7, Fake.write));
    try std.testing.expectEqual(@as(usize, 2), Fake.attempts);
    Fake.attempts = 0;
    Fake.always_interrupt = true;
    try std.testing.expectEqual(std.os.linux.E.INTR, writeTxEventfd(7, Fake.write));
    try std.testing.expectEqual(@as(usize, max_notify_interrupts), Fake.attempts);
}

test "transfer: saturated eventfd remains readable and invalid fd is reported" {
    const raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw));
    const fd: i32 = @intCast(raw);
    defer _ = std.os.linux.close(fd);
    const max_value: u64 = std.math.maxInt(u64) - 1;
    try std.testing.expectEqual(@as(usize, 8), std.os.linux.write(fd, @ptrCast(&max_value), 8));
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, writeTxEventfd(fd, std.os.linux.write));
    var read_value: u64 = 0;
    try std.testing.expectEqual(@as(usize, 8), std.os.linux.read(fd, @ptrCast(&read_value), 8));
    try std.testing.expectEqual(max_value, read_value);
    try std.testing.expectEqual(std.os.linux.E.BADF, writeTxEventfd(-1, std.os.linux.write));
}

test "transfer: failed eventfd flush records the dropped wake" {
    flushPendingTxNotify();
    const raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(raw));
    const fd: i32 = @intCast(raw);
    _ = std.os.linux.close(fd);
    const before = swallowed.count(.tx_eventfd_notify);
    notifyTxFd(fd);
    flushPendingTxNotify();
    try std.testing.expectEqual(before + 1, swallowed.count(.tx_eventfd_notify));
}

/// 单次 send 最多写入的字节数（POSIX 部分写语义）。
/// buf 超出返回值时调用方必须续发剩余，不能把未写部分当成已发送。
pub inline fn sendChunkLen(buf_len: usize, buffer_size: usize) usize {
    return @min(buf_len, buffer_size);
}

test "transfer: send chunk length follows POSIX partial-write contract" {
    try std.testing.expectEqual(@as(usize, 2048), sendChunkLen(4096, 2048));
    try std.testing.expectEqual(@as(usize, 2048), sendChunkLen(2048, 2048));
    try std.testing.expectEqual(@as(usize, 512), sendChunkLen(512, 2048));
    try std.testing.expectEqual(@as(usize, 0), sendChunkLen(0, 2048));
}

pub fn sendIn(shm_ctx: *shm.ShmContext, conn_ctx: *conn.ConnTableContext, conn_id: u64, buf: []const u8) !usize {
    // P0-PERF: 移除热路径中的 6 次 clock_gettime 系统调用和 3 个 CAS 循环。
    // 原实现每次 send() 调用 6 次 clock_gettime (vDSO ~20-30ns/次 = 120-180ns)
    // 加上 3 个 atomic CAS 循环用于 max 统计追踪，总计 ~200-300ns/send 开销。
    // 在 5000+ QPS 下，这相当于 ~1-1.5ms/s 的纯统计开销（~0.1% CPU）。
    _ = stats.ipc_send_calls.fetchAdd(1, .monotonic);
    const c = conn.getConnCachedIn(conn_ctx, conn_id) orelse {
        _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
        return error.BadFd;
    };

    c.mutex.lock();
    defer c.mutex.unlock();

    return sendCopyLocked(shm_ctx, conn_ctx, c, conn_id, buf);
}

fn sendCopyLocked(shm_ctx: *shm.ShmContext, conn_ctx: *conn.ConnTableContext, c: *conn.Connection, conn_id: u64, buf: []const u8) !usize {
    if (@atomicLoad(u64, &c.conn_id, .acquire) != conn_id) return error.BadFd;
    if (c.getState() == .closed) return error.ConnectionResetByPeer;

    // P3 D3.2: 协商到 Shard-Direct region 后，copy TX 直接发布到
    // per-(worker, shard) SPSC lane；未知路由 fail-closed，不回退旧 ring。
    const direct_route: ?shard_direct_tx.Route = if (shard_direct_tx.isAttached(shm_ctx)) blk: {
        const route = shard_direct_tx.routeFor(shm_ctx, c.shard_id) orelse {
            _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
            return error.BadFd;
        };
        break :blk route;
    } else null;

    // POSIX 部分写契约（docs/03_api.md：send 返回"已写字节数"）：
    // buf 超过单个 SHM buffer 时只写前缀并返回实际写入量，调用方按
    // `sent += n` 续发剩余（pipeline / tls_engine / decouple_adapter 均如此）。
    // 这里若 fail-closed，>2048B 的普通响应与 16KB TLS 握手会被直接中断。
    if (shm_ctx.buffer_size == 0) return error.WouldBlock;
    if (buf.len == 0) return 0;
    const buffer_size = @as(usize, shm_ctx.buffer_size);

    const buffers = shm_ctx.buffers orelse return error.WouldBlock;
    const buf_idx = shm_ctx.allocBufferWithWatermark(false) orelse return error.WouldBlock;

    const write_len = sendChunkLen(buf.len, buffer_size);
    if (write_len < buf.len) _ = stats.g_tx_partial_writes.fetchAdd(1, .monotonic);
    const buf_offset = @as(usize, buf_idx) * buffer_size;
    const slice = buffers[buf_offset .. buf_offset + buffer_size];
    @memcpy(slice[0..write_len], buf[0..write_len]);

    if (direct_route) |route| {
        if (!shard_direct_tx.pushCopy(shm_ctx, route, conn_id, buf_idx, 0, @intCast(write_len), 0)) {
            shm_ctx.releaseBuffer(buf_idx);
            _ = stats.ipc_tx_push_fail.fetchAdd(1, .monotonic);
            return error.WouldBlock;
        }
    } else {
        const desc = ShmDescriptor{
            .conn_id = conn_id,
            .buf_index = buf_idx,
            .offset = 0,
            .len = @intCast(write_len),
            .flags = 0,
        };

        const push_res = shm_ctx.txPushWithStatus(desc);
        if (!push_res.ok) {
            shm_ctx.releaseBuffer(buf_idx);
            _ = stats.ipc_tx_push_fail.fetchAdd(1, .monotonic);
            return error.WouldBlock;
        }
    }
    stats.noteTxPushOk(1);

    // P0-PERF 优化: 并入 notifyTxFd 批量聚合——累计 64 次才 flush 一次，
    // 由 poll.waitOn 在无即时 RX/本地工作边界 flush，busy 快路径每 16 轮兜底，
    // 消除逐 send()/逐批响应一次 eventfd write syscall 的开销。
    // 活跃度保障: waitOn 进入阻塞/epoll_wait 前必定 flushPendingTxNotify，
    // 故批处理不会造成 TX 数据滞留。
    // Shard-Direct：直接唤醒目标 AppShard worker，跳过旧共享 eventfd 链路。
    if (direct_route) |route| {
        shard_direct_tx.wakeShardIfSleeping(shm_ctx, route.shard);
    } else if (c.tx_eventfd >= 0) {
        notifyTxFdIn(conn_ctx, c.tx_eventfd);
    }

    return write_len;
}

// ============================================================================
// 历史任务15 2026-09-09: 直接 UMEM 借出零拷贝发送。
// 与 send() 不同，sendLent 不移入 SHM buffer，而是直接把用户数据写入
// daemon 共享的 UMEM 借出 chunk（lendGetSlice），再以 FLAG_LENT 描述符
// 投递。daemon 侧 is_inside 直提路径零拷贝提交到 NIC，消除
// SHM buffer 分配 + 拷贝 + daemon 侧两次 memcpy。
// 借出池耗尽时回退到普通 send（拷贝路径），保证能力不回归。
// NOTE: 依赖 app 已 mmap daemon 共享的 UMEM（见 ipc_client 初始化时
// 从 register 响应获取的 lend 几何信息）。
// ============================================================================
fn sendLentDirectIn(shm_ctx: *shm.ShmContext, conn_ctx: *conn.ConnTableContext, conn_id: u64, buf: []const u8) !usize {
    const c = conn.getConnCachedIn(conn_ctx, conn_id) orelse {
        _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
        return error.BadFd;
    };
    c.mutex.lock();
    defer c.mutex.unlock();
    if (@atomicLoad(u64, &c.conn_id, .acquire) != conn_id) return error.BadFd;
    if (c.getState() == .closed) return error.ConnectionResetByPeer;
    const route = shard_direct_tx.routeFor(shm_ctx, c.shard_id) orelse {
        _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
        return error.BadFd;
    };
    // UMEM 由控制面准备。缺少映射时在当前 lane 提交 copy。
    if (!shm_ctx.hasUmemMapped() or shm_ctx.pool_header == null) return sendCopyLocked(shm_ctx, conn_ctx, c, conn_id, buf);
    const queue_id = c.queue_id;
    const token = shm.lendAcquireTokenForQueue(shm_ctx, queue_id) orelse return sendCopyLocked(shm_ctx, conn_ctx, c, conn_id, buf);
    const chunk = token.chunk_idx;
    const gen = token.generation;
    const slice = shm.lendGetSlice(shm_ctx, queue_id, chunk, buf.len) orelse {
        _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, queue_id, chunk, gen);
        return sendCopyLocked(shm_ctx, conn_ctx, c, conn_id, buf);
    };
    @memcpy(slice[0..buf.len], buf[0..buf.len]);
    if (!shard_direct_tx.pushLent(shm_ctx, route, conn_id, chunk, 0, @intCast(buf.len), gen)) {
        _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, queue_id, chunk, gen);
        _ = stats.ipc_tx_push_fail.fetchAdd(1, .monotonic);
        return error.WouldBlock;
    }
    stats.noteTxPushOk(1);
    shard_direct_tx.wakeShardIfSleeping(shm_ctx, route.shard);
    return buf.len;
}

pub fn sendLentIn(shm_ctx: *shm.ShmContext, conn_ctx: *conn.ConnTableContext, conn_id: u64, buf: []const u8) !usize {
    // P4 D4.2/D4.5: direct 模式把 lent chunk 提交发布到协商 lane；
    // 消费端直接调用 sendLentLocked，绕过旧 LentAsyncState slot/gate/done 路径。
    if (shard_direct_tx.isAttached(shm_ctx)) return sendLentDirectIn(shm_ctx, conn_ctx, conn_id, buf);
    const c = conn.getConnCachedIn(conn_ctx, conn_id) orelse return error.BadFd;
    // 首次调用时懒加载 UMEM 共享映射；失败则回退拷贝路径。
    // Phase 8 / Task 12.5: 节流版——失败后 100ms 冷却内不再发起 UDS 探测
    // （每次探测都是一次完整命令往返），冷却结束由下一次 send 重新尝试。
    if (!shm_ctx.hasUmemMapped()) {
        if (!ipc_client.enableZeroCopyTxThrottled()) return sendIn(shm_ctx, conn_ctx, conn_id, buf);
    }
    // 借出池不可用（未启用/耗尽）→ 回退拷贝路径
    if (shm_ctx.pool_header == null) return sendIn(shm_ctx, conn_ctx, conn_id, buf);
    const queue_id = c.queue_id;
    const token = shm.lendAcquireTokenForQueue(shm_ctx, queue_id) orelse return sendIn(shm_ctx, conn_ctx, conn_id, buf);
    const chunk = token.chunk_idx;
    const gen = token.generation;
    const slice = shm.lendGetSlice(shm_ctx, queue_id, chunk, buf.len) orelse {
        _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, queue_id, chunk, gen);
        return sendIn(shm_ctx, conn_ctx, conn_id, buf);
    };
    @memcpy(slice[0..buf.len], buf[0..buf.len]);
    if (!shm.lendPushTxWithGen(shm_ctx, conn_id, chunk, 0, @intCast(buf.len), gen)) {
        _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, queue_id, chunk, gen);
        return error.WouldBlock;
    }
    // 历史任务14/15 修复: FLAG_LENT 描述符已入 TX 环，必须通知 daemon 消费，
    // 否则 daemon 阻塞在 app_tx_eventfd 上时零拷贝包将滞留。走 notifyTxFd
    // 批量聚合（阈值 64 或 waitOn 循环边界 flush），消除逐包 eventfd write。
    if (c.tx_eventfd >= 0) notifyTxFdIn(conn_ctx, c.tx_eventfd);
    return buf.len;
}

const RingDrain = struct {
    fn run(_: *conn.Connection, zlctx: *ZlstackContext) usize {
        // 在 worker 线程上执行同步补捞时使用当前线程的 worker 身份，走 own-only
        // drain：避免 caller=null 让 noteWake 对 owner（含自己）无条件写
        // queue_eventfd，并避免跨环窃取他 worker 的 RX 描述符。
        if (shm.tl_worker_id) |wid| {
            return event_queue.drainRxOwnForWaitIn(zlctx, wid).consumed;
        }
        return event_queue.drainRxRingForWorkerIn(zlctx, null);
    }
};

pub fn recvIn(zlctx: *ZlstackContext, conn_id: u64, out: []u8) !usize {
    return recvWithDrain(zlctx, conn_id, out, RingDrain);
}

fn recvWithDrain(zlctx: *ZlstackContext, conn_id: u64, out: []u8, comptime Drain: type) !usize {
    const shm_ctx = zlctx.shm_ctx;
    const conn_ctx = zlctx.conn_ctx;
    const c = conn.getConnCachedIn(conn_ctx, conn_id) orelse return error.BadFd;

    c.mutex.lock();
    defer c.mutex.unlock();

    var tried_drain = false;
    while (true) {
        var desc: ShmDescriptor = undefined;
        if (c.partial_desc) |pd| {
            desc = pd;
            c.partial_desc = null;
        } else {
            // P0-PERF: 使用 head 索引替代 orderedRemove(0)。
            if (c.rx_head < c.rx_descs.items.len) {
                desc = c.rx_descs.items[c.rx_head];
                c.rx_head += 1;
                // Compact: 当已消费超过一半时，将剩余元素移到前面
                if (c.rx_head >= c.rx_descs.items.len / 2 and c.rx_head > 0) {
                    const remaining = c.rx_descs.items.len - c.rx_head;
                    if (remaining > 0) {
                        std.mem.copyForwards(ShmDescriptor, c.rx_descs.items[0..remaining], c.rx_descs.items[c.rx_head..c.rx_descs.items.len]);
                    }
                    c.rx_descs.items.len = remaining;
                    c.rx_head = 0;
                }
            } else {
                // 队列为空，重置 head 和 len
                c.rx_head = 0;
                c.rx_descs.clearRetainingCapacity();
                try checkRxTerminal(c);
                if (c.getState() == .closed or c.getState() == .closing) return 0;

                // 并发优化：若本地未读到且尚未 drain，释放锁主动排空一次 SHM 环，防止小包/握手数据滞留
                if (!tried_drain) {
                    tried_drain = true;
                    c.mutex.unlock();
                    _ = Drain.run(c, zlctx);
                    c.mutex.lock();
                    if (c.rx_head < c.rx_descs.items.len) {
                        continue;
                    }
                }
                try checkRxTerminal(c);
                if (c.getState() == .closed or c.getState() == .closing) return 0;
                return error.WouldBlock;
            }
        }

        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                try checkRxTerminal(c);
                c.setState(.closed);
                return 0;
            }
            if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                c.setState(.closed);
                return error.ConnectionResetByPeer;
            }
            // 非终结空描述符（如纯 ACK 包）— 跳过并继续读取下一个描述符
            continue;
        }

        const slice = if (shm_ctx.buffers) |buffers| buffers[desc.buf_index * shm_ctx.buffer_size .. desc.buf_index * shm_ctx.buffer_size + shm_ctx.buffer_size] else return error.WouldBlock;
        const read_len = @min(desc.len, out.len, slice.len);
        @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);

        if (read_len < desc.len) {
            var remaining_desc = desc;
            remaining_desc.offset += @intCast(read_len);
            remaining_desc.len -= @intCast(read_len);
            c.partial_desc = remaining_desc;
        } else {
            shm.shmReleaseBuffer(desc.buf_index);
        }

        return read_len;
    }
}

pub fn recvZcTcpIn(zlctx: *ZlstackContext, conn_id: u64) !conn.ZcBuffer {
    return recvZcWithDrain(zlctx, conn_id, RingDrain);
}

fn recvZcWithDrain(zlctx: *ZlstackContext, conn_id: u64, comptime Drain: type) !conn.ZcBuffer {
    const shm_ctx = zlctx.shm_ctx;
    const conn_ctx = zlctx.conn_ctx;
    const c = conn.getConnCachedIn(conn_ctx, conn_id) orelse return error.BadFd;

    c.mutex.lock();
    defer c.mutex.unlock();

    var tried_drain = false;
    while (true) {
        // P0-PERF: 使用 head 索引替代 orderedRemove(0)，同 recv()。
        if (c.rx_head >= c.rx_descs.items.len) {
            c.rx_head = 0;
            c.rx_descs.clearRetainingCapacity();
            try checkRxTerminal(c);
            if (c.getState() == .closed or c.getState() == .closing) {
                return conn.ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
            }
            if (!tried_drain) {
                tried_drain = true;
                c.mutex.unlock();
                _ = Drain.run(c, zlctx);
                c.mutex.lock();
                if (c.rx_head < c.rx_descs.items.len) {
                    continue;
                }
            }
            try checkRxTerminal(c);
            if (c.getState() == .closed or c.getState() == .closing) return .{ .data = &.{}, .handle = @ptrFromInt(1) };
            return error.WouldBlock;
        }
        const desc = c.rx_descs.items[c.rx_head];
        c.rx_head += 1;
        if (c.rx_head >= c.rx_descs.items.len / 2 and c.rx_head > 0) {
            const remaining = c.rx_descs.items.len - c.rx_head;
            if (remaining > 0) {
                std.mem.copyForwards(ShmDescriptor, c.rx_descs.items[0..remaining], c.rx_descs.items[c.rx_head..c.rx_descs.items.len]);
            }
            c.rx_descs.items.len = remaining;
            c.rx_head = 0;
        }

        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                try checkRxTerminal(c);
                c.setState(.closed);
                return conn.ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
            } else if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                c.setState(.closed);
                return error.ConnectionResetByPeer;
            }
            // 非终结空描述符（如纯 ACK 包）— 跳过并继续读取下一个描述符
            continue;
        }

        const base_idx = desc.buf_index * shm_ctx.buffer_size + desc.offset;
        const slice = if (shm_ctx.buffers) |buffers| buffers[base_idx .. base_idx + desc.len] else return error.WouldBlock;

        return conn.ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    return sendIn(&shm.default_context, &conn.default_conn_table, conn_id, buf);
}

pub fn sendLent(conn_id: u64, buf: []const u8) !usize {
    return sendLentIn(&shm.default_context, &conn.default_conn_table, conn_id, buf);
}

pub fn recv(conn_id: u64, out: []u8) !usize {
    return recvIn(default_zlstack_context, conn_id, out);
}

pub fn recvZcTcp(conn_id: u64) !conn.ZcBuffer {
    return recvZcTcpIn(default_zlstack_context, conn_id);
}

pub fn sendBatchMulti(reqs: []const SendRequest) anyerror!usize {
    return sendBatchMultiIn(&shm.default_context, &conn.default_conn_table, reqs);
}

test "transfer: terminal RX allocation failure maps to reset after queue drains" {
    var c = conn.Connection{
        .conn_id = 99,
        .state = .closed,
        .rx_failed = true,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .rx_descs = .empty,
        .mutex = .{},
    };
    defer c.rx_descs.deinit(std.testing.allocator);
    try std.testing.expectError(error.ConnectionResetByPeer, checkRxTerminal(&c));
    c.rx_failed = false;
    try checkRxTerminal(&c);
}

pub fn releaseZcBuffer(handle: *anyopaque) void {
    const udp_lease = @import("udp_lease.zig");
    if (udp_lease.isTagged(handle)) return udp_lease.releaseIn(&udp_lease.default_lease_context, handle);
    const val = @intFromPtr(handle);
    if (val > 1) {
        shm.shmReleaseBuffer(@intCast(val - 2));
    }
}

pub fn close(conn_id: u64) !void {
    const c = conn.removeConnCached(conn_id) orelse return error.BadFd;

    // 关闭 fd 前先落盘本线程挂起的 TX 通知：若延迟到下一轮 waitOn flush，
    // 该 fd 号可能已被复用，eventfd 计数会写到无关 fd 上（误唤醒/丢唤醒）。
    flushPendingTxNotify();

    c.mutex.lock();
    c.setState(.closed);
    const rx_fd = c.rx_eventfd;
    const tx_fd = c.tx_eventfd;
    const owner = c.owner_worker_id;
    c.rx_eventfd = -1;
    c.tx_eventfd = -1;
    c.mutex.unlock();

    // P0-性能: fire-and-forget close — 发送 close 请求但不等待响应。
    // 将 close 请求放入队列，由 waitOn/driveOnce 异步 flush，避免阻塞 worker。
    // 即使对端已发 FIN (was_closed=true)，也通知 daemon 驱动本地状态机转为 CLOSED。
    close_queue.enqueuePendingClose(conn_id);

    if (rx_fd >= 0) {
        worker_epoll.connEpollDelOwner(owner, rx_fd);
        _ = std.os.linux.close(rx_fd);
    }
    if (tx_fd >= 0 and tx_fd != ipc.default_ipc.app_tx_eventfd) _ = std.os.linux.close(tx_fd);

    // 历史任务9: 连接对象回收到池并完整释放未消费与局部描述符（partial_desc + rx_descs）
    conn.releaseConn(c);
}

pub var g_zero_copy_tx: bool = false;

pub fn setZeroCopyTx(enabled: bool) void {
    g_zero_copy_tx = enabled;
}

/// 环境变量覆盖值只解析一次(-1 未解析 / 0 未设置 / 1 强制关 / 2 强制开)；
/// sendBatchMulti 每批调用本函数，perf 显示每次 getenv 占 web 侧 ~1.3% CPU。
var g_env_zero_copy_tx = std.atomic.Value(i8).init(-1);

pub fn isZeroCopyTxEnabled() bool {
    var state = g_env_zero_copy_tx.load(.monotonic);
    if (state == -1) {
        state = 0;
        if (std.c.getenv("ZLWEBSERVER_ZERO_COPY_TX")) |ptr| {
            const v = std.mem.span(ptr);
            if (std.mem.eql(u8, v, "0") or std.mem.eql(u8, v, "false")) {
                state = 1;
            } else if (std.mem.eql(u8, v, "1") or std.mem.eql(u8, v, "true")) {
                state = 2;
            }
        }
        g_env_zero_copy_tx.store(state, .monotonic);
    }
    if (state == 1) return false;
    if (state == 2) return true;
    return g_zero_copy_tx;
}

fn reclaimUnsubmitted(shm_ctx: *shm.ShmContext, desc: ShmDescriptor, lend_queue: u32) void {
    if (desc.flags & zabi.ipc.ShmDescriptor.FLAG_LENT != 0) {
        const gen = zabi.ipc.ShmDescriptor.unpackLendGeneration(desc.flags);
        _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, lend_queue, desc.buf_index, gen);
    } else if (desc.buf_index != 0) {
        shm.shmReleaseBuffer(desc.buf_index);
    }
}

test "transfer: unsubmitted lent chunk returns to its original queue after connection removal" {
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.lend_queue_count = 2;
    for (0..2) |i| {
        const queue = &header.lend_queues[i];
        queue.chunk_base = 100;
        queue.chunk_count = 1;
        queue.free_count = .init(0);
        queue.free_head = .init(zabi.shm_pool.INVALID_LENT_CHUNK);
    }
    const stack = try std.testing.allocator.alloc(u64, shm.MAX_LEND_STACK_PER_QUEUE + 1);
    defer std.testing.allocator.free(stack);
    @memset(stack, 0);
    stack[0] = zabi.shm_pool.packActiveNode(.app_borrowed, 1, 0, 0);
    stack[shm.MAX_LEND_STACK_PER_QUEUE] = zabi.shm_pool.packActiveNode(.app_borrowed, 1, 0, 0);
    const old_header = shm.default_context.pool_header;
    const old_stack = shm.default_context.lend_stack;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.lend_stack = old_stack;
    }
    shm.default_context.pool_header = header;
    shm.default_context.lend_stack = stack;
    const desc = ShmDescriptor{ .conn_id = std.math.maxInt(u64), .buf_index = 100, .offset = 0, .len = 1, .flags = zabi.ipc.ShmDescriptor.packLendFlags(1) };
    reclaimUnsubmitted(&shm.default_context, desc, 1);
    try std.testing.expectEqual(@as(u32, 0), header.lend_queues[0].free_count.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), header.lend_queues[1].free_count.load(.acquire));
}

/// P3 D3.2 + P4 D4.2: 批量发送直接发布到协商 lane，保持「成功前缀条数」契约。
/// zero_copy_tx 可用时使用 UMEM lent chunk（与旧 sendBatchMulti 对齐），否则 copy SHM buffer。
fn sendBatchMultiDirectIn(
    shm_ctx: *shm.ShmContext,
    conn_ctx: *conn.ConnTableContext,
    reqs: []const SendRequest,
) anyerror!usize {
    const buffers = shm_ctx.buffers orelse return error.WouldBlock;
    if (shm_ctx.buffer_size == 0) return error.WouldBlock;
    const capacity = @as(usize, shm_ctx.buffer_size);
    const zc_tx = isZeroCopyTxEnabled() and shm_ctx.hasUmemMapped() and
        shm.lendTxMode(shm_ctx) == .zero_copy;
    var pushed: usize = 0;
    var wake_shards: u32 = 0;

    for (reqs) |req| {
        const c = conn.getConnCachedIn(conn_ctx, req.conn_id) orelse {
            _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
            break;
        };
        c.mutex.lock();
        if (@atomicLoad(u64, &c.conn_id, .acquire) != req.conn_id or c.getState() == .closed) {
            c.mutex.unlock();
            break;
        }
        const route = shard_direct_tx.routeFor(shm_ctx, c.shard_id) orelse {
            c.mutex.unlock();
            _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
            break;
        };

        var buf_idx: u32 = 0;
        var is_lent = false;
        var lent_gen: u32 = 0;
        var write_slice: []u8 = undefined;
        const lend_queue = c.queue_id;

        if (zc_tx) {
            if (shm.lendAcquireTokenForQueue(shm_ctx, lend_queue)) |token| {
                if (shm.lendGetSlice(shm_ctx, lend_queue, token.chunk_idx, req.buf.len)) |slice| {
                    buf_idx = token.chunk_idx;
                    lent_gen = token.generation;
                    is_lent = true;
                    write_slice = slice;
                    _ = shm.g_lend_hit_count.fetchAdd(1, .monotonic);
                } else {
                    _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, lend_queue, token.chunk_idx, token.generation);
                }
            }
        }
        if (!is_lent) {
            if (zc_tx) _ = shm.g_lend_spill_count.fetchAdd(1, .monotonic);
            const shm_idx = shm_ctx.allocBufferWithWatermark(false) orelse {
                c.mutex.unlock();
                if (pushed > 0) break;
                return error.WouldBlock;
            };
            buf_idx = shm_idx;
            const buf_offset = @as(usize, shm_idx) * capacity;
            write_slice = buffers[buf_offset .. buf_offset + capacity];
        }

        if (req.buf.len > write_slice.len) {
            if (is_lent) {
                _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, lend_queue, buf_idx, lent_gen);
            } else {
                shm_ctx.releaseBuffer(buf_idx);
            }
            c.mutex.unlock();
            _ = stats.g_tx_truncated.fetchAdd(1, .monotonic);
            if (pushed > 0) break;
            return error.MessageTooBig;
        }
        const write_len = req.buf.len;
        @memcpy(write_slice[0..write_len], req.buf[0..write_len]);

        const ok = if (is_lent)
            shard_direct_tx.pushLent(shm_ctx, route, req.conn_id, buf_idx, 0, @intCast(write_len), lent_gen)
        else
            shard_direct_tx.pushCopy(shm_ctx, route, req.conn_id, buf_idx, 0, @intCast(write_len), 0);
        if (!ok) {
            if (is_lent) {
                _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, lend_queue, buf_idx, lent_gen);
            } else {
                shm_ctx.releaseBuffer(buf_idx);
            }
            c.mutex.unlock();
            _ = stats.ipc_tx_push_fail.fetchAdd(1, .monotonic);
            if (pushed > 0) break;
            return error.WouldBlock;
        }
        c.mutex.unlock();
        stats.noteTxPushOk(1);
        pushed += 1;
        wake_shards |= @as(u32, 1) << @intCast(route.shard);
    }

    if (pushed == 0) return 0;
    var shards = wake_shards;
    while (shards != 0) {
        const shard: u16 = @intCast(@ctz(shards));
        shards &= shards - 1;
        shard_direct_tx.wakeShardIfSleeping(shm_ctx, shard);
    }
    return pushed;
}

pub fn sendBatchMultiIn(shm_ctx: *shm.ShmContext, conn_ctx: *conn.ConnTableContext, reqs: []const SendRequest) anyerror!usize {
    if (reqs.len == 0) return 0;
    if (shard_direct_tx.isAttached(shm_ctx)) return sendBatchMultiDirectIn(shm_ctx, conn_ctx, reqs);
    const buffers = shm_ctx.buffers orelse return error.WouldBlock;

    // P2-8: 同 conn 批量锁优化——如果连续多个请求属于同一连接，
    // 可以复用已持有的锁避免重复 lock/unlock 开销。
    // 当前实现按前缀契约在首个失败处 break，同 conn 连续请求天然复用缓存行。
    // 进一步优化（合并同 conn 锁）需改变前缀契约，暂保持当前行为。
    var descs: [128]ShmDescriptor = undefined;
    var lend_queues: [128]u32 = undefined;
    var unique_fds: [16]i32 = [_]i32{-1} ** 16;
    var fd_count: usize = 0;
    var count: usize = 0;

    const max_batch = @min(reqs.len, descs.len);

    // Phase 8 / Task 12.3: 三重门控——①用户配置开关（forced_off 语义保留）；
    // ②daemon Lend Arbiter 水位快照（copy 模式不尝试借出，省一次失败 CAS）；
    // ③UMEM 已映射。mode=copy（旧 daemon/耗尽/低水位）时自动走 SHM 拷贝通道。
    const zc_tx = isZeroCopyTxEnabled() and
        shm.lendTxMode(shm_ctx) == .zero_copy and
        (shm_ctx.hasUmemMapped() or blk: {
            ipc_client.enableZeroCopyTx() catch {
                // 启用失败会走拷贝路径（功能不丢），但需要计数以便定位降级。
                swallowed.note(.zc_enable);
            };
            break :blk shm_ctx.hasUmemMapped();
        });

    for (reqs[0..max_batch]) |req| {
        const c = conn.getConnCachedIn(conn_ctx, req.conn_id) orelse {
            _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
            // 调用方将返回计数视为成功前缀
            // 处理 reqs。遇到首个无效条目即停止，避免后续成功
            // 被错误归属到别的连接。
            break;
        };
        c.mutex.lock();
        if (c.getState() == .closed) {
            c.mutex.unlock();
            // 保持 sendBatchMulti 的前缀计数契约：worker 会在
            // 下一轮重新排队此请求及其后的所有请求。
            break;
        }

        var buf_idx: u32 = 0;
        var is_lent = false;
        var lent_gen: u32 = 0;
        var write_slice: []u8 = undefined;

        if (zc_tx) {
            if (shm.lendAcquireTokenForQueue(shm_ctx, c.queue_id)) |token| {
                if (shm.lendGetSlice(shm_ctx, c.queue_id, token.chunk_idx, req.buf.len)) |slice| {
                    buf_idx = token.chunk_idx;
                    lent_gen = token.generation;
                    is_lent = true;
                    write_slice = slice;
                    // Phase 8 / Task 12.4 观测: 零拷贝命中
                    _ = shm.g_lend_hit_count.fetchAdd(1, .monotonic);
                } else {
                    _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, c.queue_id, token.chunk_idx, token.generation);
                }
            }
        }

        if (!is_lent) {
            // Phase 8 / Task 12.4 观测: mode=zero_copy 但借出失败 → 溢出拷贝
            // （设计 §4 fail-safe：自动降级写 SHM ring，绝不阻塞）
            if (zc_tx) _ = shm.g_lend_spill_count.fetchAdd(1, .monotonic);
            const shm_idx = shm_ctx.allocBufferWithWatermark(false) orelse {
                c.mutex.unlock();
                if (count > 0) break;
                return error.WouldBlock;
            };
            buf_idx = shm_idx;
            const buf_offset = @as(usize, shm_idx) * @as(usize, shm_ctx.buffer_size);
            write_slice = buffers[buf_offset .. buf_offset + shm_ctx.buffer_size];
        }

        if (req.buf.len > write_slice.len) {
            // 批量接口按"成功条数"返回，无法表达部分写：超长请求 fail-closed，
            // 由调用方按 maxSendPayload() 切片（未切片时本轮前缀返回、下轮报错关连接）。
            if (is_lent) {
                _ = shm.lendReturnChunkForQueueWithGen(shm_ctx, c.queue_id, buf_idx, lent_gen);
            } else {
                shm_ctx.releaseBuffer(buf_idx);
            }
            c.mutex.unlock();
            _ = stats.g_tx_truncated.fetchAdd(1, .monotonic);
            // 保持 sendBatchMulti 的前缀计数契约：已成功的部分照常返回。
            if (count > 0) break;
            return error.MessageTooBig;
        }

        const write_len = req.buf.len;
        @memcpy(write_slice[0..write_len], req.buf[0..write_len]);

        descs[count] = ShmDescriptor{
            .conn_id = req.conn_id,
            .buf_index = buf_idx,
            .offset = 0,
            .len = @intCast(write_len),
            .flags = if (is_lent) zabi.ipc.ShmDescriptor.packLendFlags(lent_gen) else 0,
        };
        lend_queues[count] = c.queue_id;

        const tx_efd = c.tx_eventfd;
        c.mutex.unlock();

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

    // 真正批量推送：通过 txPushBatchWithStatus 一次性预留槽位并原子写入
    const push_res = shm_ctx.txPushBatchWithStatus(descs[0..count]);
    const pushed = push_res.pushed;
    if (pushed > 0) {
        stats.noteTxPushOk(pushed);
    }

    // 如果队列已满导致部分未能推送，释放未推入的 SHM 缓冲或归还借出 chunk
    if (pushed < count) {
        for (descs[pushed..count], lend_queues[pushed..count]) |desc, lend_queue| reclaimUnsubmitted(shm_ctx, desc, lend_queue);
        if (pushed == 0) return error.WouldBlock;
    }

    for (unique_fds[0..fd_count]) |ufd| {
        addPendingTxFd(ufd, conn_ctx);
    }
    tx_tls.pending += pushed;

    // 仅累计到批量阈值再落盘：原实现在此处无条件 flush，使每批响应都触发一次
    // eventfd_write 系统调用（实测 zlwebserver 约 1.5 次 write()/请求、108k/s）。
    // 活跃度由 poll.waitOn 保证：无即时 RX/本地工作时必定 flush，busy 快路径
    // 每 16 轮兜底 flush 一次，持续繁忙流则由本阈值（64）兜底。
    if (tx_tls.pending >= TX_NOTIFY_BATCH_THRESHOLD) {
        flushPendingTxNotify();
    }

    return pushed;
}

test "transfer: recv reports terminal RX failure raised by its own drain immediately" {
    const OomDrain = struct {
        fn run(c: *conn.Connection, _: *ZlstackContext) usize {
            c.rx_failed = true;
            c.setState(.closed);
            return 1;
        }
    };
    const id: u64 = 0xA771_0042;
    const c = try conn.allocConn();
    c.conn_id = id;
    c.setState(.connected);
    try conn.putConnCached(id, c);
    defer {
        _ = conn.removeConnCached(id);
        conn.releaseConn(c);
    }
    var out: [1]u8 = undefined;
    try std.testing.expectError(error.ConnectionResetByPeer, recvWithDrain(default_zlstack_context, id, &out, OomDrain));
    c.rx_failed = false;
    c.setState(.connected);
    try std.testing.expectError(error.ConnectionResetByPeer, recvZcWithDrain(default_zlstack_context, id, OomDrain));
}

test "transfer: shard-direct sendIn preserves partial write, fail-closed route and backpressure" {
    const testing = std.testing;
    const sd = zabi.shard_direct_shm;
    const layout = try sd.computeLayout(1, 2, 2);
    const region = try testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer testing.allocator.free(region);
    const region_header: *sd.ShardDirectRegionHeader = @ptrCast(@alignCast(region.ptr));
    sd.initHeader(region_header, 810, 7, layout);
    for (0..layout.lane_count) |li| {
        const lane_ctrl = sd.laneControlPtr(region, layout, li);
        lane_ctrl.* = .{
            .capacity = layout.ring_capacity,
            .mask = layout.ring_mask,
            .worker_index = @intCast(li / (2 * @as(usize, layout.shard_count))),
            .shard_index = @intCast((li / 2) % @as(usize, layout.shard_count)),
            .kind = @intCast(li & 1),
            .epoch = 7,
        };
    }

    var header = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 5;
    header.buffer_size = 8;
    header.free_stack_top = 4;
    var free_stack = [_]u32{ 1, 2, 3, 4 };
    var ref_counts: [5]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*rc| rc.* = std.atomic.Value(u32).init(0);
    var buffers = [_]u8{0} ** (5 * 8);

    var shm_ctx = shm.ShmContext{
        .pool_header = &header,
        .free_stack = &free_stack,
        .ref_counts = &ref_counts,
        .buffers = &buffers,
        .buffer_size = 8,
        .buffer_count = 5,
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    defer {
        _ = shm_ctx.drainLocalMagazine();
    }

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 0;

    var table = conn.ConnTableContext{ .shm_ctx = &shm_ctx };
    defer _ = conn.removeConnCachedIn(&table, 77);
    var connection = conn.Connection{
        .conn_id = 77,
        .state = .connected,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .rx_descs = .empty,
        .mutex = .{},
        .shard_id = 1,
    };
    try conn.putConnCachedIn(&table, 77, &connection);

    // 1) 超过单 SHM buffer 的 send 保持 POSIX 前缀写出语义并直写 shard lane。
    var payload: [20]u8 = [_]u8{0xAB} ** 20;
    const written = try sendIn(&shm_ctx, &table, 77, payload[0..]);
    try testing.expectEqual(@as(usize, 8), written);
    const lane_index = shard_direct_tx.laneIndex(layout, 0, 1);
    const lane = sd.laneControlPtr(region, layout, lane_index);
    try testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    const desc = sd.slotDescPtr(region, layout, lane_index, 0).*;
    try testing.expectEqual(@as(u64, 77), desc.conn_id);
    try testing.expectEqual(@as(u32, 8), desc.len);
    try testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.copy_tx)), desc.kind);
    shm_ctx.releaseBuffer(desc.buf_index);
    _ = shm_ctx.drainLocalMagazine();
    lane.read_index.store(1, .release);

    // 2) 未知 shard 路由 fail-closed，不写入旧/新环也不泄漏 buffer。
    connection.shard_id = 2;
    try testing.expectError(error.BadFd, sendIn(&shm_ctx, &table, 77, payload[0..]));
    try testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
    connection.shard_id = 1;

    // 3) lane 满返回 WouldBlock 并归还本次分配的 buffer。
    lane.write_index.store(2, .release);
    lane.read_index.store(0, .release);
    try testing.expectError(error.WouldBlock, sendIn(&shm_ctx, &table, 77, payload[0..]));
    _ = shm_ctx.drainLocalMagazine();
    try testing.expectEqual(@as(u32, 4), header.free_stack_top);
}

test "transfer: shard-direct sendLentIn publishes lent descriptor and returns chunk on backpressure" {
    const testing = std.testing;
    const sd = zabi.shard_direct_shm;
    const layout = try sd.computeLayout(1, 2, 2);
    const region = try testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer testing.allocator.free(region);
    const region_header: *sd.ShardDirectRegionHeader = @ptrCast(@alignCast(region.ptr));
    sd.initHeader(region_header, 811, 7, layout);
    for (0..layout.lane_count) |li| {
        const lane_ctrl = sd.laneControlPtr(region, layout, li);
        lane_ctrl.* = .{
            .capacity = layout.ring_capacity,
            .mask = layout.ring_mask,
            .worker_index = @intCast(li / (2 * @as(usize, layout.shard_count))),
            .shard_index = @intCast((li / 2) % @as(usize, layout.shard_count)),
            .kind = @intCast(li & 1),
            .epoch = 7,
        };
    }

    const umem = try testing.allocator.alloc(u8, 3 * 4096);
    defer testing.allocator.free(umem);
    @memset(umem, 0);
    const lend_stack = try testing.allocator.alloc(u64, zabi.shm_pool.MAX_LEND_STACK_PER_QUEUE);
    defer testing.allocator.free(lend_stack);
    @memset(lend_stack, 0);
    lend_stack[0] = 2;
    lend_stack[1] = zabi.shm_pool.INVALID_CHUNK_U32;

    var header = std.mem.zeroes(shm.ShmPoolHeader);
    header.lend_queue_count = 1;
    header.buffer_count = 3;
    header.buffer_size = 8;
    header.free_stack_top = 2;
    header.lend_queues[0].chunk_base = 1;
    header.lend_queues[0].chunk_count = 2;
    header.lend_queues[0].free_count = std.atomic.Value(u32).init(2);
    header.lend_queues[0].free_head = std.atomic.Value(u64).init(zabi.shm_pool.packHead(7, 1));
    header.umem_chunk_size = 4096;
    header.umem_size = umem.len;

    var free_stack = [_]u32{ 1, 2 };
    var ref_counts = [_]std.atomic.Value(u32){.init(0)} ** 3;
    var buffers: [24]u8 = @splat(0);
    var shm_ctx = shm.ShmContext{
        .pool_header = &header,
        .free_stack = &free_stack,
        .ref_counts = &ref_counts,
        .buffers = &buffers,
        .buffer_size = 8,
        .buffer_count = 3,
        .lend_stack = lend_stack,
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    defer _ = shm_ctx.drainLocalMagazine();
    shm_ctx.umem_maps[0] = umem.ptr;

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 0;

    var table = conn.ConnTableContext{ .shm_ctx = &shm_ctx };
    defer _ = conn.removeConnCachedIn(&table, 78);
    var connection = conn.Connection{
        .conn_id = 78,
        .state = .connected,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .rx_descs = .empty,
        .mutex = .{},
        .shard_id = 0,
        .queue_id = 0,
    };
    try conn.putConnCachedIn(&table, 78, &connection);

    var payload: [32]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @intCast(0x40 + i);
    const written = try sendLentIn(&shm_ctx, &table, 78, payload[0..]);
    try testing.expectEqual(@as(usize, 32), written);

    const lane_index = shard_direct_tx.laneIndex(layout, 0, 0);
    const lane = sd.laneControlPtr(region, layout, lane_index);
    try testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    const desc = sd.slotDescPtr(region, layout, lane_index, 0).*;
    try testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.lent_tx)), desc.kind);
    try testing.expectEqual(@as(u16, @intCast(zabi.ipc.ShmDescriptor.FLAG_LENT)), desc.flags);
    try testing.expectEqual(@as(u32, 1), desc.generation);
    try testing.expectEqual(@as(u32, 1), desc.buf_index);
    try testing.expectEqual(@as(u32, 32), desc.len);
    try testing.expectEqual(@as(u64, 78), desc.conn_id);
    const payload_off = 1 * 4096 + @as(usize, zabi.ipc.UMEM_HEADROOM);
    try testing.expectEqualSlices(u8, payload[0..], umem[payload_off .. payload_off + payload.len]);
    try testing.expectEqual(@as(u32, 1), header.lend_queues[0].free_count.load(.acquire));
    try testing.expect(shm.lendReturnChunkForQueueWithGen(&shm_ctx, 0, 1, 1));
    try testing.expectEqual(@as(u32, 2), header.lend_queues[0].free_count.load(.acquire));

    // lane 满时归还刚借出的 chunk 并返回 WouldBlock。
    lane.write_index.store(2, .release);
    lane.read_index.store(0, .release);
    try testing.expectError(error.WouldBlock, sendLentIn(&shm_ctx, &table, 78, payload[0..]));
    try testing.expectEqual(@as(u32, 2), header.lend_queues[0].free_count.load(.acquire));

    // 模拟已消费的槽；借出载荷超限时，仍在同一连接锁内发布 copy 前缀。
    lane.read_index.store(2, .release);
    const oversized = [_]u8{0x5a} ** 4097;
    try testing.expectEqual(@as(usize, 8), try sendLentIn(&shm_ctx, &table, 78, &oversized));
    const fallback = sd.slotDescPtr(region, layout, lane_index, 2).*;
    try testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.copy_tx)), fallback.kind);
    try testing.expectEqual(@as(u64, 78), fallback.conn_id);
    try testing.expectEqual(@as(u32, 2), header.lend_queues[0].free_count.load(.acquire));
    shm_ctx.releaseBuffer(fallback.buf_index);
    _ = shm_ctx.drainLocalMagazine();
    try testing.expectEqual(@as(u32, 2), header.free_stack_top);

    // 未准备 UMEM 时，单次与批量发送继续发布到 direct copy lane。
    lane.read_index.store(3, .release);
    shm_ctx.umem_maps[0] = null;
    try testing.expectEqual(@as(usize, 8), try sendLentIn(&shm_ctx, &table, 78, payload[0..8]));
    try testing.expectEqual(@as(usize, 1), try sendBatchMultiIn(&shm_ctx, &table, &.{.{ .conn_id = 78, .buf = payload[8..16] }}));
    for (3..5) |index| {
        const copy = sd.slotDescPtr(region, layout, lane_index, index).*;
        try testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.copy_tx)), copy.kind);
        shm_ctx.releaseBuffer(copy.buf_index);
    }
    _ = shm_ctx.drainLocalMagazine();
    try testing.expectEqual(@as(u32, 2), header.free_stack_top);
    connection.setState(.closed);
    try testing.expectError(error.ConnectionResetByPeer, sendLentIn(&shm_ctx, &table, 78, payload[0..]));
    try testing.expectEqual(@as(u64, 5), lane.write_index.load(.acquire));
}
