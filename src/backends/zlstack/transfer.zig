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

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const SendRequest = socket_traits.SendRequest;

fn checkRxTerminal(c: *const conn.Connection) error{ConnectionResetByPeer}!void {
    if (c.rx_failed) return error.ConnectionResetByPeer;
}

threadlocal var tl_pending_tx_notifies: usize = 0;
threadlocal var tl_unique_fds: [16]i32 = [_]i32{-1} ** 16;
threadlocal var tl_fd_count: usize = 0;
threadlocal var tl_retained_app_fd: i32 = -1;

pub const TX_NOTIFY_BATCH_THRESHOLD: usize = 64;
const max_notify_interrupts = 16;

/// EAGAIN on a nonblocking eventfd means its counter is already saturated and
/// therefore readable. Other failures are not evidence of a successful wake.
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
inline fn addPendingTxFd(tx_fd: i32) void {
    if (tx_fd < 0) return;
    for (tl_unique_fds[0..tl_fd_count]) |existing| {
        if (existing == tx_fd) return;
    }
    if (tl_fd_count >= tl_unique_fds.len) {
        flushPendingTxNotify();
    }
    tl_unique_fds[tl_fd_count] = tx_fd;
    tl_fd_count += 1;
}

pub fn notifyTxFd(tx_fd: i32) void {
    if (tx_fd < 0) return;
    addPendingTxFd(tx_fd);
    tl_pending_tx_notifies += 1;
    if (tl_pending_tx_notifies >= TX_NOTIFY_BATCH_THRESHOLD) {
        flushPendingTxNotify();
    }
}

/// Shared app fd interruptions remain retryable while the session is live.
/// Private or failed fds are never retained past their owner's close.
pub fn flushPendingTxNotify() void {
    flushPendingTxNotifyWith(std.os.linux.write);
}

pub fn hasPendingTxNotify() bool {
    return tl_pending_tx_notifies != 0;
}

fn flushPendingTxNotifyWith(comptime writeFn: anytype) void {
    var retained: usize = 0;
    if (tl_pending_tx_notifies > 0) {
        for (tl_unique_fds[0..tl_fd_count]) |ufd| {
            if (ufd == tl_retained_app_fd and
                (ufd != ipc.default_ipc.app_tx_eventfd or runtime.default_runtime.init_state.load(.acquire) != @intFromEnum(runtime.InitState.ready)))
            {
                // A deferred shared wake must never target a replacement fd
                // after its IPC session has ended.
                swallowed.note(.tx_eventfd_notify);
                continue;
            }
            const err = writeTxEventfd(ufd, writeFn);
            _ = stats.ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
            if (err == .INTR and ufd == ipc.default_ipc.app_tx_eventfd and ufd >= 0) {
                tl_unique_fds[retained] = ufd;
                retained += 1;
                continue;
            }
            if (err != .SUCCESS) {
                const previous = swallowed.notePrev(.tx_eventfd_notify);
                if (previous & 1023 == 0 and !@import("builtin").is_test) std.log.warn("TX eventfd wake failed fd={} errno={} (sampled 1/1024)", .{ ufd, @intFromEnum(err) });
            }
        }
    }
    tl_fd_count = retained;
    tl_pending_tx_notifies = retained;
    tl_retained_app_fd = if (retained != 0) tl_unique_fds[0] else -1;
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
    try std.testing.expectEqual(@as(usize, 1), tl_fd_count);
    try std.testing.expectEqual(ipc.default_ipc.app_tx_eventfd, tl_unique_fds[0]);
    try std.testing.expectEqual(dropped_before + 1, swallowed.count(.tx_eventfd_notify));
    Fake.interrupted = false;
    flushPendingTxNotifyWith(Fake.write);
    try std.testing.expect(!hasPendingTxNotify());
    try std.testing.expectEqual(@as(usize, 0), tl_fd_count);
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

pub fn send(conn_id: u64, buf: []const u8) !usize {
    // P0-PERF: 移除热路径中的 6 次 clock_gettime 系统调用和 3 个 CAS 循环。
    // 原实现每次 send() 调用 6 次 clock_gettime (vDSO ~20-30ns/次 = 120-180ns)
    // 加上 3 个 atomic CAS 循环用于 max 统计追踪，总计 ~200-300ns/send 开销。
    // 在 5000+ QPS 下，这相当于 ~1-1.5ms/s 的纯统计开销（~0.1% CPU）。
    _ = stats.ipc_send_calls.fetchAdd(1, .monotonic);
    const c = conn.getConnCached(conn_id) orelse {
        _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
        return error.BadFd;
    };

    c.mutex.lock();
    defer c.mutex.unlock();

    if (c.getState() == .closed) return error.ConnectionResetByPeer;

    // POSIX 部分写契约（docs/03_api.md：send 返回"已写字节数"）：
    // buf 超过单个 SHM buffer 时只写前缀并返回实际写入量，调用方按
    // `sent += n` 续发剩余（pipeline / tls_engine / decouple_adapter 均如此）。
    // 这里若 fail-closed，>2048B 的普通响应与 16KB TLS 握手会被直接中断。
    if (shm.default_context.buffer_size == 0) return error.WouldBlock;
    if (buf.len == 0) return 0;
    const buffer_size = @as(usize, shm.default_context.buffer_size);

    const buffers = shm.default_context.buffers orelse return error.WouldBlock;
    const buf_idx = shm.shmAllocBufferWithWatermark(false) orelse return error.WouldBlock;

    const write_len = sendChunkLen(buf.len, buffer_size);
    if (write_len < buf.len) _ = stats.g_tx_partial_writes.fetchAdd(1, .monotonic);
    const buf_offset = @as(usize, buf_idx) * buffer_size;
    const slice = buffers[buf_offset .. buf_offset + buffer_size];
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = conn_id,
        .buf_index = buf_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    const push_res = shm.txPushWithStatus(desc);
    if (!push_res.ok) {
        shm.shmReleaseBuffer(buf_idx);
        _ = stats.ipc_tx_push_fail.fetchAdd(1, .monotonic);
        return error.WouldBlock;
    }
    _ = stats.ipc_tx_push_ok.fetchAdd(1, .monotonic);

    // P0-PERF 优化: 并入 notifyTxFd 批量聚合——累计 64 次才 flush 一次，
    // 由 waitOn 循环边界（poll.zig:24）与 sendBatchMulti 尾部兜底落盘，
    // 消除逐 send() 一次 eventfd write syscall 的开销。
    // 活跃度保障: 事件循环每次回到 waitOn 时无条件 flushPendingTxNotify，
    // 故批处理不会造成 TX 数据滞留。
    if (c.tx_eventfd >= 0) notifyTxFd(c.tx_eventfd);

    return write_len;
}

// ==========================================================================
// P0-TASK15 2026-09-09: 直接 UMEM 借出零拷贝发送。
// 与 send() 不同，sendLent 不移入 SHM buffer，而是直接把用户数据写入
// daemon 共享的 UMEM 借出 chunk（lendGetSlice），再以 FLAG_LENT 描述符
// 投递。daemon 侧 is_inside 直提路径零拷贝提交到 NIC，消除
// SHM buffer 分配 + 拷贝 + daemon 侧两次 memcpy。
// 借出池耗尽时回退到普通 send（拷贝路径），保证能力不回归。
// NOTE: 依赖 app 已 mmap daemon 共享的 UMEM（见 ipc_client 初始化时
// 从 register 响应获取的 lend 几何信息）。
// ==========================================================================
pub fn sendLent(conn_id: u64, buf: []const u8) !usize {
    const c = conn.getConnCached(conn_id) orelse return error.BadFd;
    // 首次调用时懒加载 UMEM 共享映射；失败则回退拷贝路径。
    // Phase 8 / Task 12.5: 节流版——失败后 100ms 冷却内不再发起 UDS 探测
    // （每次探测都是一次完整命令往返），冷却结束由下一次 send 重新尝试。
    if (!shm.hasUmemMapped()) {
        if (!ipc_client.enableZeroCopyTxThrottled()) return send(conn_id, buf);
    }
    // 借出池不可用（未启用/耗尽）→ 回退拷贝路径
    if (shm.default_context.pool_header == null) return send(conn_id, buf);
    const queue_id = c.queue_id;
    const token = shm.lendAcquireTokenForQueue(queue_id) orelse return send(conn_id, buf);
    const chunk = token.chunk_idx;
    const gen = token.generation;
    const slice = shm.lendGetSlice(queue_id, chunk, buf.len) orelse {
        _ = shm.lendReturnChunkForQueueWithGen(queue_id, chunk, gen);
        return send(conn_id, buf);
    };
    @memcpy(slice[0..buf.len], buf[0..buf.len]);
    if (!shm.lendPushTxWithGen(conn_id, chunk, 0, @intCast(buf.len), gen)) {
        _ = shm.lendReturnChunkForQueueWithGen(queue_id, chunk, gen);
        return error.WouldBlock;
    }
    // P0-TASK14/15 修复: FLAG_LENT 描述符已入 TX 环，必须通知 daemon 消费，
    // 否则 daemon 阻塞在 app_tx_eventfd 上时零拷贝包将滞留。走 notifyTxFd
    // 批量聚合（阈值 64 或 waitOn 循环边界 flush），消除逐包 eventfd write。
    if (c.tx_eventfd >= 0) notifyTxFd(c.tx_eventfd);
    return buf.len;
}

const RingDrain = struct {
    fn run(_: *conn.Connection) usize {
        return event_queue.drainRxRingForWorker(null);
    }
};

pub fn recv(conn_id: u64, out: []u8) !usize {
    return recvWithDrain(conn_id, out, RingDrain);
}

fn recvWithDrain(conn_id: u64, out: []u8, comptime Drain: type) !usize {
    const c = conn.getConnCached(conn_id) orelse return error.BadFd;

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
                    _ = Drain.run(c);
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

        const slice = if (shm.default_context.buffers) |buffers| buffers[desc.buf_index * shm.default_context.buffer_size .. desc.buf_index * shm.default_context.buffer_size + shm.default_context.buffer_size] else return error.WouldBlock;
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

pub fn recvZcTcp(conn_id: u64) !conn.ZcBuffer {
    return recvZcWithDrain(conn_id, RingDrain);
}

fn recvZcWithDrain(conn_id: u64, comptime Drain: type) !conn.ZcBuffer {
    const c = conn.getConnCached(conn_id) orelse return error.BadFd;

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
                _ = Drain.run(c);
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

        const base_idx = desc.buf_index * shm.default_context.buffer_size + desc.offset;
        const slice = if (shm.default_context.buffers) |buffers| buffers[base_idx .. base_idx + desc.len] else return error.WouldBlock;

        return conn.ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }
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
    if (udp_lease.isTagged(handle)) return udp_lease.release(handle);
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

    // P0-TASK9: 连接对象回收到池并完整释放未消费与局部描述符（partial_desc + rx_descs）
    conn.releaseConn(c);
}

pub var g_zero_copy_tx: bool = false;

pub fn setZeroCopyTx(enabled: bool) void {
    g_zero_copy_tx = enabled;
}

pub fn isZeroCopyTxEnabled() bool {
    if (std.c.getenv("ZLWEBSERVER_ZERO_COPY_TX")) |ptr| {
        const v = std.mem.span(ptr);
        if (std.mem.eql(u8, v, "0") or std.mem.eql(u8, v, "false")) return false;
        if (std.mem.eql(u8, v, "1") or std.mem.eql(u8, v, "true")) return true;
    }
    return g_zero_copy_tx;
}

fn reclaimUnsubmitted(desc: ShmDescriptor, lend_queue: u32) void {
    if (desc.flags & zabi.ipc.ShmDescriptor.FLAG_LENT != 0) {
        const gen = zabi.ipc.ShmDescriptor.unpackLendGeneration(desc.flags);
        _ = shm.lendReturnChunkForQueueWithGen(lend_queue, desc.buf_index, gen);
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
    reclaimUnsubmitted(desc, 1);
    try std.testing.expectEqual(@as(u32, 0), header.lend_queues[0].free_count.load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), header.lend_queues[1].free_count.load(.acquire));
}

pub fn sendBatchMulti(reqs: []const SendRequest) anyerror!usize {
    if (reqs.len == 0) return 0;
    const buffers = shm.default_context.buffers orelse return error.WouldBlock;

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
        shm.lendTxMode() == .zero_copy and
        (shm.hasUmemMapped() or blk: {
            ipc_client.enableZeroCopyTx() catch {
                // 启用失败会走拷贝路径（功能不丢），但需要计数以便定位降级。
                swallowed.note(.zc_enable);
            };
            break :blk shm.hasUmemMapped();
        });

    for (reqs[0..max_batch]) |req| {
        const c = conn.getConnCached(req.conn_id) orelse {
            _ = stats.ipc_send_badfd.fetchAdd(1, .monotonic);
            // The caller consumes the returned count as a successful prefix
            // of reqs. Stop at the first invalid entry so a later success is
            // never attributed to the wrong connection.
            break;
        };
        c.mutex.lock();
        if (c.getState() == .closed) {
            c.mutex.unlock();
            // Keep sendBatchMulti's prefix-count contract: the worker will
            // requeue this and all following requests for the next round.
            break;
        }

        var buf_idx: u32 = 0;
        var is_lent = false;
        var lent_gen: u32 = 0;
        var write_slice: []u8 = undefined;

        if (zc_tx) {
            if (shm.lendAcquireTokenForQueue(c.queue_id)) |token| {
                if (shm.lendGetSlice(c.queue_id, token.chunk_idx, req.buf.len)) |slice| {
                    buf_idx = token.chunk_idx;
                    lent_gen = token.generation;
                    is_lent = true;
                    write_slice = slice;
                    // Phase 8 / Task 12.4 观测: 零拷贝命中
                    _ = shm.g_lend_hit_count.fetchAdd(1, .monotonic);
                } else {
                    _ = shm.lendReturnChunkForQueueWithGen(c.queue_id, token.chunk_idx, token.generation);
                }
            }
        }

        if (!is_lent) {
            // Phase 8 / Task 12.4 观测: mode=zero_copy 但借出失败 → 溢出拷贝
            // （设计 §4 fail-safe：自动降级写 SHM ring，绝不阻塞）
            if (zc_tx) _ = shm.g_lend_spill_count.fetchAdd(1, .monotonic);
            const shm_idx = shm.shmAllocBufferWithWatermark(false) orelse {
                c.mutex.unlock();
                if (count > 0) break;
                return error.WouldBlock;
            };
            buf_idx = shm_idx;
            const buf_offset = @as(usize, shm_idx) * @as(usize, shm.default_context.buffer_size);
            write_slice = buffers[buf_offset .. buf_offset + shm.default_context.buffer_size];
        }

        if (req.buf.len > write_slice.len) {
            // 批量接口按"成功条数"返回，无法表达部分写：超长请求 fail-closed，
            // 由调用方按 maxSendPayload() 切片（未切片时本轮前缀返回、下轮报错关连接）。
            if (is_lent) {
                _ = shm.lendReturnChunkForQueueWithGen(c.queue_id, buf_idx, lent_gen);
            } else {
                shm.shmReleaseBuffer(buf_idx);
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
    const push_res = shm.txPushBatchWithStatus(descs[0..count]);
    const pushed = push_res.pushed;
    if (pushed > 0) {
        _ = stats.ipc_tx_push_ok.fetchAdd(pushed, .monotonic);
    }

    // 如果队列已满导致部分未能推送，释放未推入的 SHM 缓冲或归还借出 chunk
    if (pushed < count) {
        for (descs[pushed..count], lend_queues[pushed..count]) |desc, lend_queue| reclaimUnsubmitted(desc, lend_queue);
        if (pushed == 0) return error.WouldBlock;
    }

    for (unique_fds[0..fd_count]) |ufd| {
        addPendingTxFd(ufd);
    }
    tl_pending_tx_notifies += pushed;

    flushPendingTxNotify();

    return pushed;
}

test "transfer: recv reports terminal RX failure raised by its own drain immediately" {
    const OomDrain = struct {
        fn run(c: *conn.Connection) usize {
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
    try std.testing.expectError(error.ConnectionResetByPeer, recvWithDrain(id, &out, OomDrain));
    c.rx_failed = false;
    c.setState(.connected);
    try std.testing.expectError(error.ConnectionResetByPeer, recvZcWithDrain(id, OomDrain));
}
