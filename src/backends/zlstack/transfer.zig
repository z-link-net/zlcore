const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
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

pub const TX_NOTIFY_BATCH_THRESHOLD: usize = 64;

pub fn notifyTxFd(tx_fd: i32) void {
    if (tx_fd < 0) return;
    var exists = false;
    for (tl_unique_fds[0..tl_fd_count]) |existing| {
        if (existing == tx_fd) {
            exists = true;
            break;
        }
    }
    if (!exists and tl_fd_count < tl_unique_fds.len) {
        tl_unique_fds[tl_fd_count] = tx_fd;
        tl_fd_count += 1;
    }
    tl_pending_tx_notifies += 1;
    if (tl_pending_tx_notifies >= TX_NOTIFY_BATCH_THRESHOLD) {
        flushPendingTxNotify();
    }
}

pub fn flushPendingTxNotify() void {
    if (tl_pending_tx_notifies > 0 and tl_fd_count > 0) {
        const val: u64 = 1;
        for (tl_unique_fds[0..tl_fd_count]) |ufd| {
            _ = std.os.linux.write(ufd, @ptrCast(&val), 8);
            _ = stats.ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
        }
        tl_pending_tx_notifies = 0;
        tl_fd_count = 0;
    }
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

    if (c.state == .closed) return error.ConnectionResetByPeer;

    const buffers = shm.g_buffers orelse return error.WouldBlock;
    const buf_idx = shm.shmAllocBufferWithWatermark(false) orelse return error.WouldBlock;

    const buf_offset = @as(usize, buf_idx) * @as(usize, shm.g_buffer_size);
    const slice = buffers[buf_offset .. buf_offset + shm.g_buffer_size];
    const write_len = @min(slice.len, buf.len);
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

    if (c.tx_eventfd >= 0) {
        const ufd = c.tx_eventfd;
        var exists = false;
        for (tl_unique_fds[0..tl_fd_count]) |existing| {
            if (existing == ufd) {
                exists = true;
                break;
            }
        }
        if (!exists and tl_fd_count < tl_unique_fds.len) {
            tl_unique_fds[tl_fd_count] = ufd;
            tl_fd_count += 1;
        }
        tl_pending_tx_notifies += 1;

        flushPendingTxNotify();
    }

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
    if (shm.g_pool_header == null) return send(conn_id, buf);
    const queue_id = c.queue_id;
    const chunk = shm.lendAcquireChunkForQueue(queue_id) orelse return send(conn_id, buf);
    const slice = shm.lendGetSlice(queue_id, chunk, buf.len) orelse {
        shm.lendReturnChunkForQueue(queue_id, chunk);
        return send(conn_id, buf);
    };
    @memcpy(slice[0..buf.len], buf[0..buf.len]);
    if (!shm.lendPushTx(conn_id, chunk, 0, @intCast(buf.len))) {
        shm.lendReturnChunkForQueue(queue_id, chunk);
        return error.WouldBlock;
    }
    // P0-TASK14/15: 去重 eventfd 唤醒（复用连接级 last_tx_notify_ns）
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
                if (c.state == .closed or c.state == .closing) return 0;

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
                if (c.state == .closed or c.state == .closing) return 0;
                return error.WouldBlock;
            }
        }

        if (desc.len == 0) {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                try checkRxTerminal(c);
                c.state = .closed;
                return 0;
            }
            if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                c.state = .closed;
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
            if (c.state == .closed or c.state == .closing) {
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
            if (c.state == .closed or c.state == .closing) return .{ .data = &.{}, .handle = @ptrFromInt(1) };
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
                c.state = .closed;
                return conn.ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
            } else if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                c.state = .closed;
                return error.ConnectionResetByPeer;
            }
            // 非终结空描述符（如纯 ACK 包）— 跳过并继续读取下一个描述符
            continue;
        }

        const base_idx = desc.buf_index * shm.g_buffer_size + desc.offset;
        const slice = if (shm.g_buffers) |buffers| buffers[base_idx .. base_idx + desc.len] else return error.WouldBlock;

        return conn.ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }
}

test "terminal RX allocation failure maps to reset after queue drains" {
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
    const val = @intFromPtr(handle);
    if (val > 1) {
        shm.shmReleaseBuffer(@intCast(val - 2));
    }
}

pub fn close(conn_id: u64) !void {
    const c = conn.removeConnCached(conn_id) orelse return error.BadFd;

    c.mutex.lock();
    c.state = .closed;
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
    if (tx_fd >= 0 and tx_fd != ipc.app_tx_eventfd) _ = std.os.linux.close(tx_fd);

    // P0-PERF: 使用 head 索引遍历，避免 orderedRemove(0) 的 O(n²) 清理开销
    while (c.rx_head < c.rx_descs.items.len) {
        const desc = c.rx_descs.items[c.rx_head];
        c.rx_head += 1;
        if (desc.buf_index == 0) {
            std.log.warn("ZLCORE close: skipping uninitialized rx_desc (conn_id={} buf_index=0 len={})", .{ conn_id, desc.len });
            continue;
        }
        shm.shmReleaseBuffer(desc.buf_index);
    }
    c.rx_descs.clearRetainingCapacity();
    c.rx_head = 0;

    // P0-TASK9 2026-09-09: 连接对象回收到池而非销毁，保证 Local Conn Cache
    // 中的指针永不离散。池重用时新 conn_id 会替换缓存条目。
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

pub fn sendBatchMulti(reqs: []const SendRequest) anyerror!usize {
    if (reqs.len == 0) return 0;
    const buffers = shm.g_buffers orelse return error.WouldBlock;

    var descs: [128]ShmDescriptor = undefined;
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
            ipc_client.enableZeroCopyTx() catch {};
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
        if (c.state == .closed) {
            c.mutex.unlock();
            // Keep sendBatchMulti's prefix-count contract: the worker will
            // requeue this and all following requests for the next round.
            break;
        }

        var buf_idx: u32 = 0;
        var is_lent = false;
        var write_slice: []u8 = undefined;

        if (zc_tx) {
            if (shm.lendAcquireChunkForQueue(c.queue_id)) |chunk| {
                if (shm.lendGetSlice(c.queue_id, chunk, req.buf.len)) |slice| {
                    buf_idx = @intCast(chunk);
                    is_lent = true;
                    write_slice = slice;
                    // Phase 8 / Task 12.4 观测: 零拷贝命中
                    _ = shm.g_lend_hit_count.fetchAdd(1, .monotonic);
                } else {
                    shm.lendReturnChunkForQueue(c.queue_id, chunk);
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
            const buf_offset = @as(usize, shm_idx) * @as(usize, shm.g_buffer_size);
            write_slice = buffers[buf_offset .. buf_offset + shm.g_buffer_size];
        }

        const write_len = @min(write_slice.len, req.buf.len);
        @memcpy(write_slice[0..write_len], req.buf[0..write_len]);

        descs[count] = ShmDescriptor{
            .conn_id = req.conn_id,
            .buf_index = buf_idx,
            .offset = 0,
            .len = @intCast(write_len),
            .flags = if (is_lent) zabi.ipc.ShmDescriptor.FLAG_LENT else 0,
        };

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
        for (descs[pushed..count]) |desc| {
            if (desc.flags & zabi.ipc.ShmDescriptor.FLAG_LENT != 0) {
                const c_opt = conn.getConnCached(desc.conn_id);
                const q_id = if (c_opt) |cc| cc.queue_id else 0;
                shm.lendReturnChunkForQueue(q_id, desc.buf_index);
            } else if (desc.buf_index != 0) {
                shm.shmReleaseBuffer(desc.buf_index);
            }
        }
        if (pushed == 0) return error.WouldBlock;
    }

    for (unique_fds[0..fd_count]) |ufd| {
        var exists = false;
        for (tl_unique_fds[0..tl_fd_count]) |existing| {
            if (existing == ufd) {
                exists = true;
                break;
            }
        }
        if (!exists and tl_fd_count < tl_unique_fds.len) {
            tl_unique_fds[tl_fd_count] = ufd;
            tl_fd_count += 1;
        }
    }
    tl_pending_tx_notifies += pushed;

    flushPendingTxNotify();

    return pushed;
}

test "recv reports terminal RX failure raised by its own drain immediately" {
    const OomDrain = struct {
        fn run(c: *conn.Connection) usize {
            c.rx_failed = true;
            c.state = .closed;
            return 1;
        }
    };
    const id: u64 = 0xA771_0042;
    const c = try conn.allocConn();
    c.conn_id = id;
    c.state = .connected;
    try conn.putConnCached(id, c);
    defer {
        _ = conn.removeConnCached(id);
        conn.releaseConn(c);
    }
    var out: [1]u8 = undefined;
    try std.testing.expectError(error.ConnectionResetByPeer, recvWithDrain(id, &out, OomDrain));
    c.rx_failed = false;
    c.state = .connected;
    try std.testing.expectError(error.ConnectionResetByPeer, recvZcWithDrain(id, OomDrain));
}
