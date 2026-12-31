//! 共享内存池映射、缓冲区与 RX/TX 环操作。
const std = @import("std");
const zabi = @import("zlstack_abi");
const runtime = @import("runtime.zig");
const swallowed = @import("../../utils/swallowed.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;

// 直接使用共享 ABI 类型：仅大小相等并不能证明字段
// 偏移与 daemon 映射的首部和描述符一致。
pub const ShmPoolHeader = zabi.shm_pool.ShmPoolHeader;

pub const SHM_FLAG_APP_SLEEPING: u32 = 1 << 0;
pub const SHM_FLAG_DAEMON_SLEEPING: u32 = 1 << 1;

/// need_wakeup 状态操作（P1-PERF 2026-09-08，v7 拆分至独立睡眠槽）。
/// 每个 app worker 在睡眠/唤醒边沿只 store 自身独占 cacheline 槽位
/// （无 flags fetchOr/fetchAnd、无 app_sleeping_count 计数 RMW）。
/// daemon 投递前按 worker 读对应槽位判定是否写 eventfd。
pub fn markAppSleeping() void {
    markAppSleepingWorker(null);
}

pub fn markAppSleepingFor(worker_id: u16) void {
    markAppSleepingWorker(worker_id);
}

fn markAppSleepingWorker(worker_id: ?u16) void {
    if (default_context.pool_header) |header| {
        const slot = zabi.shm_pool.appSleepSlot(header, worker_id);
        slot.sleeping.store(1, .seq_cst);
    }
}

pub fn clearAppSleeping() void {
    clearAppSleepingWorker(null);
}

pub fn clearAppSleepingFor(worker_id: u16) void {
    clearAppSleepingWorker(worker_id);
}

fn clearAppSleepingWorker(worker_id: ?u16) void {
    if (default_context.pool_header) |header| {
        const slot = zabi.shm_pool.appSleepSlot(header, worker_id);
        slot.sleeping.store(0, .seq_cst);
    }
}

/// daemon 侧使用：返回 app 是否处于睡眠（需要 eventfd 唤醒）。
/// 任一 worker 槽位（或全局兼容槽）睡眠都返回 true，确保事件不遗漏。
pub fn appIsSleeping() bool {
    if (default_context.pool_header) |header| {
        return zabi.shm_pool.appSleepingAny(header, 0);
    }
    return true; // header 未映射时保守视为睡眠，确保唤醒
}

/// 应用侧双检：睡眠前置位后再次确认 RX 环无包才真正入睡。
/// 返回 true 表示环上仍有待消费数据（不应入睡）。
pub inline fn shardCountIn(shm_ctx: *const ShmContext) usize {
    if (shm_ctx.shard_count != 0) return shm_ctx.shard_count;
    if (shm_ctx.pool_header) |header| return @intCast(header.shard_count);
    return 0;
}

pub fn rxRingHasPendingIn(shm_ctx: *ShmContext) bool {
    if (shm_ctx.pool_header == null) return false;
    const header = shm_ctx.pool_header.?;
    if (shm_ctx.rx_sub_rings) |rings| {
        for (0..shardCountIn(shm_ctx)) |s| {
            const sr = &rings[s];
            const w = sr.write_index.load(.acquire);
            const r = sr.read_index.load(.acquire);
            if (w != r) return true;
        }
    }
    const w = header.rx_write_index.load(.acquire);
    const r = header.rx_read_index.load(.acquire);
    return w != r;
}

pub fn rxRingHasPending() bool {
    return rxRingHasPendingIn(&default_context);
}

pub const ShmSlot = zabi.shm_pool.ShmSlot;

// 历史任务15 2026-09-09: 直接 UMEM 借出（Direct UMEM Chunk Lending）。
// app 通过 lendAcquireChunk 弹出空闲 UMEM chunk，直接把响应写入共享 UMEM
// 映射，再以 FLAG_LENT TX 描述符（buf_index = chunk 序号）投递，
// daemon 零拷贝提交到 NIC（消除 SHM→PacketBuf→UMEM 两次拷贝）。
pub const MAX_AF_XDP_QUEUES = zabi.shm_pool.MAX_AF_XDP_QUEUES;
pub const MAX_LEND_STACK_PER_QUEUE = zabi.shm_pool.MAX_LEND_STACK_PER_QUEUE;
pub const LendQueueGeometry = zabi.shm_pool.LendQueueGeometry;
pub const LIFECYCLE_RING_CAPACITY = zabi.shm_pool.LIFECYCLE_RING_CAPACITY;
pub const ShmCloseSlot = zabi.shm_pool.ShmCloseSlot;
pub const control_ring = @import("control_ring.zig");

pub const TxPushStatus = struct { ok: bool, was_empty: bool };

/// 封装完整的 SHM 映射与环形缓冲运行时上下文（支持多实例并行与隔离测试）
pub const ShmContext = struct {
    pool_header: ?*ShmPoolHeader = null,
    /// 动态 per-shard 子环表（长度 = shard_count），由 SHM 映射建立。
    rx_sub_rings: ?[*]zabi.shm_pool.ShmSubRing = null,
    udp_rx_sub_rings: ?[*]zabi.shm_pool.ShmSubRing = null,
    shard_count: usize = 0,
    rx_ring: ?[*]ShmSlot = null,
    tx_ring: ?[*]ShmSlot = null,
    ref_counts: ?[*]std.atomic.Value(u32) = null,
    free_stack: ?[*]u32 = null,
    buffers: ?[*]u8 = null,
    buffer_size: u32 = 0,
    buffer_count: u32 = 0,

    umem_maps: [MAX_AF_XDP_QUEUES]?[*]u8 = [_]?[*]u8{null} ** MAX_AF_XDP_QUEUES,
    umem_map: ?[*]u8 = null,
    lend_chunk_base: u64 = 0,
    lend_chunk_count: u64 = 0,
    umem_chunk_size: u64 = 4096,
    lend_stack: []u64 = &.{},

    control_shm: ?*zabi.AppControlShm = null,
    close_ring: ?[*]ShmCloseSlot = null,
    udp_rx_ring: ?[*]zabi.shm_pool.ShmUdpDesc = null,
    /// D1.5/D1.6 Shard-Direct 独立 region 视图（由 ZlstackContext 拥有映射生命周期）。
    shard_direct_region: ?[]align(4096) u8 = null,
    shard_direct_header: ?*zabi.shard_direct_shm.ShardDirectRegionHeader = null,
    shard_direct_layout: ?zabi.shard_direct_shm.Layout = null,

    /// 本上下文拥有的本地映射。放在此处（而非 IPC
    /// 客户端），使拆除时 unmap 顺序有唯一真相源。
    registered_pool_memory: ?[]align(std.heap.page_size_min) u8 = null,
    umem_memory: [MAX_AF_XDP_QUEUES]?[]align(std.heap.page_size_min) u8 = @splat(null),

    pub fn hasUmemMapped(self: *const ShmContext) bool {
        for (self.umem_maps) |m| {
            if (m != null) return true;
        }
        return self.umem_map != null;
    }

    pub fn clearUmemMaps(self: *ShmContext) void {
        self.umem_maps = [_]?[*]u8{null} ** MAX_AF_XDP_QUEUES;
        self.umem_map = null;
        self.lend_chunk_base = 0;
        self.lend_chunk_count = 0;
        self.umem_chunk_size = 4096;
        self.lend_stack = &.{};
    }

    /// 释放本上下文拥有的所有资源。设计上幂等：
    /// 调用方可在部分初始化或已清理状态上调用。
    /// `release_mappings=false` 为 fork 子进程丢弃指针但不 munmap。
    pub fn deinit(self: *ShmContext, release_mappings: bool) void {
        if (release_mappings) {
            for (&self.umem_memory) |*mapping| {
                if (mapping.*) |memory| std.posix.munmap(memory);
            }
            if (self.registered_pool_memory) |memory| std.posix.munmap(memory);
        }
        self.* = .{};
    }

    /// 丢弃 fork 继承的映射指针，且不触碰分配器。
    /// atfork 子进程可能在锁定状态下运行，而持锁线程在
    /// 子进程中并不存在，因此不得 deinit() 堆上的 UDP 所有权状态。
    pub fn abandonForkMappings(self: *ShmContext) void {
        self.registered_pool_memory = null;
        self.umem_memory = @splat(null);
        self.clearUmemMaps();
        self.shard_direct_region = null;
        self.shard_direct_header = null;
        self.shard_direct_layout = null;
    }

    pub fn getBufferSlice(self: *const ShmContext, buf_idx: u32) ?[]u8 {
        if (self.buffers == null or self.buffer_size == 0 or buf_idx >= self.buffer_count) return null;
        const start = @as(usize, buf_idx) * self.buffer_size;
        const end = start + self.buffer_size;
        return self.buffers.?[start..end];
    }

    pub fn txPushWithStatus(self: *ShmContext, desc: ShmDescriptor) TxPushStatus {
        if (self.tx_ring == null or self.pool_header == null) return .{ .ok = false, .was_empty = false };
        const ring = self.tx_ring.?;
        const header = self.pool_header.?;
        const mask = header.ring_mask;
        while (true) {
            const w = header.tx_write_index.load(.monotonic);
            const r = header.tx_read_index.load(.monotonic);
            const used = w -% r;
            if (used >= header.ring_capacity) return .{ .ok = false, .was_empty = false };
            const slot = &ring[w & mask];
            const seq = slot.sequence.load(.acquire);
            if (seq == w) {
                if (header.tx_write_index.cmpxchgWeak(w, w + 1, .acq_rel, .acquire) == null) {
                    slot.desc = desc;
                    slot.sequence.store(w + 1, .release);
                    if ((header.flags.load(.acquire) & zabi.shm_pool.ShmWakeFlags.APP_TX_PENDING) == 0) {
                        _ = header.flags.fetchOr(zabi.shm_pool.ShmWakeFlags.APP_TX_PENDING, .seq_cst);
                    }
                    return .{ .ok = true, .was_empty = (used == 0) };
                }
                continue;
            }
            std.atomic.spinLoopHint();
        }
    }

    pub fn txPush(self: *ShmContext, desc: ShmDescriptor) bool {
        return self.txPushWithStatus(desc).ok;
    }

    pub fn allocBufferWithWatermark(self: *ShmContext, allow_critical: bool) ?u32 {
        // 快速路径：从本地线程私有 Magazine 栈分配 (0 自旋锁，纯下标操作 ~2ns)
        if (tl_magazine.owner == @intFromPtr(self) and tl_magazine.count > 0) {
            tl_magazine.count -= 1;
            const buf_idx = tl_magazine.buffers[tl_magazine.count];
            return buf_idx;
        }

        const header = self.pool_header orelse return null;
        const free_stack = self.free_stack orelse return null;
        const ref_counts = self.ref_counts orelse return null;

        // 慢路径：单次获取全局锁，批量从全局 free_stack 预充 MAGAZINE_BATCH_REFILL 块到本地 Magazine
        lockAllocLock(header);
        defer header.alloc_lock.store(false, .release);

        if (header.free_stack_top == 0) return null;

        var available = header.free_stack_top;
        if (!allow_critical) {
            const total = header.buffer_count -| 1;
            const critical_reserve = total * 15 / 100;
            if (available <= critical_reserve) {
                return null;
            }
            available -= critical_reserve;
        }

        if (tl_magazine.owner != 0 and tl_magazine.owner != @intFromPtr(self)) {
            // 另一个上下文拥有本线程的 magazine：绕过缓存，直接从全局栈取一个。
            header.free_stack_top -= 1;
            const buf_idx = free_stack[header.free_stack_top];
            if (buf_idx == 0 or buf_idx >= header.buffer_count) return null;
            ref_counts[buf_idx].store(1, .release);
            return buf_idx;
        }
        tl_magazine.owner = @intFromPtr(self);

        const refill_count = @min(g_magazine_batch_refill, available);
        if (refill_count == 0) return null;

        var i: usize = 0;
        while (i < refill_count) : (i += 1) {
            header.free_stack_top -= 1;
            const buf_idx = free_stack[header.free_stack_top];
            if (buf_idx == 0 or buf_idx >= header.buffer_count) continue;
            ref_counts[buf_idx].store(1, .release);
            tl_magazine.buffers[tl_magazine.count] = buf_idx;
            tl_magazine.count += 1;
        }

        if (tl_magazine.count == 0) return null;

        tl_magazine.count -= 1;
        return tl_magazine.buffers[tl_magazine.count];
    }
    pub fn allocBuffer(self: *ShmContext) ?u32 {
        return self.allocBufferWithWatermark(true);
    }
    pub fn releaseBufferChecked(self: *ShmContext, buf_idx: u32) !void {
        const header = self.pool_header orelse return error.MissingSharedBufferPool;
        const free_stack = self.free_stack orelse return error.MissingSharedBufferPool;
        const ref_counts = self.ref_counts orelse return error.MissingSharedBufferPool;
        if (buf_idx == 0 or buf_idx >= header.buffer_count) return error.InvalidBufferSlot;

        while (true) {
            const current = ref_counts[buf_idx].load(.acquire);
            if (current == 0) return error.BufferRefcountZero;
            if (ref_counts[buf_idx].cmpxchgWeak(current, current - 1, .acq_rel, .acquire) == null) {
                if (current != 1) return;

                if (tl_magazine.owner != 0 and tl_magazine.owner != @intFromPtr(self)) {
                    // 不同上下文拥有 magazine：直接归还全局栈，避免下标串池。
                    lockAllocLock(header);
                    ref_counts[buf_idx].store(0, .release);
                    if (header.free_stack_top < header.buffer_count - 1) {
                        free_stack[header.free_stack_top] = buf_idx;
                        header.free_stack_top += 1;
                    }
                    header.alloc_lock.store(false, .release);
                    return;
                }
                if (tl_magazine.owner == 0) tl_magazine.owner = @intFromPtr(self);

                // 快速路径：放入本地 Magazine (0 自旋锁)
                if (tl_magazine.count < g_magazine_capacity) {
                    // 维持 ref_counts 为 1 供本地复用分配
                    ref_counts[buf_idx].store(1, .release);
                    tl_magazine.buffers[tl_magazine.count] = buf_idx;
                    tl_magazine.count += 1;
                    return;
                }

                // 本地 Magazine 已满，批量将一半刷回全局 free_stack
                lockAllocLock(header);
                const flush_count = g_magazine_batch_refill;
                var i: usize = 0;
                while (i < flush_count and tl_magazine.count > 0) : (i += 1) {
                    tl_magazine.count -= 1;
                    const idx = tl_magazine.buffers[tl_magazine.count];
                    ref_counts[idx].store(0, .release);
                    if (header.free_stack_top < header.buffer_count - 1) {
                        free_stack[header.free_stack_top] = idx;
                        header.free_stack_top += 1;
                    }
                }
                // 将当前的 buf_idx 也归还全局
                if (header.free_stack_top < header.buffer_count - 1) {
                    free_stack[header.free_stack_top] = buf_idx;
                    header.free_stack_top += 1;
                }
                header.alloc_lock.store(false, .release);
                return;
            }
        }
    }
    pub fn releaseBufferDirectChecked(self: *ShmContext, buf_idx: u32) !void {
        const header = self.pool_header orelse return error.MissingSharedBufferPool;
        const free_stack = self.free_stack orelse return error.MissingSharedBufferPool;
        const ref_counts = self.ref_counts orelse return error.MissingSharedBufferPool;
        if (buf_idx == 0 or buf_idx >= header.buffer_count) return error.InvalidBufferSlot;

        lockAllocLock(header);
        defer header.alloc_lock.store(false, .release);
        while (true) {
            const current = ref_counts[buf_idx].load(.acquire);
            if (current == 0) return error.BufferRefcountZero;
            if (current == 1 and header.free_stack_top >= header.buffer_count - 1) return error.FreeStackFull;
            if (ref_counts[buf_idx].cmpxchgWeak(current, current - 1, .acq_rel, .acquire) != null) continue;
            if (current != 1) return;
            free_stack[header.free_stack_top] = buf_idx;
            header.free_stack_top += 1;
            return;
        }
    }
    pub fn releaseBuffer(self: *ShmContext, buf_idx: u32) void {
        self.releaseBufferChecked(buf_idx) catch |err| switch (err) {
            error.MissingSharedBufferPool, error.InvalidBufferSlot, error.BufferRefcountZero => {},
        };
    }
    pub fn drainLocalMagazine(self: *ShmContext) usize {
        const header = self.pool_header orelse return 0;
        const free_stack = self.free_stack orelse return 0;
        const ref_counts = self.ref_counts orelse return 0;
        if (tl_magazine.owner != @intFromPtr(self) or tl_magazine.count == 0) return 0;

        lockAllocLock(header);
        defer header.alloc_lock.store(false, .release);

        var drained: usize = 0;
        while (tl_magazine.count > 0) {
            tl_magazine.count -= 1;
            const idx = tl_magazine.buffers[tl_magazine.count];
            if (idx == 0 or idx >= header.buffer_count) continue;
            ref_counts[idx].store(0, .release);
            if (header.free_stack_top < header.buffer_count - 1) {
                free_stack[header.free_stack_top] = idx;
                header.free_stack_top += 1;
                drained += 1;
            }
        }
        // 排空后释放 owner 归属：否则后续使用另一个 ShmContext 的线程
        // 会一直走“不同上下文绕过 magazine”的慢分支（P3 测试/多实例隔离）。
        if (tl_magazine.count == 0) tl_magazine.owner = 0;
        return drained;
    }
    pub fn txPushBatchWithStatus(self: *ShmContext, descs: []const ShmDescriptor) TxPushBatchResult {
        if (descs.len == 0 or self.tx_ring == null or self.pool_header == null) return .{ .pushed = 0, .was_empty = false };

        const ring = self.tx_ring.?;
        const header = self.pool_header.?;
        const mask = header.ring_mask;
        const cap = header.ring_capacity;

        while (true) {
            const w = header.tx_write_index.load(.monotonic);
            const r = header.tx_read_index.load(.monotonic);
            const used = w -% r;
            if (used >= cap) return .{ .pushed = 0, .was_empty = false };

            const available = cap - used;
            const to_push: u32 = @intCast(@min(descs.len, available));

            const slot0 = &ring[w & mask];
            if (slot0.sequence.load(.acquire) != w) {
                std.atomic.spinLoopHint();
                continue;
            }

            if (header.tx_write_index.cmpxchgWeak(w, w + to_push, .acq_rel, .acquire) == null) {
                var i: u32 = 0;
                while (i < to_push) : (i += 1) {
                    const pos = w + i;
                    const slot = &ring[pos & mask];
                    while (slot.sequence.load(.acquire) != pos) {
                        std.atomic.spinLoopHint();
                    }
                    slot.desc = descs[i];
                    slot.sequence.store(pos + 1, .release);
                }
                // 已置位则跳过 RMW：daemon 清位后会再次双检环非空并重新置位，
                // 生产者 desc/sequence 已在此前发布(release)，不丢唤醒。
                if ((header.flags.load(.acquire) & zabi.shm_pool.ShmWakeFlags.APP_TX_PENDING) == 0) {
                    _ = header.flags.fetchOr(zabi.shm_pool.ShmWakeFlags.APP_TX_PENDING, .seq_cst);
                }
                return .{
                    .pushed = to_push,
                    .was_empty = (used == 0),
                };
            }
        }
    }

    pub fn txPushBatch(self: *ShmContext, descs: []const ShmDescriptor) usize {
        return self.txPushBatchWithStatus(descs).pushed;
    }

    pub fn getStats(self: *const ShmContext) ShmPoolStats {
        const header = self.pool_header orelse return .{
            .total_buffers = 0,
            .free_buffers = 0,
            .used_buffers = 0,
            .usage_ratio = 0.0,
            .watermark = .normal,
        };
        const total = header.buffer_count -| 1;
        const free = header.free_stack_top;
        const used = total -| free;
        const ratio = if (total > 0) @as(f32, @floatFromInt(used)) / @as(f32, @floatFromInt(total)) else 0.0;
        const wm: WatermarkLevel = if (ratio >= 0.85)
            .critical
        else if (ratio >= 0.70)
            .warning
        else
            .normal;
        return .{
            .total_buffers = total,
            .free_buffers = free,
            .used_buffers = used,
            .usage_ratio = ratio,
            .watermark = wm,
        };
    }

    pub fn getWatermark(self: *const ShmContext) WatermarkLevel {
        const header = self.pool_header orelse return .normal;
        const total = header.buffer_count -| 1;
        const free = header.free_stack_top;
        const used = total -| free;
        const ratio = if (total > 0) @as(f32, @floatFromInt(used)) / @as(f32, @floatFromInt(total)) else 0.0;
        if (ratio >= 0.85) return .critical;
        if (ratio >= 0.70) return .warning;
        return .normal;
    }

    pub fn poolClosePushBatch(self: *ShmContext, conn_ids: []const u64) usize {
        if (conn_ids.len == 0 or self.close_ring == null or self.pool_header == null) return 0;
        const ring = self.close_ring.?;
        const header = self.pool_header.?;
        const mask = header.lifecycle_ring_mask;
        const cap = header.lifecycle_ring_capacity;
        if (cap == 0) return 0;

        while (true) {
            const w = header.close_write_index.load(.monotonic);
            const r = header.close_read_index.load(.monotonic);
            const used = w -% r;
            if (used >= cap) return 0;

            const available = cap - used;
            const to_push: u32 = @intCast(@min(conn_ids.len, available));

            const slot0 = &ring[w & mask];
            if (slot0.sequence.load(.acquire) != w) {
                std.atomic.spinLoopHint();
                continue;
            }

            if (header.close_write_index.cmpxchgWeak(w, w + to_push, .acq_rel, .acquire) == null) {
                var i: u32 = 0;
                while (i < to_push) : (i += 1) {
                    const pos = w + i;
                    const slot = &ring[pos & mask];
                    while (slot.sequence.load(.acquire) != pos) {
                        std.atomic.spinLoopHint();
                    }
                    slot.conn_id = conn_ids[i];
                    slot.sequence.store(pos + 1, .release);
                }
                return to_push;
            }
        }
    }
};

/// 默认单例上下文（SHM 映射与环形缓冲的唯一真源）
pub var default_context: ShmContext = .{};

pub fn clearUmemMaps() void {
    default_context.umem_maps = [_]?[*]u8{null} ** MAX_AF_XDP_QUEUES;
    default_context.umem_map = null;
    default_context.lend_chunk_base = 0;
    default_context.lend_chunk_count = 0;
    default_context.umem_chunk_size = 4096;
    default_context.lend_stack = &.{};
}

pub fn hasUmemMapped() bool {
    return default_context.hasUmemMapped();
}

pub const SlabClass = zabi.shm_pool.SlabClass;
pub const WatermarkLevel = zabi.shm_pool.WatermarkLevel;
pub const ShmPoolStats = zabi.shm_pool.ShmPoolStats;

pub fn getStats() ShmPoolStats {
    return default_context.getStats();
}

pub fn getWatermark() WatermarkLevel {
    return default_context.getWatermark();
}

pub const MAX_MAGAZINE_CAPACITY: usize = 1024;
pub const DEFAULT_MAGAZINE_CAPACITY: usize = 512;
pub const DEFAULT_MAGAZINE_BATCH_REFILL: usize = 256;

// 历史编译期常量（保持测试兼容）
pub const MAGAZINE_CAPACITY: usize = 64;
pub const MAGAZINE_BATCH_REFILL: usize = 32;

pub var g_magazine_capacity: usize = MAGAZINE_CAPACITY;
pub var g_magazine_batch_refill: usize = MAGAZINE_BATCH_REFILL;

const LocalMagazine = struct {
    buffers: [MAX_MAGAZINE_CAPACITY]u32 = [_]u32{0} ** MAX_MAGAZINE_CAPACITY,
    count: usize = 0,
    /// 该线程缓存属于哪个 ShmContext；不同实例不得互相复用缓冲区下标。
    owner: usize = 0,
};

threadlocal var tl_magazine: LocalMagazine = .{};

pub fn configureMagazine(capacity: usize, refill: usize) void {
    const clamped_cap = std.math.clamp(capacity, 16, MAX_MAGAZINE_CAPACITY);
    const clamped_refill = std.math.clamp(refill, 8, clamped_cap);
    g_magazine_capacity = clamped_cap;
    g_magazine_batch_refill = clamped_refill;
}

inline fn lockAllocLock(header: *ShmPoolHeader) void {
    // TTAS: 优先在本地缓存行上只读自旋，避免无谓触发跨核总线独占风暴
    while (header.alloc_lock.load(.monotonic) or
        header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null)
    {
        std.atomic.spinLoopHint();
    }
}

pub fn shmAllocBufferWithWatermark(allow_critical: bool) ?u32 {
    return default_context.allocBufferWithWatermark(allow_critical);
}
pub fn shmAllocBuffer() ?u32 {
    return default_context.allocBuffer();
}
pub fn shmGetBufferSlice(buf_idx: u32) ?[]u8 {
    return default_context.getBufferSlice(buf_idx);
}

pub fn shmAllocSlabWithWatermark(class: SlabClass, allow_critical: bool) ?u32 {
    _ = class;
    return shmAllocBufferWithWatermark(allow_critical);
}

pub fn shmGetSlabSlice(class: SlabClass, buf_idx: u32) ?[]u8 {
    const full_slice = shmGetBufferSlice(buf_idx) orelse return null;
    const req_len = @min(full_slice.len, class.bufferSize());
    return full_slice[0..req_len];
}

pub fn shmReleaseSlab(class: SlabClass, buf_idx: u32) void {
    _ = class;
    shmReleaseBuffer(buf_idx);
}

pub fn shmReleaseBufferChecked(buf_idx: u32) !void {
    return default_context.releaseBufferChecked(buf_idx);
}
/// UDP 接收租约可能比客户端进程存活更久。将其最终
/// 引用归还给共享栈，而非线程私有 magazine。
/// 持共享锁时崩溃仍需要恢复。
pub fn shmReleaseBufferDirectChecked(buf_idx: u32) !void {
    return default_context.releaseBufferDirectChecked(buf_idx);
}
pub fn shmReleaseBuffer(buf_idx: u32) void {
    return default_context.releaseBuffer(buf_idx);
}
pub fn txPushWithStatus(desc: ShmDescriptor) TxPushStatus {
    return default_context.txPushWithStatus(desc);
}

pub fn txPush(desc: ShmDescriptor) bool {
    return txPushWithStatus(desc).ok;
}

/// 把调用线程本地 Magazine 持有的 buffer 全部归还全局 free_stack（P0-fix）。
/// 调用时机：worker 注销 / IPC 会话拆除等线程收尾路径。Magazine 内 buffer 的
/// ref_count 恒为 1，对全局水位统计与其他线程不可见，不回收即永久丢失。
/// 返回实际归还数量。
pub fn shmDrainLocalMagazine() usize {
    return default_context.drainLocalMagazine();
}
/// 当前线程 Magazine 持有量（测试/诊断用）。
pub fn localMagazineCount() usize {
    return tl_magazine.count;
}

// ============================================================================
// 历史任务15 2026-09-09: 直接 UMEM Chunk Lending（app 侧）
//
// lendAcquireChunk: 弹出 daemon 发布的空闲 UMEM chunk 序号；返回 null 表示
//                   借出池耗尽（回退普通 SHM buffer 拷贝路径）。
// lendGetSlice:     返回该 chunk 在共享 UMEM 映射内的可写切片（app 直写）。
// lendPushTx:       以 FLAG_LENT 描述符把已直写 chunk 投递给 daemon 提交。
// ============================================================================

const shm_lend = @import("shm_lend.zig");
pub const LendToken = shm_lend.LendToken;
pub const lendAcquireTokenForQueue = shm_lend.lendAcquireTokenForQueue;
pub const lendAcquireToken = shm_lend.lendAcquireToken;
pub const lendAcquireChunkForQueue = shm_lend.lendAcquireChunkForQueue;
pub const lendAcquireChunk = shm_lend.lendAcquireChunk;
pub const lendGetSlice = shm_lend.lendGetSlice;
pub const lendPayloadCapacity = shm_lend.lendPayloadCapacity;
pub const lendPushTxWithGen = shm_lend.lendPushTxWithGen;
pub const lendPushTx = shm_lend.lendPushTx;
pub const lendReturnChunkForQueueWithGen = shm_lend.lendReturnChunkForQueueWithGen;
pub const lendReturnChunkForQueue = shm_lend.lendReturnChunkForQueue;
pub const lendTxMode = shm_lend.lendTxMode;
pub const g_lend_hit_count = &shm_lend.g_lend_hit_count;
pub const g_lend_spill_count = &shm_lend.g_lend_spill_count;
pub const lendReturnChunk = shm_lend.lendReturnChunk;

comptime {
    _ = shm_lend;
}

pub const TxPushBatchResult = struct {
    pushed: usize,
    was_empty: bool,
};

pub fn txPushBatchWithStatus(descs: []const ShmDescriptor) TxPushBatchResult {
    return default_context.txPushBatchWithStatus(descs);
}

pub fn txPushBatch(descs: []const ShmDescriptor) usize {
    return default_context.txPushBatch(descs);
}
pub fn poolRxPopBatch(out_descs: []ShmDescriptor) usize {
    return poolRxPopBatchForWorker(null, out_descs);
}

/// 在 consume 接受描述符前，所有权保留在环中。
/// 在回调期间持有 drain_lock 也保持每分片处理顺序。
/// 被阻塞的分片不阻止尝试其余分片。
fn consumeOneSubRingIn(
    header: *const ShmPoolHeader,
    ring: [*]ShmSlot,
    sub_ring: *zabi.shm_pool.ShmSubRing,
    s: usize,
    context: anytype,
    comptime consume: anytype,
) usize {
    // 双检快径：队列空时无需 CAS 争用锁
    const r_pre = sub_ring.read_index.load(.monotonic);
    const w_pre = sub_ring.write_index.load(.acquire);
    if (r_pre == w_pre) return 0;

    if (sub_ring.drain_lock.load(.monotonic) or
        sub_ring.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null) return 0;
    defer sub_ring.drain_lock.store(false, .release);
    const r = sub_ring.read_index.load(.monotonic);
    const w = sub_ring.write_index.load(.acquire);
    const available = w -% r;
    // 损坏的几何参数不得授权读取或消费槽位。
    if (available > header.sub_ring_capacity) return 0;
    var accepted: usize = 0;
    const limit = @min(available, 256);
    while (accepted < limit) : (accepted += 1) {
        const slot_idx = s * header.sub_ring_capacity + ((r +% accepted) & header.sub_ring_mask);
        const desc = ring[slot_idx].desc;
        if (!consume(context, desc)) break;
    }
    sub_ring.read_index.store(r +% accepted, .release);
    return accepted;
}

pub fn poolRxConsumeForWorkerIn(shm_ctx: *ShmContext, caller_worker_id: ?u16, context: anytype, comptime consume: anytype) usize {
    const ring = shm_ctx.rx_ring orelse return 0;
    const header = shm_ctx.pool_header orelse return 0;
    const rings = shm_ctx.rx_sub_rings orelse return 0;
    const shard_count = shardCountIn(shm_ctx);
    if (shard_count == 0) return 0;
    const start_shard = if (caller_worker_id) |wid| wid % shard_count else 0;
    var total: usize = 0;
    for (0..shard_count) |step| {
        const s = (start_shard + step) % shard_count;
        const accepted = consumeOneSubRingIn(header, ring, &rings[s], s, context, consume);
        total += accepted;
        // 优先消费本 worker 归属的 subring：本环已有数据时不跨环抢锁，
        // 避免 4/8 worker 在同一 drain_lock 上互相 CAS 失败而增加尾延迟。
        if (caller_worker_id != null and step == 0 and accepted > 0) break;
    }
    return total;
}

/// 仅消费本 worker 归属的 RX 子环（owner = shard % worker_count，连接归属与
/// daemon app shard 对齐时使用）：不跨环工作窃取，避免把其他 worker 的 RX 描述符
/// 偷走后还要经 queue_eventfd 跨核唤醒。worker 数 > shard 数时回退到全环扫描。
pub fn poolRxConsumeOwnForWorkerIn(shm_ctx: *ShmContext, caller_worker_id: ?u16, context: anytype, comptime consume: anytype) usize {
    const caller = caller_worker_id orelse return poolRxConsumeForWorkerIn(shm_ctx, null, context, consume);
    const ring = shm_ctx.rx_ring orelse return 0;
    const header = shm_ctx.pool_header orelse return 0;
    const rings = shm_ctx.rx_sub_rings orelse return 0;
    const shard_count = shardCountIn(shm_ctx);
    if (shard_count == 0) return 0;
    const w_count: usize = if (tl_worker_count > 0) @as(usize, tl_worker_count) else shard_count;
    if (w_count > shard_count) return poolRxConsumeForWorkerIn(shm_ctx, caller_worker_id, context, consume);
    var total: usize = 0;
    var s: usize = @as(usize, caller) % w_count;
    while (s < shard_count) : (s += w_count) {
        total += consumeOneSubRingIn(header, ring, &rings[s], s, context, consume);
    }
    return total;
}

pub fn poolRxConsumeForWorker(caller_worker_id: ?u16, context: anytype, comptime consume: anytype) usize {
    return poolRxConsumeForWorkerIn(&default_context, caller_worker_id, context, consume);
}

pub fn poolRxPopBatchForWorker(caller_worker_id: ?u16, out_descs: []ShmDescriptor) usize {
    if (out_descs.len == 0 or default_context.rx_ring == null or default_context.pool_header == null) return 0;

    const ring = default_context.rx_ring.?;
    const header = default_context.pool_header.?;
    const rings = default_context.rx_sub_rings orelse return 0;
    const shard_count = shardCountIn(&default_context);
    if (shard_count == 0) return 0;
    const sub_cap = header.sub_ring_capacity;
    const sub_mask = header.sub_ring_mask;
    const start_shard = if (caller_worker_id) |wid| (wid % shard_count) else 0;

    var total_popped: usize = 0;
    var step: usize = 0;
    while (step < shard_count and total_popped < out_descs.len) : (step += 1) {
        const s = (start_shard + step) % shard_count;
        const sub_ring = &rings[s];

        const r_pre = sub_ring.read_index.load(.monotonic);
        const w_pre = sub_ring.write_index.load(.acquire);
        if (r_pre == w_pre) continue;

        // 非阻塞 tryLock: 保证同一时刻只有一个 worker 收割该 sub-ring (TTAS 门控)
        if (sub_ring.drain_lock.load(.monotonic) or
            sub_ring.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null)
        {
            continue; // 正在被其他 worker 收割，立即切换下一个环
        }
        defer sub_ring.drain_lock.store(false, .release);

        const r = sub_ring.read_index.load(.monotonic);
        const w = sub_ring.write_index.load(.acquire);
        if (r == w) continue; // 队列空

        const available = @as(usize, @intCast(w -% r));
        const to_pop = @min(out_descs.len - total_popped, available);

        var i: usize = 0;
        while (i < to_pop) : (i += 1) {
            const slot_idx = s * sub_cap + ((r + i) & sub_mask);
            out_descs[total_popped + i] = ring[slot_idx].desc;
        }
        sub_ring.read_index.store(r + to_pop, .release);
        total_popped += to_pop;
        if (caller_worker_id != null and step == 0) break;
    }
    return total_popped;
}

pub fn poolRxPop(out_desc: *ShmDescriptor) bool {
    var buf: [1]ShmDescriptor = undefined;
    if (poolRxPopBatch(&buf) > 0) {
        out_desc.* = buf[0];
        return true;
    }
    return false;
}

pub threadlocal var tl_worker_id: ?u16 = null;
pub threadlocal var tl_worker_count: u16 = 0;

pub fn setThreadWorkerId(wid: u16) void {
    tl_worker_id = wid;
    if (tl_worker_count == 0) {
        if (runtime.default_runtime.worker_count > 0) {
            tl_worker_count = @intCast(runtime.default_runtime.worker_count);
        } else if (std.c.getenv("ZLWEBSERVER_WORKERS")) |w_str| {
            tl_worker_count = std.fmt.parseInt(u16, std.mem.span(w_str), 10) catch 1;
        } else if (std.c.getenv("ZLSTACK_WORKERS")) |w_str| {
            tl_worker_count = std.fmt.parseInt(u16, std.mem.span(w_str), 10) catch 1;
        } else {
            tl_worker_count = 1;
        }
    }
}

pub fn setThreadWorkerInfo(wid: u16, count: u16) void {
    tl_worker_id = wid;
    tl_worker_count = if (count > 0) count else 1;
}

pub inline fn getUdpSubRing(shard_index: usize) ?*const zabi.shm_pool.ShmSubRing {
    const rings = default_context.udp_rx_sub_rings orelse return null;
    if (shard_index >= shardCountIn(&default_context)) return null;
    return &rings[shard_index];
}

pub fn udpSubRingHasPendingIn(shm_ctx: *ShmContext, shard_index: usize) bool {
    const rings = shm_ctx.udp_rx_sub_rings orelse return false;
    if (shard_index >= shardCountIn(shm_ctx)) return false;
    const sub_ring = &rings[shard_index];
    const r = sub_ring.read_index.load(.monotonic);
    const w = sub_ring.write_index.load(.monotonic);
    return r != w;
}

pub fn udpSubRingHasPending(shard_index: usize) bool {
    return udpSubRingHasPendingIn(&default_context, shard_index);
}

pub fn udpAnySubRingHasPendingIn(shm_ctx: *ShmContext) bool {
    const rings = shm_ctx.udp_rx_sub_rings orelse return false;
    for (0..shardCountIn(shm_ctx)) |s| {
        const sub_ring = &rings[s];
        const r = sub_ring.read_index.load(.monotonic);
        const w = sub_ring.write_index.load(.monotonic);
        if (r != w) return true;
    }
    return false;
}

pub fn udpAnySubRingHasPending() bool {
    return udpAnySubRingHasPendingIn(&default_context);
}

/// 检查当前 Worker 专属 Sub-Ring 是否有待处理报文（精准判定，杜绝无流量 Worker 假唤醒空转）
pub fn udpWorkerSubRingHasPendingIn(shm_ctx: *ShmContext, wid: ?u16) bool {
    const rings = shm_ctx.udp_rx_sub_rings orelse return false;
    const caller_wid = wid orelse tl_worker_id orelse return udpAnySubRingHasPendingIn(shm_ctx);
    const shard_count = shardCountIn(shm_ctx);
    if (shard_count == 0) return false;
    const w_step: usize = if (tl_worker_count > 0) @as(usize, tl_worker_count) else shard_count;
    var s = @as(usize, caller_wid);
    while (s < shard_count) : (s += w_step) {
        const sub_ring = &rings[s];
        if (sub_ring.read_index.load(.monotonic) != sub_ring.write_index.load(.monotonic)) return true;
    }
    return false;
}

pub fn udpWorkerSubRingHasPending(wid: ?u16) bool {
    return udpWorkerSubRingHasPendingIn(&default_context, wid);
}

pub fn poolUdpRxPopBatch(caller_worker_id: ?u16, out_descs: []zabi.shm_pool.ShmUdpDesc) usize {
    if (out_descs.len == 0 or default_context.udp_rx_ring == null or default_context.pool_header == null) return 0;
    const ring = default_context.udp_rx_ring.?;
    const header = default_context.pool_header.?;
    const rings = default_context.udp_rx_sub_rings orelse return 0;
    const shard_count = shardCountIn(&default_context);
    if (shard_count == 0) return 0;
    const sub_cap = header.udp_sub_ring_capacity;
    const sub_mask = header.udp_sub_ring_mask;
    const wid_opt = caller_worker_id orelse tl_worker_id;

    var total_popped: usize = 0;
    if (wid_opt) |wid| {
        // 严格专属分片绑定：每个 Sub-Ring 只能由唯一的专属 Worker 消费（s % w_step == wid）。
        // 动态 shard_count 下，worker w 拥有 s = w + k * worker_count；当 worker_count 大于
        // shard_count 时仅前 shard_count 个 worker 拥有队列（配置应保持二者一致）。
        const w_step: usize = if (tl_worker_count > 0) @as(usize, tl_worker_count) else shard_count;
        var s = @as(usize, wid);
        while (s < shard_count and total_popped < out_descs.len) : (s += w_step) {
            const sub_ring = &rings[s];
            const r_pre = sub_ring.read_index.load(.monotonic);
            const w_pre = sub_ring.write_index.load(.acquire);
            if (r_pre == w_pre) continue;

            if (sub_ring.drain_lock.load(.monotonic) or
                sub_ring.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null)
            {
                continue;
            }
            defer sub_ring.drain_lock.store(false, .release);

            const r = sub_ring.read_index.load(.monotonic);
            const w = sub_ring.write_index.load(.acquire);
            if (r == w) continue;

            const diff = w -% r;
            if (diff > sub_cap) {
                sub_ring.read_index.store(w, .release);
                continue;
            }

            const available = @as(usize, @intCast(diff));
            const to_pop = @min(out_descs.len - total_popped, available);

            var i: usize = 0;
            while (i < to_pop) : (i += 1) {
                const slot_idx = s * sub_cap + ((r + i) & sub_mask);
                out_descs[total_popped + i] = ring[slot_idx];
            }
            sub_ring.read_index.store(r + to_pop, .release);
            total_popped += to_pop;
        }
    } else {
        // 单线程测试/无 Worker 标识兜底：顺序扫描各环
        var s: usize = 0;
        while (s < shard_count and total_popped < out_descs.len) : (s += 1) {
            const sub_ring = &rings[s];
            const r_pre = sub_ring.read_index.load(.monotonic);
            const w_pre = sub_ring.write_index.load(.acquire);
            if (r_pre == w_pre) continue;

            if (sub_ring.drain_lock.load(.monotonic) or
                sub_ring.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null)
            {
                continue;
            }
            defer sub_ring.drain_lock.store(false, .release);

            const r = sub_ring.read_index.load(.monotonic);
            const w = sub_ring.write_index.load(.acquire);
            if (r == w) continue;

            const diff = w -% r;
            if (diff > sub_cap) {
                sub_ring.read_index.store(w, .release);
                continue;
            }

            const available = @as(usize, @intCast(diff));
            const to_pop = @min(out_descs.len - total_popped, available);

            var i: usize = 0;
            while (i < to_pop) : (i += 1) {
                const slot_idx = s * sub_cap + ((r + i) & sub_mask);
                out_descs[total_popped + i] = ring[slot_idx];
            }
            sub_ring.read_index.store(r + to_pop, .release);
            total_popped += to_pop;
        }
    }
    return total_popped;
}

fn invalidUdpRingMetadata() error{InvalidUdpRingMetadata} {
    const previous = swallowed.notePrev(.udp_rx_descriptor);
    if (previous & 1023 == 0 and !@import("builtin").is_test) std.log.warn("invalid UDP RX ring metadata (sampled 1/1024)", .{});
    return error.InvalidUdpRingMetadata;
}

fn validateUdpDescriptor(desc: zabi.shm_pool.ShmUdpDesc, buffer_count: u32) error{InvalidUdpDescriptor}!void {
    if (desc.slot_id == 0 or desc.slot_id >= buffer_count or default_context.buffer_size == 0 or
        desc.data_offset > default_context.buffer_size or desc.data_len > default_context.buffer_size - desc.data_offset)
    {
        const previous = swallowed.notePrev(.udp_rx_descriptor);
        if (previous & 1023 == 0) std.log.warn("invalid UDP RX descriptor slot={} offset={} len={} (sampled 1/1024)", .{ desc.slot_id, desc.data_offset, desc.data_len });
        return error.InvalidUdpDescriptor;
    }
    const start = std.math.mul(usize, @as(usize, desc.slot_id), @as(usize, default_context.buffer_size)) catch {
        swallowed.note(.udp_rx_descriptor);
        return error.InvalidUdpDescriptor;
    };
    const offset_end = @as(usize, desc.data_offset) + @as(usize, desc.data_len);
    _ = std.math.add(usize, start, offset_end) catch {
        swallowed.note(.udp_rx_descriptor);
        return error.InvalidUdpDescriptor;
    };
}

/// 有选择地消费某个端口，同时在环中保留其他所有描述符。
/// 无效元数据与描述符保持不变，供显式恢复。
pub fn poolUdpRxForPortIn(ctx: *ShmContext, port: u16, out: ?*zabi.shm_pool.ShmUdpDesc) error{ InvalidUdpDescriptor, InvalidUdpRingMetadata }!bool {
    var ignored: ?*anyopaque = null;
    return poolUdpRxForPortImplIn(ctx, &@import("udp_lease.zig").default_lease_context, port, out, &ignored, .none) catch |err| switch (err) {
        error.InvalidUdpDescriptor, error.InvalidUdpRingMetadata => |e| return e,
        else => unreachable, // unreachable-proof: claim is disabled for this call
    };
}

pub fn poolUdpRxForPortLeasedIn(ctx: *ShmContext, lease_ctx: *@import("udp_lease.zig").UdpLeaseContext, port: u16, out: *zabi.shm_pool.ShmUdpDesc, lease: *?*anyopaque) !bool {
    return poolUdpRxForPortImplIn(ctx, lease_ctx, port, out, lease, .leased);
}

pub fn poolUdpRxForPortReservedIn(ctx: *ShmContext, lease_ctx: *@import("udp_lease.zig").UdpLeaseContext, port: u16, out: *zabi.shm_pool.ShmUdpDesc) !bool {
    var ignored: ?*anyopaque = null;
    return poolUdpRxForPortImplIn(ctx, lease_ctx, port, out, &ignored, .reserved);
}

pub fn poolUdpRxForPort(port: u16, out: ?*zabi.shm_pool.ShmUdpDesc) error{ InvalidUdpDescriptor, InvalidUdpRingMetadata }!bool {
    return poolUdpRxForPortIn(&default_context, port, out);
}

pub fn poolUdpRxForPortLeased(port: u16, out: *zabi.shm_pool.ShmUdpDesc, lease: *?*anyopaque) !bool {
    return poolUdpRxForPortLeasedIn(&default_context, &@import("udp_lease.zig").default_lease_context, port, out, lease);
}

pub fn poolUdpRxForPortReserved(port: u16, out: *zabi.shm_pool.ShmUdpDesc) !bool {
    return poolUdpRxForPortReservedIn(&default_context, &@import("udp_lease.zig").default_lease_context, port, out);
}

const UdpClaim = enum { none, leased, reserved };
fn poolUdpRxForPortImplIn(ctx: *ShmContext, lease_ctx: *@import("udp_lease.zig").UdpLeaseContext, port: u16, out: ?*zabi.shm_pool.ShmUdpDesc, lease: *?*anyopaque, comptime mode: UdpClaim) !bool {
    const ring = ctx.udp_rx_ring orelse return false;
    const header = ctx.pool_header orelse return false;
    const rings = ctx.udp_rx_sub_rings orelse return false;
    const shard_count = shardCountIn(ctx);
    if (shard_count == 0) return false;
    const capacity = header.udp_sub_ring_capacity;
    const mask = header.udp_sub_ring_mask;
    if (capacity == 0 or capacity > zabi.shm_pool.DEFAULT_UDP_SUB_RING_CAPACITY or
        !std.math.isPowerOfTwo(capacity) or mask != capacity - 1) return invalidUdpRingMetadata();
    const step: usize = if (tl_worker_id != null)
        (if (tl_worker_count > 0) @as(usize, tl_worker_count) else shard_count)
    else
        1;
    var shard: usize = if (tl_worker_id) |wid| wid else 0;
    while (shard < shard_count) : (shard += step) {
        const sub = &rings[shard];
        if (sub.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null) continue;
        defer sub.drain_lock.store(false, .release);
        const read = sub.read_index.load(.monotonic);
        const write = sub.write_index.load(.acquire);
        const count = write -% read;
        if (count > capacity) return invalidUdpRingMetadata();
        var offset: usize = 0;
        while (offset < count) : (offset += 1) {
            const index = shard * capacity + ((read +% offset) & mask);
            if (ring[index].dst_port != port) continue;
            const desc = ring[index];
            try validateUdpDescriptor(desc, ctx.buffer_count);
            if (out) |dest| {
                switch (mode) {
                    .none => {},
                    .leased => lease.* = try @import("udp_lease.zig").claimIn(lease_ctx, desc.slot_id),
                    .reserved => try @import("udp_lease.zig").reserveIn(lease_ctx, desc.slot_id),
                }
                dest.* = desc;
                var move = offset;
                while (move > 0) : (move -= 1) {
                    ring[shard * capacity + ((read +% move) & mask)] =
                        ring[shard * capacity + ((read +% (move - 1)) & mask)];
                }
                sub.read_index.store(read +% 1, .release);
            }
            return true;
        }
    }
    return false;
}

/// 移除并释放所有分片中某端口的所有排队描述符。
/// 每个环在其条目被压缩时被独占排空。
/// 调用方必须先停止发布与端口复用，并在任何错误后
/// 重试。临时空间受限于一个子环。
pub fn poolUdpRxClearPort(port: u16) !usize {
    const ring = default_context.udp_rx_ring orelse return error.NoSharedUdpRing;
    const header = default_context.pool_header orelse return error.NoSharedPoolHeader;
    const rings = default_context.udp_rx_sub_rings orelse return error.NoSharedUdpRing;
    const shard_count = shardCountIn(&default_context);
    const capacity = header.udp_sub_ring_capacity;
    if (capacity == 0 or capacity > zabi.shm_pool.DEFAULT_UDP_SUB_RING_CAPACITY or
        !std.math.isPowerOfTwo(capacity) or header.udp_sub_ring_mask != capacity - 1)
    {
        return error.InvalidUdpRingMetadata;
    }

    var removed: usize = 0;
    for (0..shard_count) |shard| {
        const sub = &rings[shard];
        if (sub.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null) return error.UdpRingBusy;
        defer sub.drain_lock.store(false, .release);

        const read = sub.read_index.load(.monotonic);
        const write = sub.write_index.load(.acquire);
        const count = write -% read;
        if (count > capacity) return error.InvalidUdpRingMetadata;
        if (count == 0) continue;
        var found = false;
        for (0..count) |offset| {
            if (ring[shard * capacity + ((read +% offset) & header.udp_sub_ring_mask)].dst_port == port) {
                found = true;
                break;
            }
        }
        if (!found) continue;
        const kept = try std.heap.c_allocator.alloc(zabi.shm_pool.ShmUdpDesc, @intCast(count));
        defer std.heap.c_allocator.free(kept);
        var kept_len: usize = 0;
        var shard_removed: usize = 0;
        var release_error: ?anyerror = null;
        for (0..count) |offset| {
            const desc = ring[shard * capacity + ((read +% offset) & header.udp_sub_ring_mask)];
            if (desc.dst_port == port and release_error == null) {
                if (desc.slot_id == 0 or desc.slot_id >= header.buffer_count) {
                    release_error = error.InvalidBufferSlot;
                } else {
                    validateUdpDescriptor(desc, header.buffer_count) catch |err| {
                        release_error = err;
                    };
                    const udp_lease = @import("udp_lease.zig");
                    if (release_error == null) udp_lease.reserveIn(&udp_lease.default_lease_context, desc.slot_id) catch |err| {
                        release_error = err;
                    };
                    if (release_error == null) udp_lease.releaseReservedRetainedIn(&udp_lease.default_lease_context, desc.slot_id) catch |err| {
                        release_error = err;
                    };
                }
                if (release_error == null) {
                    shard_removed += 1;
                    continue;
                }
            }
            kept[kept_len] = desc;
            kept_len += 1;
        }
        if (shard_removed != 0) {
            const next_read = read +% shard_removed;
            for (kept[0..kept_len], 0..) |desc, offset| {
                ring[shard * capacity + ((next_read +% offset) & header.udp_sub_ring_mask)] = desc;
            }
            sub.read_index.store(next_read, .release);
            removed += shard_removed;
        }
        if (release_error) |err| return err;
    }
    return removed;
}

threadlocal var tl_udp_rx_cache: [64]zabi.shm_pool.ShmUdpDesc = undefined;
threadlocal var tl_udp_rx_head: usize = 0;
threadlocal var tl_udp_rx_count: usize = 0;

pub fn poolUdpRxPopCachedBatch(caller_worker_id: ?u16, out_descs: []zabi.shm_pool.ShmUdpDesc) usize {
    if (out_descs.len == 0) return 0;
    var popped: usize = 0;
    while (tl_udp_rx_head < tl_udp_rx_count and popped < out_descs.len) {
        out_descs[popped] = tl_udp_rx_cache[tl_udp_rx_head];
        tl_udp_rx_head += 1;
        popped += 1;
    }
    if (tl_udp_rx_head >= tl_udp_rx_count) {
        tl_udp_rx_head = 0;
        tl_udp_rx_count = 0;
    }
    if (out_descs.len - popped >= 32) {
        const more = poolUdpRxPopBatch(caller_worker_id, out_descs[popped..]);
        popped += more;
        return popped;
    }
    if (popped < out_descs.len) {
        tl_udp_rx_count = poolUdpRxPopBatch(caller_worker_id, &tl_udp_rx_cache);
        while (tl_udp_rx_head < tl_udp_rx_count and popped < out_descs.len) {
            out_descs[popped] = tl_udp_rx_cache[tl_udp_rx_head];
            tl_udp_rx_head += 1;
            popped += 1;
        }
    }
    return popped;
}

pub fn poolUdpRxPop(out_desc: *zabi.shm_pool.ShmUdpDesc) bool {
    var one: [1]zabi.shm_pool.ShmUdpDesc = undefined;
    if (poolUdpRxPopCachedBatch(null, &one) == 1) {
        out_desc.* = one[0];
        return true;
    }
    return false;
}

pub fn poolClosePushBatch(conn_ids: []const u64) usize {
    return default_context.poolClosePushBatch(conn_ids);
}

comptime {
    if (@import("builtin").is_test) _ = @import("shm_test.zig");
}
