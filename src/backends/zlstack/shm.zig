const std = @import("std");
const zabi = @import("zlstack_abi");
const runtime = @import("runtime.zig");
const swallowed = @import("../../utils/swallowed.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;

// Use the shared ABI types directly: size equality alone does not prove field
// offsets match the daemon's mapped header and descriptors.
pub const ShmPoolHeader = zabi.shm_pool.ShmPoolHeader;

pub const SHM_FLAG_APP_SLEEPING: u32 = 1 << 0;
pub const SHM_FLAG_DAEMON_SLEEPING: u32 = 1 << 1;

/// P1-PERF 2026-09-08: need_wakeup 状态操作。
/// 每个 app worker 进入 epoll_wait 睡眠前置位（fetchAdd），醒来后清除
/// （fetchSub）。daemon 投递前读 app_sleeping_count：为 0 表示全部 worker
/// 忙轮询，可跳过 write(eventfd)（零内核调用）。
pub fn markAppSleeping() void {
    if (g_pool_header) |header| {
        _ = header.app_sleeping_count.fetchAdd(1, .release);
    }
}

pub fn clearAppSleeping() void {
    if (g_pool_header) |header| {
        _ = header.app_sleeping_count.fetchSub(1, .release);
    }
}

/// daemon 侧使用：返回 app 是否处于睡眠（需要 eventfd 唤醒）。
/// 任何 worker 睡眠（计数>0）都返回 true，确保事件不遗漏。
pub fn appIsSleeping() bool {
    if (g_pool_header) |header| {
        return header.app_sleeping_count.load(.acquire) != 0;
    }
    return true; // header 未映射时保守视为睡眠，确保唤醒
}

/// 应用侧双检：睡眠前置位后再次确认 RX 环无包才真正入睡。
/// 返回 true 表示环上仍有待消费数据（不应入睡）。
pub fn rxRingHasPending() bool {
    if (g_pool_header == null) return false;
    const header = g_pool_header.?;
    for (&header.rx_sub_rings) |*sr| {
        const w = sr.write_index.load(.acquire);
        const r = sr.read_index.load(.acquire);
        if (w != r) return true;
    }
    const w = header.rx_write_index.load(.acquire);
    const r = header.rx_read_index.load(.acquire);
    return w != r;
}

pub const ShmSlot = zabi.shm_pool.ShmSlot;

// P0-TASK15 2026-09-09: 直接 UMEM 借出（Direct UMEM Chunk Lending）。
// app 通过 lendAcquireChunk 弹出空闲 UMEM chunk，直接把响应写入共享 UMEM
// 映射，再以 FLAG_LENT TX 描述符（buf_index = chunk 序号）投递，
// daemon 零拷贝提交到 NIC（消除 SHM→PacketBuf→UMEM 两次拷贝）。
pub const MAX_AF_XDP_QUEUES = zabi.shm_pool.MAX_AF_XDP_QUEUES;
pub const MAX_LEND_STACK_PER_QUEUE = zabi.shm_pool.MAX_LEND_STACK_PER_QUEUE;
pub const LendQueueGeometry = zabi.shm_pool.LendQueueGeometry;
pub const LIFECYCLE_RING_CAPACITY = zabi.shm_pool.LIFECYCLE_RING_CAPACITY;
pub const ShmAcceptSlot = zabi.shm_pool.ShmAcceptSlot;
pub const ShmCloseSlot = zabi.shm_pool.ShmCloseSlot;
pub const control_ring = @import("control_ring.zig");

/// 封装完整的 SHM 映射与环形缓冲运行时上下文（支持多实例并行与隔离测试）
pub const ShmContext = struct {
    pool_header: ?*ShmPoolHeader = null,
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
    accept_ring: ?[*]ShmAcceptSlot = null,
    close_ring: ?[*]ShmCloseSlot = null,
    udp_rx_ring: ?[*]zabi.shm_pool.ShmUdpDesc = null,
    udp_ownership_table: ?zabi.udp_ownership.Table = null,

    pub fn hasUmemMapped(self: *const ShmContext) bool {
        for (self.umem_maps) |m| {
            if (m != null) return true;
        }
        return self.umem_map != null;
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

    pub fn syncToGlobals(self: *const ShmContext) void {
        g_pool_header = self.pool_header;
        g_rx_ring = self.rx_ring;
        g_tx_ring = self.tx_ring;
        g_ref_counts = self.ref_counts;
        g_free_stack = self.free_stack;
        g_buffers = self.buffers;
        g_buffer_size = self.buffer_size;
        g_buffer_count = self.buffer_count;
        g_umem_maps = self.umem_maps;
        g_umem_map = self.umem_map;
        g_lend_chunk_base = self.lend_chunk_base;
        g_lend_chunk_count = self.lend_chunk_count;
        g_umem_chunk_size = self.umem_chunk_size;
        g_lend_stack = self.lend_stack;
        g_control_shm = self.control_shm;
        g_accept_ring = self.accept_ring;
        g_close_ring = self.close_ring;
        g_udp_rx_ring = self.udp_rx_ring;
        g_udp_ownership_table = self.udp_ownership_table;
    }

    pub fn syncFromGlobals(self: *ShmContext) void {
        self.pool_header = g_pool_header;
        self.rx_ring = g_rx_ring;
        self.tx_ring = g_tx_ring;
        self.ref_counts = g_ref_counts;
        self.free_stack = g_free_stack;
        self.buffers = g_buffers;
        self.buffer_size = g_buffer_size;
        self.buffer_count = g_buffer_count;
        self.umem_maps = g_umem_maps;
        self.umem_map = g_umem_map;
        self.lend_chunk_base = g_lend_chunk_base;
        self.lend_chunk_count = g_lend_chunk_count;
        self.umem_chunk_size = g_umem_chunk_size;
        self.lend_stack = g_lend_stack;
        self.control_shm = g_control_shm;
        self.accept_ring = g_accept_ring;
        self.close_ring = g_close_ring;
        self.udp_rx_ring = g_udp_rx_ring;
        self.udp_ownership_table = g_udp_ownership_table;
    }
};

/// 默认单例上下文
pub var default_context: ShmContext = .{};

pub var g_pool_header: ?*ShmPoolHeader = null;
pub var g_rx_ring: ?[*]ShmSlot = null;
pub var g_tx_ring: ?[*]ShmSlot = null;
pub var g_ref_counts: ?[*]std.atomic.Value(u32) = null;
pub var g_free_stack: ?[*]u32 = null;
pub var g_buffers: ?[*]u8 = null;
pub var g_buffer_size: u32 = 0;
pub var g_buffer_count: u32 = 0;

pub var g_umem_maps: [MAX_AF_XDP_QUEUES]?[*]u8 = [_]?[*]u8{null} ** MAX_AF_XDP_QUEUES;
pub var g_umem_map: ?[*]u8 = null; // app mmap 的 UMEM 基地址（Queue 0 / 兼容）
pub var g_lend_chunk_base: u64 = 0;
pub var g_lend_chunk_count: u64 = 0;
pub var g_umem_chunk_size: u64 = 4096;
/// 借出 chunk 空闲栈（SHM 映射内，容量 = lend_chunk_count）。
pub var g_lend_stack: []u64 = &.{};

pub var g_control_shm: ?*zabi.AppControlShm = null;

pub var g_accept_ring: ?[*]ShmAcceptSlot = null;
pub var g_close_ring: ?[*]ShmCloseSlot = null;
pub var g_udp_rx_ring: ?[*]zabi.shm_pool.ShmUdpDesc = null;
pub var g_udp_ownership_mapping: ?zabi.udp_ownership.Mapping = null;
pub var g_udp_ownership_table: ?zabi.udp_ownership.Table = null;

pub fn setUdpOwnershipTable(table: ?zabi.udp_ownership.Table) void {
    g_udp_ownership_table = table;
}

pub fn clearUmemMaps() void {
    g_umem_maps = [_]?[*]u8{null} ** MAX_AF_XDP_QUEUES;
    g_umem_map = null;
    g_lend_chunk_base = 0;
    g_lend_chunk_count = 0;
    g_umem_chunk_size = 4096;
    g_lend_stack = &.{};
}

pub fn hasUmemMapped() bool {
    for (g_umem_maps) |m| {
        if (m != null) return true;
    }
    return g_umem_map != null;
}

pub const SlabClass = zabi.shm_pool.SlabClass;
pub const WatermarkLevel = zabi.shm_pool.WatermarkLevel;
pub const ShmPoolStats = zabi.shm_pool.ShmPoolStats;

pub fn getStats() ShmPoolStats {
    const header = g_pool_header orelse return .{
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

pub fn getWatermark() WatermarkLevel {
    const header = g_pool_header orelse return .normal;
    const total = header.buffer_count -| 1;
    const free = header.free_stack_top;
    const used = total -| free;
    const ratio = if (total > 0) @as(f32, @floatFromInt(used)) / @as(f32, @floatFromInt(total)) else 0.0;
    if (ratio >= 0.85) return .critical;
    if (ratio >= 0.70) return .warning;
    return .normal;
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
    // 快速路径：从本地线程私有 Magazine 栈分配 (0 自旋锁，纯下标操作 ~2ns)
    if (tl_magazine.count > 0) {
        tl_magazine.count -= 1;
        const buf_idx = tl_magazine.buffers[tl_magazine.count];
        return buf_idx;
    }

    const header = g_pool_header orelse return null;
    const free_stack = g_free_stack orelse return null;
    const ref_counts = g_ref_counts orelse return null;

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

pub fn shmAllocBuffer() ?u32 {
    return shmAllocBufferWithWatermark(true);
}

pub fn shmGetBufferSlice(buf_idx: u32) ?[]u8 {
    if (g_buffers == null or g_buffer_size == 0 or buf_idx >= g_buffer_count) return null;
    const start = @as(usize, buf_idx) * g_buffer_size;
    const end = start + g_buffer_size;
    return g_buffers.?[start..end];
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
    const header = g_pool_header orelse return error.MissingSharedBufferPool;
    const free_stack = g_free_stack orelse return error.MissingSharedBufferPool;
    const ref_counts = g_ref_counts orelse return error.MissingSharedBufferPool;
    if (buf_idx == 0 or buf_idx >= header.buffer_count) return error.InvalidBufferSlot;

    while (true) {
        const current = ref_counts[buf_idx].load(.acquire);
        if (current == 0) return error.BufferRefcountZero;
        if (ref_counts[buf_idx].cmpxchgWeak(current, current - 1, .acq_rel, .acquire) == null) {
            if (current != 1) return;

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

/// UDP receive leases can outlive a client process. Return their final
/// reference to the shared stack rather than a thread-private magazine.
/// A crash while holding the shared lock still needs recovery.
pub fn shmReleaseBufferDirectChecked(buf_idx: u32) !void {
    const header = g_pool_header orelse return error.MissingSharedBufferPool;
    const free_stack = g_free_stack orelse return error.MissingSharedBufferPool;
    const ref_counts = g_ref_counts orelse return error.MissingSharedBufferPool;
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

pub fn shmReleaseBuffer(buf_idx: u32) void {
    shmReleaseBufferChecked(buf_idx) catch |err| switch (err) {
        error.MissingSharedBufferPool, error.InvalidBufferSlot, error.BufferRefcountZero => {},
    };
}

pub fn txPushWithStatus(desc: ShmDescriptor) struct { ok: bool, was_empty: bool } {
    if (g_tx_ring == null or g_pool_header == null) return .{ .ok = false, .was_empty = false };

    const ring = g_tx_ring.?;
    const header = g_pool_header.?;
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
                return .{ .ok = true, .was_empty = (used == 0) };
            }
            continue;
        }
        std.atomic.spinLoopHint();
    }
}

pub fn txPush(desc: ShmDescriptor) bool {
    return txPushWithStatus(desc).ok;
}

/// P0-fix: 把调用线程本地 Magazine 持有的 buffer 全部归还全局 free_stack。
/// 调用时机：worker 注销 / IPC 会话拆除等线程收尾路径。Magazine 内 buffer 的
/// ref_count 恒为 1，对全局水位统计与其他线程不可见，不回收即永久丢失。
/// 返回实际归还数量。
pub fn shmDrainLocalMagazine() usize {
    const header = g_pool_header orelse return 0;
    const free_stack = g_free_stack orelse return 0;
    const ref_counts = g_ref_counts orelse return 0;
    if (tl_magazine.count == 0) return 0;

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
    return drained;
}

/// 当前线程 Magazine 持有量（测试/诊断用）。
pub fn localMagazineCount() usize {
    return tl_magazine.count;
}

// ==========================================================================
// P0-TASK15 2026-09-09: 直接 UMEM Chunk Lending（app 侧）
//
// lendAcquireChunk: 弹出 daemon 发布的空闲 UMEM chunk 序号；返回 null 表示
//                   借出池耗尽（回退普通 SHM buffer 拷贝路径）。
// lendGetSlice:     返回该 chunk 在共享 UMEM 映射内的可写切片（app 直写）。
// lendPushTx:       以 FLAG_LENT 描述符把已直写 chunk 投递给 daemon 提交。
// ==========================================================================

pub const LendToken = zabi.shm_pool.LendToken;

pub fn lendAcquireTokenForQueue(queue_id: u32) ?LendToken {
    const header = g_pool_header orelse return null;
    return zabi.shm_pool.lendAcquireTokenFromQueue(header, g_lend_stack, queue_id);
}

pub fn lendAcquireToken() ?LendToken {
    return lendAcquireTokenForQueue(0);
}

pub fn lendAcquireChunkForQueue(queue_id: u32) ?u64 {
    const header = g_pool_header orelse return null;
    return zabi.shm_pool.lendAcquireFromQueue(header, g_lend_stack, queue_id);
}

pub fn lendAcquireChunk() ?u64 {
    return lendAcquireChunkForQueue(0);
}

/// 返回借出 chunk 在共享 UMEM 映射内的可写切片（含 headroom 起始）。
/// 需要 daemon 通过 share_umem 把 UMEM memfd 传给 app 并 mmap。
pub fn lendGetSlice(queue_id: u32, chunk_idx: u64, payload_len: usize) ?[]u8 {
    const header = g_pool_header orelse return null;
    if (queue_id >= header.lend_queue_count or queue_id >= MAX_AF_XDP_QUEUES) return null;
    const umem = g_umem_maps[queue_id] orelse return null;
    const geom = &header.lend_queues[queue_id];
    if (!zabi.shm_pool.validLendGeometry(geom.chunk_base, geom.chunk_count)) return null;
    if (chunk_idx < geom.chunk_base or chunk_idx - geom.chunk_base >= geom.chunk_count) return null;

    const chunk_size: usize = @intCast(header.umem_chunk_size);
    const headroom: usize = @as(usize, @intCast(zabi.ipc.UMEM_HEADROOM));
    const capacity = lendPayloadCapacity(chunk_size, headroom) orelse return null;
    if (payload_len > capacity) return null;
    const chunk: usize = std.math.cast(usize, chunk_idx) orelse return null;
    const chunk_start = std.math.mul(usize, chunk, chunk_size) catch return null;
    const start = std.math.add(usize, chunk_start, headroom) catch return null;
    const end = std.math.add(usize, start, payload_len) catch return null;
    if (end > header.umem_size) return null;
    return umem[start..end];
}

/// 借出 chunk 扣除 headroom 后的有效载荷容量。
/// chunk_size <= headroom 时返回 null：直接相减会无符号下溢，
/// 使调用方的边界判断恒为假并返回越界切片（共享内存头损坏/版本不匹配可触发）。
pub fn lendPayloadCapacity(chunk_size: usize, headroom: usize) ?usize {
    if (chunk_size <= headroom) return null;
    return chunk_size - headroom;
}

test "shm: lendPayloadCapacity rejects headroom underflow" {
    try std.testing.expectEqual(@as(?usize, null), lendPayloadCapacity(256, 256));
    try std.testing.expectEqual(@as(?usize, null), lendPayloadCapacity(128, 256));
    try std.testing.expectEqual(@as(?usize, 3840), lendPayloadCapacity(4096, 256));
}

test "shm: lend slice rejects invalid queue and out of range mappings" {
    const header = try std.testing.allocator.create(ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.lend_queue_count = 1;
    header.lend_queues[0].chunk_base = 1;
    header.lend_queues[0].chunk_count = 1;
    header.umem_chunk_size = 4096;
    header.umem_size = 8192;
    var backing: [8192]u8 = @splat(0);
    const old_header = g_pool_header;
    const old_maps = g_umem_maps;
    defer {
        g_pool_header = old_header;
        g_umem_maps = old_maps;
    }
    g_pool_header = header;
    g_umem_maps = [_]?[*]u8{null} ** MAX_AF_XDP_QUEUES;
    g_umem_maps[0] = &backing;
    try std.testing.expect(lendGetSlice(0, 1, 16) != null);
    try std.testing.expect(lendGetSlice(1, 1, 16) == null);
    try std.testing.expect(lendGetSlice(0, 2, 16) == null);
    header.umem_size = 4096;
    try std.testing.expect(lendGetSlice(0, 1, 16) == null);
    header.lend_queues[0].chunk_base = std.math.maxInt(u64);
    try std.testing.expect(lendGetSlice(0, std.math.maxInt(u64), 16) == null);
}

/// 以 FLAG_LENT 描述符把已直写 chunk 投递给 daemon（buf_index = chunk 序号），携带借出代次凭据。
pub fn lendPushTxWithGen(conn_id: u64, chunk_idx: u64, offset: u32, len: u32, generation: u32) bool {
    if (chunk_idx > std.math.maxInt(u32) or generation == 0 or generation > zabi.shm_pool.NODE_GEN_MASK) return false;
    return txPush(.{
        .conn_id = conn_id,
        .buf_index = @intCast(chunk_idx),
        .offset = offset,
        .len = len,
        .flags = zabi.ipc.ShmDescriptor.packLendFlags(generation),
    });
}

/// 以 FLAG_LENT 描述符把已直写 chunk 投递给 daemon（buf_index = chunk 序号）。
pub fn lendPushTx(conn_id: u64, chunk_idx: u64, offset: u32, len: u32) bool {
    const token = zabi.shm_pool.LendToken.unpack(chunk_idx);
    return lendPushTxWithGen(conn_id, token.chunk_idx, offset, len, token.generation);
}

pub fn lendReturnChunkForQueueWithGen(queue_id: u32, chunk_idx: u64, generation: u32) bool {
    const header = g_pool_header orelse return false;
    return zabi.shm_pool.lendReturnToQueueWithGen(header, g_lend_stack, queue_id, chunk_idx, generation);
}

pub fn lendReturnChunkForQueue(queue_id: u32, chunk_idx: u64) void {
    const header = g_pool_header orelse return;
    zabi.shm_pool.lendReturnToQueue(header, g_lend_stack, queue_id, chunk_idx);
}

/// Phase 8 / Task 12.3: 读取 daemon Lend Arbiter 发布的 TX 模式快照。
/// header 未映射或字段未发布（copy 初始值）时恒返回 .copy——旧 daemon 场景下
/// app 自动退回纯 SHM 拷贝路径（fail-safe 默认）。
pub fn lendTxMode() zabi.shm_pool.LendTxMode {
    const header = g_pool_header orelse return .copy;
    const raw = header.lend_tx_mode.load(.acquire);
    // LendTxMode 为非穷举 enum(u8)：未知值安全映射，未知按 copy 处理
    return if (raw == @intFromEnum(zabi.shm_pool.LendTxMode.zero_copy))
        .zero_copy
    else
        .copy;
}

/// Phase 8 / Task 12.4 观测：零拷贝命中 / 溢出拷贝计数（sendBatchMulti 更新）。
pub var g_lend_hit_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_lend_spill_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

/// app 主动放弃借出（归还到空闲栈；正常路径由 daemon completion 后归还）。
pub fn lendReturnChunk(chunk_idx: u64) void {
    lendReturnChunkForQueue(0, chunk_idx);
}

test "shm: lend aliases share queue ownership and return advances tag" {
    const header = try std.testing.allocator.create(ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.lend_queue_count = 1;
    const geom = &header.lend_queues[0];
    geom.chunk_base = 100;
    geom.chunk_count = 2;
    geom.free_count = .init(2);
    geom.free_head = .init(zabi.shm_pool.packHead(7, 100));
    var stack = [_]u64{ 101, zabi.shm_pool.INVALID_CHUNK_U32 };
    const old_header = g_pool_header;
    const old_stack = g_lend_stack;
    defer {
        g_pool_header = old_header;
        g_lend_stack = old_stack;
    }
    g_pool_header = header;
    g_lend_stack = &stack;

    const first = lendAcquireChunkForQueue(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 100), zabi.shm_pool.LendToken.unpack(first).chunk_idx);
    try std.testing.expectEqual(@as(u32, 1), geom.free_count.load(.acquire));
    lendReturnChunk(first);
    const returned = zabi.shm_pool.unpackHead(geom.free_head.load(.acquire));
    try std.testing.expectEqual(@as(u32, 9), returned.tag);
    try std.testing.expectEqual(@as(u32, 2), geom.free_count.load(.acquire));
    const second = lendAcquireChunk() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 100), zabi.shm_pool.LendToken.unpack(second).chunk_idx);
    try std.testing.expect(zabi.shm_pool.LendToken.unpack(second).generation != zabi.shm_pool.LendToken.unpack(first).generation);
    const third = lendAcquireChunkForQueue(0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 101), zabi.shm_pool.LendToken.unpack(third).chunk_idx);
    try std.testing.expectEqual(@as(?u64, null), lendAcquireChunkForQueue(0));
    try std.testing.expectEqual(@as(?u64, null), lendAcquireChunkForQueue(1));
    try std.testing.expectEqual(@as(u32, 0), geom.free_count.load(.acquire));
}

pub const TxPushBatchResult = struct {
    pushed: usize,
    was_empty: bool,
};

pub fn txPushBatchWithStatus(descs: []const ShmDescriptor) TxPushBatchResult {
    if (descs.len == 0 or g_tx_ring == null or g_pool_header == null) return .{ .pushed = 0, .was_empty = false };

    const ring = g_tx_ring.?;
    const header = g_pool_header.?;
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
            return .{
                .pushed = to_push,
                .was_empty = (used == 0),
            };
        }
    }
}

pub fn txPushBatch(descs: []const ShmDescriptor) usize {
    return txPushBatchWithStatus(descs).pushed;
}

pub fn poolRxPopBatch(out_descs: []ShmDescriptor) usize {
    return poolRxPopBatchForWorker(null, out_descs);
}

/// Keep ownership in the ring until consume accepts the descriptor. Holding
/// drain_lock through the callback also preserves processing order per shard.
/// A blocked shard does not prevent trying the remaining shards.
pub fn poolRxConsumeForWorker(caller_worker_id: ?u16, context: anytype, comptime consume: anytype) usize {
    const ring = g_rx_ring orelse return 0;
    const header = g_pool_header orelse return 0;
    const start_shard = if (caller_worker_id) |wid| wid % zabi.shm_pool.MAX_SHM_SHARDS else 0;
    var total: usize = 0;
    for (0..zabi.shm_pool.MAX_SHM_SHARDS) |step| {
        const s = (start_shard + step) % zabi.shm_pool.MAX_SHM_SHARDS;
        const sub_ring = &header.rx_sub_rings[s];
        // 双检快径：队列空时无需 CAS 争用锁
        const r_pre = sub_ring.read_index.load(.monotonic);
        const w_pre = sub_ring.write_index.load(.acquire);
        if (r_pre == w_pre) continue;

        if (sub_ring.drain_lock.load(.monotonic) or
            sub_ring.drain_lock.cmpxchgStrong(false, true, .acquire, .monotonic) != null) continue;
        defer sub_ring.drain_lock.store(false, .release);
        const r = sub_ring.read_index.load(.monotonic);
        const w = sub_ring.write_index.load(.acquire);
        const available = w -% r;
        // Corrupt geometry cannot authorize reading or consuming a slot.
        if (available > header.sub_ring_capacity) continue;
        var accepted: usize = 0;
        const limit = @min(available, 256);
        while (accepted < limit) : (accepted += 1) {
            const slot_idx = s * header.sub_ring_capacity + ((r +% accepted) & header.sub_ring_mask);
            const desc = ring[slot_idx].desc;
            if (!consume(context, desc)) break;
        }
        sub_ring.read_index.store(r +% accepted, .release);
        total += accepted;
    }
    return total;
}

pub fn poolRxPopBatchForWorker(caller_worker_id: ?u16, out_descs: []ShmDescriptor) usize {
    if (out_descs.len == 0 or g_rx_ring == null or g_pool_header == null) return 0;

    const ring = g_rx_ring.?;
    const header = g_pool_header.?;
    const sub_cap = header.sub_ring_capacity;
    const sub_mask = header.sub_ring_mask;
    const start_shard = if (caller_worker_id) |wid| (wid % zabi.shm_pool.MAX_SHM_SHARDS) else 0;

    var total_popped: usize = 0;
    var step: usize = 0;
    while (step < zabi.shm_pool.MAX_SHM_SHARDS and total_popped < out_descs.len) : (step += 1) {
        const s = (start_shard + step) % zabi.shm_pool.MAX_SHM_SHARDS;
        const sub_ring = &header.rx_sub_rings[s];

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
        if (runtime.g_worker_count > 0) {
            tl_worker_count = @intCast(runtime.g_worker_count);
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
    const header = g_pool_header orelse return null;
    if (shard_index >= zabi.shm_pool.MAX_SHM_SHARDS) return null;
    return &header.udp_rx_sub_rings[shard_index];
}

pub fn udpSubRingHasPending(shard_index: usize) bool {
    const header = g_pool_header orelse return false;
    if (shard_index >= zabi.shm_pool.MAX_SHM_SHARDS) return false;
    const sub_ring = &header.udp_rx_sub_rings[shard_index];
    const r = sub_ring.read_index.load(.monotonic);
    const w = sub_ring.write_index.load(.monotonic);
    return r != w;
}

pub fn udpAnySubRingHasPending() bool {
    const header = g_pool_header orelse return false;
    for (0..zabi.shm_pool.MAX_SHM_SHARDS) |s| {
        const sub_ring = &header.udp_rx_sub_rings[s];
        const r = sub_ring.read_index.load(.monotonic);
        const w = sub_ring.write_index.load(.monotonic);
        if (r != w) return true;
    }
    return false;
}

/// 检查当前 Worker 专属 Sub-Ring 是否有待处理报文（精准判定，杜绝无流量 Worker 假唤醒空转）
pub fn udpWorkerSubRingHasPending(wid: ?u16) bool {
    const header = g_pool_header orelse return false;
    const caller_wid = wid orelse tl_worker_id orelse return udpAnySubRingHasPending();
    const w_step: usize = if (tl_worker_count > 0) @min(@as(usize, tl_worker_count), zabi.shm_pool.MAX_SHM_SHARDS) else zabi.shm_pool.MAX_SHM_SHARDS;
    var s = @as(usize, caller_wid);
    while (s < zabi.shm_pool.MAX_SHM_SHARDS) : (s += w_step) {
        const sub_ring = &header.udp_rx_sub_rings[s];
        if (sub_ring.read_index.load(.monotonic) != sub_ring.write_index.load(.monotonic)) return true;
    }
    return false;
}

pub fn poolUdpRxPopBatch(caller_worker_id: ?u16, out_descs: []zabi.shm_pool.ShmUdpDesc) usize {
    if (out_descs.len == 0 or g_udp_rx_ring == null or g_pool_header == null) return 0;
    const ring = g_udp_rx_ring.?;
    const header = g_pool_header.?;
    const sub_cap = header.udp_sub_ring_capacity;
    const sub_mask = header.udp_sub_ring_mask;
    const wid_opt = caller_worker_id orelse tl_worker_id;

    var total_popped: usize = 0;
    if (wid_opt) |wid| {
        // 严格专属分片绑定：每个 Sub-Ring 只能由唯一的专属 Worker 消费（s % w_step == wid）。
        // 杜绝多 Worker 跨核抢占同一个 Sub-Ring，保证同一 QUIC/UDP 流的所有报文
        // 100% 落在同一个 Worker 的 quic_engine 实例上，彻底消除 INGEST_NO_CTX 丢包与握手停滞。
        // 同时支持当 worker_count < 16 时，按步长覆盖全部 16 个分片，杜绝数据遗留。
        const w_step: usize = if (tl_worker_count > 0) @min(@as(usize, tl_worker_count), zabi.shm_pool.MAX_SHM_SHARDS) else zabi.shm_pool.MAX_SHM_SHARDS;
        var s = @as(usize, wid);
        while (s < zabi.shm_pool.MAX_SHM_SHARDS and total_popped < out_descs.len) : (s += w_step) {
            const sub_ring = &header.udp_rx_sub_rings[s];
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
        while (s < zabi.shm_pool.MAX_SHM_SHARDS and total_popped < out_descs.len) : (s += 1) {
            const sub_ring = &header.udp_rx_sub_rings[s];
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
    if (previous & 1023 == 0) std.log.warn("invalid UDP RX ring metadata (sampled 1/1024)", .{});
    return error.InvalidUdpRingMetadata;
}

fn validateUdpDescriptor(desc: zabi.shm_pool.ShmUdpDesc, buffer_count: u32) error{InvalidUdpDescriptor}!void {
    if (desc.slot_id == 0 or desc.slot_id >= buffer_count or g_buffer_size == 0 or
        desc.data_offset > g_buffer_size or desc.data_len > g_buffer_size - desc.data_offset)
    {
        const previous = swallowed.notePrev(.udp_rx_descriptor);
        if (previous & 1023 == 0) std.log.warn("invalid UDP RX descriptor slot={} offset={} len={} (sampled 1/1024)", .{ desc.slot_id, desc.data_offset, desc.data_len });
        return error.InvalidUdpDescriptor;
    }
    const start = std.math.mul(usize, @as(usize, desc.slot_id), @as(usize, g_buffer_size)) catch {
        swallowed.note(.udp_rx_descriptor);
        return error.InvalidUdpDescriptor;
    };
    const offset_end = @as(usize, desc.data_offset) + @as(usize, desc.data_len);
    _ = std.math.add(usize, start, offset_end) catch {
        swallowed.note(.udp_rx_descriptor);
        return error.InvalidUdpDescriptor;
    };
}

/// Selectively consume a port while retaining every other descriptor in the ring.
/// Invalid metadata and descriptors remain untouched for explicit recovery.
pub fn poolUdpRxForPort(port: u16, out: ?*zabi.shm_pool.ShmUdpDesc) error{ InvalidUdpDescriptor, InvalidUdpRingMetadata }!bool {
    var ignored: ?*anyopaque = null;
    return poolUdpRxForPortImpl(port, out, &ignored, .none) catch |err| switch (err) {
        error.InvalidUdpDescriptor, error.InvalidUdpRingMetadata => |e| return e,
        else => unreachable, // unreachable-proof: claim is disabled for this call
    };
}

pub fn poolUdpRxForPortLeased(port: u16, out: *zabi.shm_pool.ShmUdpDesc, lease: *?*anyopaque) !bool {
    return poolUdpRxForPortImpl(port, out, lease, .leased);
}

pub fn poolUdpRxForPortReserved(port: u16, out: *zabi.shm_pool.ShmUdpDesc) !bool {
    var ignored: ?*anyopaque = null;
    return poolUdpRxForPortImpl(port, out, &ignored, .reserved);
}

const UdpClaim = enum { none, leased, reserved };
fn poolUdpRxForPortImpl(port: u16, out: ?*zabi.shm_pool.ShmUdpDesc, lease: *?*anyopaque, comptime mode: UdpClaim) !bool {
    const ring = g_udp_rx_ring orelse return false;
    const header = g_pool_header orelse return false;
    const capacity = header.udp_sub_ring_capacity;
    const mask = header.udp_sub_ring_mask;
    if (capacity == 0 or capacity > zabi.shm_pool.DEFAULT_UDP_SUB_RING_CAPACITY or
        !std.math.isPowerOfTwo(capacity) or mask != capacity - 1) return invalidUdpRingMetadata();
    const step: usize = if (tl_worker_id != null)
        (if (tl_worker_count > 0) @min(@as(usize, tl_worker_count), zabi.shm_pool.MAX_SHM_SHARDS) else zabi.shm_pool.MAX_SHM_SHARDS)
    else
        1;
    var shard: usize = if (tl_worker_id) |wid| wid else 0;
    while (shard < zabi.shm_pool.MAX_SHM_SHARDS) : (shard += step) {
        const sub = &header.udp_rx_sub_rings[shard];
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
            try validateUdpDescriptor(desc, g_buffer_count);
            if (out) |dest| {
                const maybe_gen: ?u62 = if (g_udp_ownership_table != null)
                    zabi.udp_ownership.descriptorGeneration(&desc) catch return error.InvalidUdpDescriptor
                else
                    null;
                switch (mode) {
                    .none => {},
                    .leased => lease.* = try @import("udp_lease.zig").claimWithGeneration(desc.slot_id, maybe_gen),
                    .reserved => try @import("udp_lease.zig").reserveWithGeneration(desc.slot_id, maybe_gen),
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

/// Remove and release every queued descriptor for a port across all shards.
/// Each ring is exclusively drained while its entries are compacted.
/// The caller must first stop publication and port reuse, and must retry after
/// any error. Scratch space is bounded by one sub-ring.
pub fn poolUdpRxClearPort(port: u16) !usize {
    const ring = g_udp_rx_ring orelse return error.NoSharedUdpRing;
    const header = g_pool_header orelse return error.NoSharedPoolHeader;
    const capacity = header.udp_sub_ring_capacity;
    if (capacity == 0 or capacity > zabi.shm_pool.DEFAULT_UDP_SUB_RING_CAPACITY or
        !std.math.isPowerOfTwo(capacity) or header.udp_sub_ring_mask != capacity - 1)
    {
        return error.InvalidUdpRingMetadata;
    }

    var removed: usize = 0;
    for (0..zabi.shm_pool.MAX_SHM_SHARDS) |shard| {
        const sub = &header.udp_rx_sub_rings[shard];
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
                    const maybe_gen: ?u62 = if (g_udp_ownership_table != null)
                        zabi.udp_ownership.descriptorGeneration(&desc) catch null
                    else
                        null;
                    if (release_error == null) udp_lease.reserveWithGeneration(desc.slot_id, maybe_gen) catch |err| {
                        release_error = err;
                    };
                    if (release_error == null) udp_lease.releaseReservedRetained(desc.slot_id) catch |err| {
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

pub fn poolAcceptPopBatch(out_slots: []ShmAcceptSlot) usize {
    if (out_slots.len == 0 or g_accept_ring == null or g_pool_header == null) return 0;
    const ring = g_accept_ring.?;
    const header = g_pool_header.?;
    const mask = header.lifecycle_ring_mask;
    const cap = header.lifecycle_ring_capacity;
    if (cap == 0) return 0;

    while (true) {
        const r = header.accept_read_index.load(.monotonic);
        const w = header.accept_write_index.load(.monotonic);
        if (r == w) return 0;

        const available = w -% r;
        const to_pop_max = @min(out_slots.len, available);

        var ready_count: u32 = 0;
        while (ready_count < to_pop_max) : (ready_count += 1) {
            const pos = r + ready_count;
            const slot = &ring[pos & mask];
            if (slot.sequence.load(.acquire) != pos + 1) break;
        }

        if (ready_count == 0) return 0;

        if (header.accept_read_index.cmpxchgWeak(r, r + ready_count, .acq_rel, .acquire) == null) {
            var i: u32 = 0;
            while (i < ready_count) : (i += 1) {
                const pos = r + i;
                const slot = &ring[pos & mask];
                out_slots[i] = slot.*;
                slot.sequence.store(pos + cap, .release);
            }
            return ready_count;
        }
    }
}

pub fn poolClosePushBatch(conn_ids: []const u64) usize {
    if (conn_ids.len == 0 or g_close_ring == null or g_pool_header == null) return 0;
    const ring = g_close_ring.?;
    const header = g_pool_header.?;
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

// ==== P1-3 盲区确定性单测：合成池上的 Magazine 对账 / 水位门禁 / need_wakeup 协议 ====

test "P1-3: shm magazine alloc release drain accounting with synthetic pool" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const saved_header = g_pool_header;
    const saved_free_stack = g_free_stack;
    const saved_ref_counts = g_ref_counts;
    const saved_buffers = g_buffers;
    const saved_buffer_size = g_buffer_size;
    const saved_buffer_count = g_buffer_count;

    const header = try allocator.create(ShmPoolHeader);
    const free_stack = try allocator.alloc(u32, 64);
    const ref_counts = try allocator.alloc(std.atomic.Value(u32), 64);
    const buffers = try allocator.alloc(u8, 64 * 512);
    var completed = false;
    defer {
        if (!completed) _ = shmDrainLocalMagazine();
        g_pool_header = saved_header;
        g_free_stack = saved_free_stack;
        g_ref_counts = saved_ref_counts;
        g_buffers = saved_buffers;
        g_buffer_size = saved_buffer_size;
        g_buffer_count = saved_buffer_count;
        allocator.destroy(header);
        allocator.free(free_stack);
        allocator.free(ref_counts);
        allocator.free(buffers);
    }

    header.* = std.mem.zeroes(ShmPoolHeader);
    header.buffer_count = 64;
    header.buffer_size = 512;
    header.ring_capacity = 16;
    header.ring_mask = 15;
    for (ref_counts) |*rc| rc.* = std.atomic.Value(u32).init(0);
    // 全局空闲栈装填 1..63（0 保留为非法索引）。
    var i: usize = 1;
    while (i < 64) : (i += 1) {
        free_stack[i - 1] = @intCast(i);
    }
    header.free_stack_top = 63;
    @memset(buffers, 0);

    g_pool_header = header;
    g_free_stack = free_stack.ptr;
    g_ref_counts = ref_counts.ptr;
    g_buffers = buffers.ptr;
    g_buffer_size = 512;
    g_buffer_count = 64;

    // 规范化线程 Magazine（干净测试线程应为空；非空也先清回本 fixture 池）。
    _ = shmDrainLocalMagazine();
    try testing.expectEqual(@as(usize, 0), localMagazineCount());

    // 批量预充：首次分配一次性从全局栈取 MAGAZINE_BATCH_REFILL=32 进 Magazine。
    var allocated: [5]u32 = undefined;
    var seen = [_]bool{false} ** 64;
    for (0..5) |k| {
        const idx = shmAllocBuffer() orelse return error.TestUnexpectedResult;
        allocated[k] = idx;
        try testing.expect(idx > 0 and idx < 64);
        try testing.expect(!seen[idx]);
        seen[idx] = true;
        try testing.expectEqual(@as(u32, 1), ref_counts[idx].load(.acquire));
    }
    try testing.expectEqual(@as(usize, 27), localMagazineCount());
    try testing.expectEqual(@as(u32, 31), header.free_stack_top);

    // 释放走快速路径回 Magazine：不触碰全局栈顶、ref 维持 1。
    for (allocated) |idx| shmReleaseBuffer(idx);
    try testing.expectEqual(@as(usize, 32), localMagazineCount());
    try testing.expectEqual(@as(u32, 31), header.free_stack_top);

    // P0-6 退出回收接口：Magazine 全部归还全局，引用计数清零。
    try testing.expectEqual(@as(usize, 32), shmDrainLocalMagazine());
    try testing.expectEqual(@as(usize, 0), localMagazineCount());
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);
    for (allocated) |idx| {
        try testing.expectEqual(@as(u32, 0), ref_counts[idx].load(.acquire));
    }

    // 水位门禁：剩余 5 ≤ 15% 预留(9) 时 allow_critical=false 拒绝，true 仍放行。
    header.free_stack_top = 5;
    try testing.expectEqual(@as(?u32, null), shmAllocBufferWithWatermark(false));
    const crit = shmAllocBufferWithWatermark(true) orelse return error.TestUnexpectedResult;
    try testing.expect(crit > 0 and crit < 64);
    shmReleaseBuffer(crit);
    _ = shmDrainLocalMagazine();

    // Buffer 切片视图与越界防护。
    const slice = shmGetBufferSlice(3) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 512), slice.len);
    slice[0] = 0xAB;
    try testing.expectEqual(@as(u8, 0xAB), buffers[3 * 512]);
    try testing.expectEqual(@as(?[]u8, null), shmGetBufferSlice(64));

    // need_wakeup 睡眠计数协议。
    try testing.expect(!appIsSleeping());
    markAppSleeping();
    markAppSleeping();
    try testing.expect(appIsSleeping());
    try testing.expectEqual(@as(u32, 2), header.app_sleeping_count.load(.acquire));
    clearAppSleeping();
    clearAppSleeping();
    try testing.expect(!appIsSleeping());

    // RX 环双检。
    try testing.expect(!rxRingHasPending());
    header.rx_write_index.store(1, .release);
    try testing.expect(rxRingHasPending());

    // Magazine 容量动态配置与边界钳制。
    configureMagazine(2048, 2048);
    try testing.expectEqual(MAX_MAGAZINE_CAPACITY, g_magazine_capacity);
    try testing.expectEqual(MAX_MAGAZINE_CAPACITY, g_magazine_batch_refill);
    configureMagazine(8, 4);
    try testing.expectEqual(@as(usize, 16), g_magazine_capacity);
    try testing.expectEqual(@as(usize, 8), g_magazine_batch_refill);
    configureMagazine(MAGAZINE_CAPACITY, MAGAZINE_BATCH_REFILL);
    try testing.expectEqual(MAGAZINE_CAPACITY, g_magazine_capacity);
    try testing.expectEqual(MAGAZINE_BATCH_REFILL, g_magazine_batch_refill);

    completed = true;
}

test "udp: selective receive preserves full ring peers and ownership across wrap" {
    const old_header = g_pool_header;
    const old_ring = g_udp_rx_ring;
    const old_worker = tl_worker_id;
    const old_buffer_count = g_buffer_count;
    const old_buffer_size = g_buffer_size;
    defer {
        g_pool_header = old_header;
        g_udp_rx_ring = old_ring;
        tl_worker_id = old_worker;
        g_buffer_count = old_buffer_count;
        g_buffer_size = old_buffer_size;
    }
    const header = try std.testing.allocator.create(ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(ShmPoolHeader);
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    g_pool_header = header;
    g_udp_rx_ring = &ring;
    g_buffer_count = 5;
    g_buffer_size = 8;
    tl_worker_id = null;
    const sub = &header.udp_rx_sub_rings[0];
    sub.read_index.store(6, .monotonic);
    sub.write_index.store(10, .monotonic);
    for (0..4) |i| {
        var descriptor = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
        descriptor.dst_port = if (i % 2 == 0) 100 else 200;
        descriptor.slot_id = @intCast(i + 1);
        ring[(6 + i) & 3] = descriptor;
    }
    try std.testing.expect(!try poolUdpRxForPort(300, null));
    try std.testing.expectEqual(@as(u64, 6), sub.read_index.load(.monotonic));
    var descriptor: zabi.shm_pool.ShmUdpDesc = undefined;
    for ([_]u32{ 2, 4 }) |slot| {
        try std.testing.expect(try poolUdpRxForPort(200, &descriptor));
        try std.testing.expectEqual(slot, descriptor.slot_id);
    }
    try std.testing.expect(!try poolUdpRxForPort(200, &descriptor));
    for ([_]u32{ 1, 3 }) |slot| {
        try std.testing.expect(try poolUdpRxForPort(100, &descriptor));
        try std.testing.expectEqual(slot, descriptor.slot_id);
    }
    try std.testing.expectEqual(sub.write_index.load(.monotonic), sub.read_index.load(.monotonic));
    const read = sub.read_index.load(.monotonic);
    header.udp_sub_ring_mask = 7;
    try std.testing.expectError(error.InvalidUdpRingMetadata, poolUdpRxForPort(100, &descriptor));
    header.udp_sub_ring_mask = 3;
    sub.write_index.store(read + 5, .release);
    try std.testing.expectError(error.InvalidUdpRingMetadata, poolUdpRxForPort(100, &descriptor));
    try std.testing.expectEqual(read, sub.read_index.load(.monotonic));
}

test "udp: clear port drains all full shards and releases only matching buffers" {
    const old_header = g_pool_header;
    const old_ring = g_udp_rx_ring;
    const old_free_stack = g_free_stack;
    const old_ref_counts = g_ref_counts;
    const old_buffer_count = g_buffer_count;
    const old_buffer_size = g_buffer_size;
    const old_magazine_capacity = g_magazine_capacity;
    const old_worker = tl_worker_id;
    const old_worker_count = tl_worker_count;
    defer {
        g_pool_header = old_header;
        g_udp_rx_ring = old_ring;
        g_free_stack = old_free_stack;
        g_ref_counts = old_ref_counts;
        g_buffer_count = old_buffer_count;
        g_buffer_size = old_buffer_size;
        g_magazine_capacity = old_magazine_capacity;
        tl_worker_id = old_worker;
        tl_worker_count = old_worker_count;
    }
    _ = shmDrainLocalMagazine();
    const header = try std.testing.allocator.create(ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(ShmPoolHeader);
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    header.buffer_count = 16;

    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    var free_stack: [16]u32 = undefined;
    var ref_counts: [16]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*ref_count| ref_count.* = std.atomic.Value(u32).init(0);
    for (0..7) |i| free_stack[i] = @intCast(i + 9);
    header.free_stack_top = 7;
    g_pool_header = header;
    g_udp_rx_ring = &ring;
    g_free_stack = &free_stack;
    g_ref_counts = &ref_counts;
    g_buffer_count = 16;
    g_buffer_size = 2048;
    g_magazine_capacity = 0;
    tl_worker_id = 1;
    tl_worker_count = 4;

    const shards = [_]usize{ 0, 2 };
    const descriptors = [_][4]u16{ .{ 77, 88, 77, 88 }, .{ 88, 77, 88, 77 } };
    var next_slot: u32 = 1;
    for (shards, 0..) |shard, group| {
        const sub = &header.udp_rx_sub_rings[shard];
        const read: u64 = if (group == 0) 6 else 14;
        sub.read_index.store(read, .monotonic);
        sub.write_index.store(read + 4, .monotonic);
        for (0..4) |i| {
            var desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
            desc.slot_id = next_slot;
            desc.dst_port = descriptors[group][i];
            ring[shard * 4 + ((read + i) & 3)] = desc;
            ref_counts[next_slot].store(1, .release);
            next_slot += 1;
        }
    }

    try std.testing.expectEqual(@as(usize, 4), try poolUdpRxClearPort(77));
    try std.testing.expectEqual(@as(u32, 11), header.free_stack_top);
    for (1..9) |slot| {
        const expected: u32 = if (slot == 1 or slot == 3 or slot == 6 or slot == 8) 0 else 1;
        try std.testing.expectEqual(expected, ref_counts[slot].load(.acquire));
    }
    for (shards) |shard| {
        const sub = &header.udp_rx_sub_rings[shard];
        const read = sub.read_index.load(.acquire);
        try std.testing.expectEqual(@as(u64, 2), sub.write_index.load(.acquire) -% read);
        for (0..2) |i| {
            const desc = ring[shard * 4 + ((read + i) & 3)];
            try std.testing.expectEqual(@as(u16, 88), desc.dst_port);
        }
    }
}

test "udp: clear port reports contention and malformed shared ring metadata" {
    const old_header = g_pool_header;
    const old_ring = g_udp_rx_ring;
    const old_free_stack = g_free_stack;
    const old_ref_counts = g_ref_counts;
    const old_buffer_count = g_buffer_count;
    const old_buffer_size = g_buffer_size;
    const old_magazine_capacity = g_magazine_capacity;
    defer {
        g_pool_header = old_header;
        g_udp_rx_ring = old_ring;
        g_free_stack = old_free_stack;
        g_ref_counts = old_ref_counts;
        g_buffer_count = old_buffer_count;
        g_buffer_size = old_buffer_size;
        g_magazine_capacity = old_magazine_capacity;
    }
    _ = shmDrainLocalMagazine();
    const header = try std.testing.allocator.create(ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(ShmPoolHeader);
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    header.buffer_count = 4;
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    var free_stack: [4]u32 = [_]u32{0} ** 4;
    var ref_counts: [4]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*ref_count| ref_count.* = std.atomic.Value(u32).init(0);
    g_free_stack = &free_stack;
    g_ref_counts = &ref_counts;
    g_buffer_count = 4;
    g_buffer_size = 2048;
    g_magazine_capacity = 0;
    g_pool_header = header;
    g_udp_rx_ring = &ring;

    for ([_]usize{ 0, 3 }) |shard| {
        const sub = &header.udp_rx_sub_rings[shard];
        const read: u64 = if (shard == 0) 0 else 4;
        sub.read_index.store(read, .monotonic);
        sub.write_index.store(read + 1, .monotonic);
        var desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
        desc.slot_id = if (shard == 0) 1 else 2;
        desc.dst_port = 1234;
        ring[shard * 4 + (read & 3)] = desc;
        ref_counts[desc.slot_id].store(1, .release);
    }
    const contended = &header.udp_rx_sub_rings[2];
    contended.drain_lock.store(true, .release);
    try std.testing.expectError(error.UdpRingBusy, poolUdpRxClearPort(1234));
    try std.testing.expectEqual(@as(u64, 1), header.udp_rx_sub_rings[0].read_index.load(.acquire));
    contended.drain_lock.store(false, .release);
    try std.testing.expectEqual(@as(usize, 1), try poolUdpRxClearPort(1234));
    try std.testing.expectEqual(@as(u64, 5), header.udp_rx_sub_rings[3].read_index.load(.acquire));

    g_udp_rx_ring = null;
    try std.testing.expectError(error.NoSharedUdpRing, poolUdpRxClearPort(1234));
    g_udp_rx_ring = &ring;
    g_pool_header = null;
    try std.testing.expectError(error.NoSharedPoolHeader, poolUdpRxClearPort(1234));
    g_pool_header = header;

    header.udp_sub_ring_capacity = 0;
    try std.testing.expectError(error.InvalidUdpRingMetadata, poolUdpRxClearPort(1234));
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 2;
    try std.testing.expectError(error.InvalidUdpRingMetadata, poolUdpRxClearPort(1234));
    header.udp_sub_ring_mask = 3;
    header.udp_rx_sub_rings[1].write_index.store(5, .monotonic);
    try std.testing.expectError(error.InvalidUdpRingMetadata, poolUdpRxClearPort(1234));
}

test "udp: clear port preserves descriptors when their buffers cannot be released" {
    const old_header = g_pool_header;
    const old_ring = g_udp_rx_ring;
    const old_free_stack = g_free_stack;
    const old_ref_counts = g_ref_counts;
    const old_buffer_count = g_buffer_count;
    const old_buffer_size = g_buffer_size;
    const old_magazine_capacity = g_magazine_capacity;
    defer {
        g_pool_header = old_header;
        g_udp_rx_ring = old_ring;
        g_free_stack = old_free_stack;
        g_ref_counts = old_ref_counts;
        g_buffer_count = old_buffer_count;
        g_buffer_size = old_buffer_size;
        g_magazine_capacity = old_magazine_capacity;
    }
    _ = shmDrainLocalMagazine();
    const header = try std.testing.allocator.create(ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(ShmPoolHeader);
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    header.buffer_count = 4;
    var ring: [4 * zabi.shm_pool.MAX_SHM_SHARDS]zabi.shm_pool.ShmUdpDesc = undefined;
    var free_stack: [4]u32 = [_]u32{0} ** 4;
    var ref_counts: [4]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*ref_count| ref_count.* = std.atomic.Value(u32).init(0);
    g_pool_header = header;
    g_udp_rx_ring = &ring;
    g_free_stack = &free_stack;
    g_ref_counts = &ref_counts;
    g_buffer_count = 4;
    g_buffer_size = 2048;
    g_magazine_capacity = 0;

    const sub = &header.udp_rx_sub_rings[0];
    var desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    desc.dst_port = 4321;
    desc.slot_id = 1;
    ring[0] = desc;
    sub.read_index.store(0, .monotonic);
    sub.write_index.store(1, .monotonic);

    g_free_stack = null;
    try std.testing.expectError(error.MissingSharedBufferPool, poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    g_free_stack = &free_stack;
    g_ref_counts = null;
    try std.testing.expectError(error.MissingSharedBufferPool, poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    g_ref_counts = &ref_counts;

    for ([_]u32{ 0, 4 }) |slot| {
        ring[0].slot_id = slot;
        try std.testing.expectError(error.InvalidBufferSlot, poolUdpRxClearPort(4321));
        try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    }
    ring[0].slot_id = 1;
    try std.testing.expectError(error.BufferRefcountZero, poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u16, 4321), ring[0].dst_port);

    // A later invalid descriptor must not undo or duplicate earlier releases.
    ref_counts[1].store(1, .release);
    ring[1] = desc;
    ring[1].slot_id = 2;
    ring[2] = desc;
    ring[2].slot_id = 3;
    ring[2].dst_port = 9999;
    sub.write_index.store(3, .release);
    try std.testing.expectError(error.BufferRefcountZero, poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 1), sub.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), ring[1].slot_id);
    try std.testing.expectEqual(@as(u32, 3), ring[2].slot_id);
    try std.testing.expectEqual(@as(u32, 0), ref_counts[1].load(.acquire));
    ref_counts[2].store(1, .release);
    try std.testing.expectEqual(@as(usize, 1), try poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 2), sub.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u32, 3), ring[2].slot_id);
    try std.testing.expectEqual(@as(u32, 2), header.free_stack_top);
}
