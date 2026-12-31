//! 从 shm.zig 拆分出的共享内存单测套件。

const std = @import("std");
const zabi = @import("zlstack_abi");
const shm = @import("shm.zig");

// ============================================================================
// P1-3 盲区确定性单测：合成池上的 Magazine 对账 / 水位门禁 / need_wakeup 协议
// ============================================================================

test "P1-3: shm magazine alloc release drain accounting with synthetic pool" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const saved_header = shm.default_context.pool_header;
    const saved_rx_sub_rings = shm.default_context.rx_sub_rings;
    const saved_udp_sub_rings = shm.default_context.udp_rx_sub_rings;
    const saved_shard_count = shm.default_context.shard_count;
    const saved_free_stack = shm.default_context.free_stack;
    const saved_ref_counts = shm.default_context.ref_counts;
    const saved_buffers = shm.default_context.buffers;
    const saved_buffer_size = shm.default_context.buffer_size;
    const saved_buffer_count = shm.default_context.buffer_count;

    const header = try allocator.create(shm.ShmPoolHeader);
    const free_stack = try allocator.alloc(u32, 64);
    const ref_counts = try allocator.alloc(std.atomic.Value(u32), 64);
    const buffers = try allocator.alloc(u8, 64 * 512);
    var completed = false;
    defer {
        if (!completed) _ = shm.shmDrainLocalMagazine();
        shm.default_context.pool_header = saved_header;
        shm.default_context.rx_sub_rings = saved_rx_sub_rings;
        shm.default_context.udp_rx_sub_rings = saved_udp_sub_rings;
        shm.default_context.shard_count = saved_shard_count;
        shm.default_context.free_stack = saved_free_stack;
        shm.default_context.ref_counts = saved_ref_counts;
        shm.default_context.buffers = saved_buffers;
        shm.default_context.buffer_size = saved_buffer_size;
        shm.default_context.buffer_count = saved_buffer_count;
        allocator.destroy(header);
        allocator.free(free_stack);
        allocator.free(ref_counts);
        allocator.free(buffers);
    }

    header.* = std.mem.zeroes(shm.ShmPoolHeader);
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

    shm.default_context.pool_header = header;
    shm.default_context.rx_sub_rings = null;
    shm.default_context.udp_rx_sub_rings = null;
    shm.default_context.shard_count = 0;
    shm.default_context.free_stack = free_stack.ptr;
    shm.default_context.ref_counts = ref_counts.ptr;
    shm.default_context.buffers = buffers.ptr;
    shm.default_context.buffer_size = 512;
    shm.default_context.buffer_count = 64;

    // 规范化线程 Magazine（干净测试线程应为空；非空也先清回本 fixture 池）。
    _ = shm.shmDrainLocalMagazine();
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());

    // 批量预充：首次分配一次性从全局栈取 shm.MAGAZINE_BATCH_REFILL=32 进 Magazine。
    var allocated: [5]u32 = undefined;
    var seen = [_]bool{false} ** 64;
    for (0..5) |k| {
        const idx = shm.shmAllocBuffer() orelse return error.TestUnexpectedResult;
        allocated[k] = idx;
        try testing.expect(idx > 0 and idx < 64);
        try testing.expect(!seen[idx]);
        seen[idx] = true;
        try testing.expectEqual(@as(u32, 1), ref_counts[idx].load(.acquire));
    }
    try testing.expectEqual(@as(usize, 27), shm.localMagazineCount());
    try testing.expectEqual(@as(u32, 31), header.free_stack_top);

    // 释放走快速路径回 Magazine：不触碰全局栈顶、ref 维持 1。
    for (allocated) |idx| shm.shmReleaseBuffer(idx);
    try testing.expectEqual(@as(usize, 32), shm.localMagazineCount());
    try testing.expectEqual(@as(u32, 31), header.free_stack_top);

    // P0-6 退出回收接口：Magazine 全部归还全局，引用计数清零。
    try testing.expectEqual(@as(usize, 32), shm.shmDrainLocalMagazine());
    try testing.expectEqual(@as(usize, 0), shm.localMagazineCount());
    try testing.expectEqual(@as(u32, 63), header.free_stack_top);
    for (allocated) |idx| {
        try testing.expectEqual(@as(u32, 0), ref_counts[idx].load(.acquire));
    }

    // 水位门禁：剩余 5 ≤ 15% 预留(9) 时 allow_critical=false 拒绝，true 仍放行。
    header.free_stack_top = 5;
    try testing.expectEqual(@as(?u32, null), shm.shmAllocBufferWithWatermark(false));
    const crit = shm.shmAllocBufferWithWatermark(true) orelse return error.TestUnexpectedResult;
    try testing.expect(crit > 0 and crit < 64);
    shm.shmReleaseBuffer(crit);
    _ = shm.shmDrainLocalMagazine();

    // Buffer 切片视图与越界防护。
    const slice = shm.shmGetBufferSlice(3) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 512), slice.len);
    slice[0] = 0xAB;
    try testing.expectEqual(@as(u8, 0xAB), buffers[3 * 512]);
    try testing.expectEqual(@as(?[]u8, null), shm.shmGetBufferSlice(64));

    // need_wakeup 睡眠槽协议（v7）：per-worker/global 独立槽位，legacy flags/count 不动。
    const flags_before = header.flags.load(.seq_cst);
    const count_before = header.app_sleeping_count.load(.seq_cst);
    try testing.expect(!shm.appIsSleeping());
    shm.markAppSleeping();
    shm.markAppSleeping();
    try testing.expect(shm.appIsSleeping());
    try testing.expectEqual(@as(u32, 1), header.app_sleep_slots[zabi.shm_pool.SHM_SLEEP_GLOBAL_SLOT].sleeping.load(.seq_cst));
    try testing.expectEqual(flags_before, header.flags.load(.seq_cst));
    try testing.expectEqual(count_before, header.app_sleeping_count.load(.seq_cst));
    shm.clearAppSleeping();
    shm.clearAppSleeping();
    try testing.expect(!shm.appIsSleeping());
    try testing.expectEqual(@as(u32, 0), header.app_sleep_slots[zabi.shm_pool.SHM_SLEEP_GLOBAL_SLOT].sleeping.load(.seq_cst));

    // Per-worker 槽位互不干扰，legacy 位掩码/计数保持未触碰。
    const slot_0 = zabi.shm_pool.appSleepSlot(header, 0);
    const slot_1 = zabi.shm_pool.appSleepSlot(header, 1);
    try testing.expect(slot_0 != slot_1);
    shm.markAppSleepingFor(1);
    try testing.expectEqual(@as(u32, 0), slot_0.sleeping.load(.seq_cst));
    try testing.expectEqual(@as(u32, 1), slot_1.sleeping.load(.seq_cst));
    try testing.expect(shm.appIsSleeping());
    try testing.expect((header.flags.load(.seq_cst) & zabi.shm_pool.ShmWakeFlags.APP_WORKER_SLEEPING_MASK) == 0);
    try testing.expectEqual(@as(u32, 0), header.app_sleeping_count.load(.acquire));
    shm.clearAppSleepingFor(1);
    try testing.expectEqual(@as(u32, 0), slot_1.sleeping.load(.seq_cst));
    try testing.expect(!shm.appIsSleeping());
    // 越界 worker_id 回退到全局兼容槽。
    const oob_worker: u16 = @intCast(zabi.shm_pool.MAX_SLEEP_WORK_SLOTS);
    shm.markAppSleepingFor(oob_worker);
    try testing.expectEqual(@as(u32, 1), header.app_sleep_slots[zabi.shm_pool.SHM_SLEEP_GLOBAL_SLOT].sleeping.load(.seq_cst));
    shm.clearAppSleepingFor(oob_worker);
    try testing.expect(!shm.appIsSleeping());

    // RX 环双检。
    try testing.expect(!shm.rxRingHasPending());
    header.rx_write_index.store(1, .release);
    try testing.expect(shm.rxRingHasPending());

    // Magazine 容量动态配置与边界钳制。
    shm.configureMagazine(2048, 2048);
    try testing.expectEqual(shm.MAX_MAGAZINE_CAPACITY, shm.g_magazine_capacity);
    try testing.expectEqual(shm.MAX_MAGAZINE_CAPACITY, shm.g_magazine_batch_refill);
    shm.configureMagazine(8, 4);
    try testing.expectEqual(@as(usize, 16), shm.g_magazine_capacity);
    try testing.expectEqual(@as(usize, 8), shm.g_magazine_batch_refill);
    shm.configureMagazine(shm.MAGAZINE_CAPACITY, shm.MAGAZINE_BATCH_REFILL);
    try testing.expectEqual(shm.MAGAZINE_CAPACITY, shm.g_magazine_capacity);
    try testing.expectEqual(shm.MAGAZINE_BATCH_REFILL, shm.g_magazine_batch_refill);

    completed = true;
}

test "udp: selective receive preserves full ring peers and ownership across wrap" {
    const old_header = shm.default_context.pool_header;
    const old_ring = shm.default_context.udp_rx_ring;
    const old_udp_sub_rings = shm.default_context.udp_rx_sub_rings;
    const old_shard_count = shm.default_context.shard_count;
    const old_worker = shm.tl_worker_id;
    const old_buffer_count = shm.default_context.buffer_count;
    const old_buffer_size = shm.default_context.buffer_size;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.udp_rx_ring = old_ring;
        shm.default_context.udp_rx_sub_rings = old_udp_sub_rings;
        shm.default_context.shard_count = old_shard_count;
        shm.tl_worker_id = old_worker;
        shm.default_context.buffer_count = old_buffer_count;
        shm.default_context.buffer_size = old_buffer_size;
    }
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.shard_count = 4;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    var subrings = std.mem.zeroes([4]zabi.shm_pool.ShmUdpSubRing);
    var ring: [4 * 4]zabi.shm_pool.ShmUdpDesc = undefined;
    shm.default_context.pool_header = header;
    shm.default_context.udp_rx_ring = &ring;
    shm.default_context.udp_rx_sub_rings = &subrings;
    shm.default_context.shard_count = 4;
    shm.default_context.buffer_count = 5;
    shm.default_context.buffer_size = 8;
    shm.tl_worker_id = null;
    const sub = &subrings[0];
    sub.read_index.store(6, .monotonic);
    sub.write_index.store(10, .monotonic);
    for (0..4) |i| {
        var descriptor = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
        descriptor.dst_port = if (i % 2 == 0) 100 else 200;
        descriptor.slot_id = @intCast(i + 1);
        ring[(6 + i) & 3] = descriptor;
    }
    try std.testing.expect(!try shm.poolUdpRxForPort(300, null));
    try std.testing.expectEqual(@as(u64, 6), sub.read_index.load(.monotonic));
    var descriptor: zabi.shm_pool.ShmUdpDesc = undefined;
    for ([_]u32{ 2, 4 }) |slot| {
        try std.testing.expect(try shm.poolUdpRxForPort(200, &descriptor));
        try std.testing.expectEqual(slot, descriptor.slot_id);
    }
    try std.testing.expect(!try shm.poolUdpRxForPort(200, &descriptor));
    for ([_]u32{ 1, 3 }) |slot| {
        try std.testing.expect(try shm.poolUdpRxForPort(100, &descriptor));
        try std.testing.expectEqual(slot, descriptor.slot_id);
    }
    try std.testing.expectEqual(sub.write_index.load(.monotonic), sub.read_index.load(.monotonic));
    const read = sub.read_index.load(.monotonic);
    header.udp_sub_ring_mask = 7;
    try std.testing.expectError(error.InvalidUdpRingMetadata, shm.poolUdpRxForPort(100, &descriptor));
    header.udp_sub_ring_mask = 3;
    sub.write_index.store(read + 5, .release);
    try std.testing.expectError(error.InvalidUdpRingMetadata, shm.poolUdpRxForPort(100, &descriptor));
    try std.testing.expectEqual(read, sub.read_index.load(.monotonic));
}

test "udp: clear port drains all full shards and releases only matching buffers" {
    const old_header = shm.default_context.pool_header;
    const old_ring = shm.default_context.udp_rx_ring;
    const old_udp_sub_rings = shm.default_context.udp_rx_sub_rings;
    const old_shard_count = shm.default_context.shard_count;
    const old_free_stack = shm.default_context.free_stack;
    const old_ref_counts = shm.default_context.ref_counts;
    const old_buffer_count = shm.default_context.buffer_count;
    const old_buffer_size = shm.default_context.buffer_size;
    const old_magazine_capacity = shm.g_magazine_capacity;
    const old_worker = shm.tl_worker_id;
    const old_worker_count = shm.tl_worker_count;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.udp_rx_ring = old_ring;
        shm.default_context.udp_rx_sub_rings = old_udp_sub_rings;
        shm.default_context.shard_count = old_shard_count;
        shm.default_context.free_stack = old_free_stack;
        shm.default_context.ref_counts = old_ref_counts;
        shm.default_context.buffer_count = old_buffer_count;
        shm.default_context.buffer_size = old_buffer_size;
        shm.g_magazine_capacity = old_magazine_capacity;
        shm.tl_worker_id = old_worker;
        shm.tl_worker_count = old_worker_count;
    }
    _ = shm.shmDrainLocalMagazine();
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.shard_count = 4;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    header.buffer_count = 16;

    var subrings = std.mem.zeroes([4]zabi.shm_pool.ShmUdpSubRing);
    var ring: [4 * 4]zabi.shm_pool.ShmUdpDesc = undefined;
    var free_stack: [16]u32 = undefined;
    var ref_counts: [16]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*ref_count| ref_count.* = std.atomic.Value(u32).init(0);
    for (0..7) |i| free_stack[i] = @intCast(i + 9);
    header.free_stack_top = 7;
    shm.default_context.pool_header = header;
    shm.default_context.udp_rx_ring = &ring;
    shm.default_context.udp_rx_sub_rings = &subrings;
    shm.default_context.shard_count = 4;
    shm.default_context.free_stack = &free_stack;
    shm.default_context.ref_counts = &ref_counts;
    shm.default_context.buffer_count = 16;
    shm.default_context.buffer_size = 2048;
    shm.g_magazine_capacity = 0;
    shm.tl_worker_id = 1;
    shm.tl_worker_count = 4;

    const shards = [_]usize{ 0, 2 };
    const descriptors = [_][4]u16{ .{ 77, 88, 77, 88 }, .{ 88, 77, 88, 77 } };
    var next_slot: u32 = 1;
    for (shards, 0..) |shard, group| {
        const sub = &subrings[shard];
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

    try std.testing.expectEqual(@as(usize, 4), try shm.poolUdpRxClearPort(77));
    try std.testing.expectEqual(@as(u32, 11), header.free_stack_top);
    for (1..9) |slot| {
        const expected: u32 = if (slot == 1 or slot == 3 or slot == 6 or slot == 8) 0 else 1;
        try std.testing.expectEqual(expected, ref_counts[slot].load(.acquire));
    }
    for (shards) |shard| {
        const sub = &subrings[shard];
        const read = sub.read_index.load(.acquire);
        try std.testing.expectEqual(@as(u64, 2), sub.write_index.load(.acquire) -% read);
        for (0..2) |i| {
            const desc = ring[shard * 4 + ((read + i) & 3)];
            try std.testing.expectEqual(@as(u16, 88), desc.dst_port);
        }
    }
}

test "udp: clear port reports contention and malformed shared ring metadata" {
    const old_header = shm.default_context.pool_header;
    const old_ring = shm.default_context.udp_rx_ring;
    const old_udp_sub_rings = shm.default_context.udp_rx_sub_rings;
    const old_shard_count = shm.default_context.shard_count;
    const old_free_stack = shm.default_context.free_stack;
    const old_ref_counts = shm.default_context.ref_counts;
    const old_buffer_count = shm.default_context.buffer_count;
    const old_buffer_size = shm.default_context.buffer_size;
    const old_magazine_capacity = shm.g_magazine_capacity;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.udp_rx_ring = old_ring;
        shm.default_context.udp_rx_sub_rings = old_udp_sub_rings;
        shm.default_context.shard_count = old_shard_count;
        shm.default_context.free_stack = old_free_stack;
        shm.default_context.ref_counts = old_ref_counts;
        shm.default_context.buffer_count = old_buffer_count;
        shm.default_context.buffer_size = old_buffer_size;
        shm.g_magazine_capacity = old_magazine_capacity;
    }
    _ = shm.shmDrainLocalMagazine();
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.shard_count = 4;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    header.buffer_count = 4;
    var subrings = std.mem.zeroes([4]zabi.shm_pool.ShmUdpSubRing);
    var ring: [4 * 4]zabi.shm_pool.ShmUdpDesc = undefined;
    var free_stack: [4]u32 = [_]u32{0} ** 4;
    var ref_counts: [4]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*ref_count| ref_count.* = std.atomic.Value(u32).init(0);
    shm.default_context.free_stack = &free_stack;
    shm.default_context.ref_counts = &ref_counts;
    shm.default_context.buffer_count = 4;
    shm.default_context.buffer_size = 2048;
    shm.g_magazine_capacity = 0;
    shm.default_context.pool_header = header;
    shm.default_context.udp_rx_ring = &ring;
    shm.default_context.udp_rx_sub_rings = &subrings;
    shm.default_context.shard_count = 4;

    for ([_]usize{ 0, 3 }) |shard| {
        const sub = &subrings[shard];
        const read: u64 = if (shard == 0) 0 else 4;
        sub.read_index.store(read, .monotonic);
        sub.write_index.store(read + 1, .monotonic);
        var desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
        desc.slot_id = if (shard == 0) 1 else 2;
        desc.dst_port = 1234;
        ring[shard * 4 + (read & 3)] = desc;
        ref_counts[desc.slot_id].store(1, .release);
    }
    const contended = &subrings[2];
    contended.drain_lock.store(true, .release);
    try std.testing.expectError(error.UdpRingBusy, shm.poolUdpRxClearPort(1234));
    try std.testing.expectEqual(@as(u64, 1), subrings[0].read_index.load(.acquire));
    contended.drain_lock.store(false, .release);
    try std.testing.expectEqual(@as(usize, 1), try shm.poolUdpRxClearPort(1234));
    try std.testing.expectEqual(@as(u64, 5), subrings[3].read_index.load(.acquire));

    shm.default_context.udp_rx_ring = null;
    try std.testing.expectError(error.NoSharedUdpRing, shm.poolUdpRxClearPort(1234));
    shm.default_context.udp_rx_ring = &ring;
    shm.default_context.pool_header = null;
    try std.testing.expectError(error.NoSharedPoolHeader, shm.poolUdpRxClearPort(1234));
    shm.default_context.pool_header = header;

    header.udp_sub_ring_capacity = 0;
    try std.testing.expectError(error.InvalidUdpRingMetadata, shm.poolUdpRxClearPort(1234));
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 2;
    try std.testing.expectError(error.InvalidUdpRingMetadata, shm.poolUdpRxClearPort(1234));
    header.udp_sub_ring_mask = 3;
    subrings[1].write_index.store(5, .monotonic);
    try std.testing.expectError(error.InvalidUdpRingMetadata, shm.poolUdpRxClearPort(1234));
}

test "udp: clear port preserves descriptors when their buffers cannot be released" {
    const old_header = shm.default_context.pool_header;
    const old_ring = shm.default_context.udp_rx_ring;
    const old_udp_sub_rings = shm.default_context.udp_rx_sub_rings;
    const old_shard_count = shm.default_context.shard_count;
    const old_free_stack = shm.default_context.free_stack;
    const old_ref_counts = shm.default_context.ref_counts;
    const old_buffer_count = shm.default_context.buffer_count;
    const old_buffer_size = shm.default_context.buffer_size;
    const old_magazine_capacity = shm.g_magazine_capacity;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.udp_rx_ring = old_ring;
        shm.default_context.udp_rx_sub_rings = old_udp_sub_rings;
        shm.default_context.shard_count = old_shard_count;
        shm.default_context.free_stack = old_free_stack;
        shm.default_context.ref_counts = old_ref_counts;
        shm.default_context.buffer_count = old_buffer_count;
        shm.default_context.buffer_size = old_buffer_size;
        shm.g_magazine_capacity = old_magazine_capacity;
    }
    _ = shm.shmDrainLocalMagazine();
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.* = std.mem.zeroes(shm.ShmPoolHeader);
    header.shard_count = 4;
    header.udp_sub_ring_capacity = 4;
    header.udp_sub_ring_mask = 3;
    header.buffer_count = 4;
    var subrings = std.mem.zeroes([4]zabi.shm_pool.ShmUdpSubRing);
    var ring: [4 * 4]zabi.shm_pool.ShmUdpDesc = undefined;
    var free_stack: [4]u32 = [_]u32{0} ** 4;
    var ref_counts: [4]std.atomic.Value(u32) = undefined;
    for (&ref_counts) |*ref_count| ref_count.* = std.atomic.Value(u32).init(0);
    shm.default_context.pool_header = header;
    shm.default_context.udp_rx_ring = &ring;
    shm.default_context.udp_rx_sub_rings = &subrings;
    shm.default_context.shard_count = 4;
    shm.default_context.free_stack = &free_stack;
    shm.default_context.ref_counts = &ref_counts;
    shm.default_context.buffer_count = 4;
    shm.default_context.buffer_size = 2048;
    shm.g_magazine_capacity = 0;

    const sub = &subrings[0];
    var desc = std.mem.zeroes(zabi.shm_pool.ShmUdpDesc);
    desc.dst_port = 4321;
    desc.slot_id = 1;
    ring[0] = desc;
    sub.read_index.store(0, .monotonic);
    sub.write_index.store(1, .monotonic);

    shm.default_context.free_stack = null;
    try std.testing.expectError(error.MissingSharedBufferPool, shm.poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    shm.default_context.free_stack = &free_stack;
    shm.default_context.ref_counts = null;
    try std.testing.expectError(error.MissingSharedBufferPool, shm.poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    shm.default_context.ref_counts = &ref_counts;

    for ([_]u32{ 0, 4 }) |slot| {
        ring[0].slot_id = slot;
        try std.testing.expectError(error.InvalidBufferSlot, shm.poolUdpRxClearPort(4321));
        try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    }
    ring[0].slot_id = 1;
    try std.testing.expectError(error.BufferRefcountZero, shm.poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 0), sub.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u16, 4321), ring[0].dst_port);

    // 后续无效描述符不得撤销或重复先前的释放。
    ref_counts[1].store(1, .release);
    ring[1] = desc;
    ring[1].slot_id = 2;
    ring[2] = desc;
    ring[2].slot_id = 3;
    ring[2].dst_port = 9999;
    sub.write_index.store(3, .release);
    try std.testing.expectError(error.BufferRefcountZero, shm.poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 1), sub.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u32, 2), ring[1].slot_id);
    try std.testing.expectEqual(@as(u32, 3), ring[2].slot_id);
    try std.testing.expectEqual(@as(u32, 0), ref_counts[1].load(.acquire));
    ref_counts[2].store(1, .release);
    try std.testing.expectEqual(@as(usize, 1), try shm.poolUdpRxClearPort(4321));
    try std.testing.expectEqual(@as(u64, 2), sub.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u32, 3), ring[2].slot_id);
    try std.testing.expectEqual(@as(u32, 2), header.free_stack_top);
}

test "shm: independent shm.ShmContext instances operate without mutating shm.default_context" {
    var hdr_a = std.mem.zeroes(shm.ShmPoolHeader);
    hdr_a.ring_capacity = 2;
    hdr_a.ring_mask = 1;
    var ring_a = [_]shm.ShmSlot{ .{ .sequence = .init(0), .desc = undefined }, .{ .sequence = .init(1), .desc = undefined } };
    var buf_a = [_]u8{0} ** 16;

    var ctx_a = shm.ShmContext{
        .pool_header = &hdr_a,
        .tx_ring = &ring_a,
        .buffers = &buf_a,
        .buffer_size = 8,
        .buffer_count = 2,
    };
    var ctx_b = shm.ShmContext{};

    try std.testing.expect(ctx_a.getBufferSlice(1) != null);
    try std.testing.expect(ctx_b.getBufferSlice(1) == null);
    try std.testing.expect(ctx_a.txPush(.{ .conn_id = 42, .buf_index = 1, .offset = 0, .len = 4, .flags = 0 }));
    try std.testing.expect(!ctx_b.txPush(.{ .conn_id = 42, .buf_index = 1, .offset = 0, .len = 4, .flags = 0 }));
    try std.testing.expectEqual(@as(u64, 1), hdr_a.tx_write_index.load(.acquire));
}

test "shm: magazine owner isolates buffer reuse across contexts" {
    const testing = std.testing;
    var header_a = std.mem.zeroes(shm.ShmPoolHeader);
    var header_b = std.mem.zeroes(shm.ShmPoolHeader);
    header_a.buffer_count = 17;
    header_b.buffer_count = 17;

    var free_a: [16]u32 = undefined;
    var free_b: [16]u32 = undefined;
    var refs_a: [17]std.atomic.Value(u32) = undefined;
    var refs_b: [17]std.atomic.Value(u32) = undefined;
    for (0..8) |i| {
        free_a[i] = @intCast(i + 1);
        free_b[i] = @intCast(i + 9);
    }
    for (&refs_a) |*rc| rc.* = std.atomic.Value(u32).init(0);
    for (&refs_b) |*rc| rc.* = std.atomic.Value(u32).init(0);
    header_a.free_stack_top = 8;
    header_b.free_stack_top = 8;

    var a = shm.ShmContext{ .pool_header = &header_a, .free_stack = &free_a, .ref_counts = &refs_a };
    var b = shm.ShmContext{ .pool_header = &header_b, .free_stack = &free_b, .ref_counts = &refs_b };
    defer {
        _ = a.drainLocalMagazine();
        a.deinit(false);
        _ = b.drainLocalMagazine();
        b.deinit(false);
    }

    const from_a = a.allocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expect(from_a >= 1 and from_a <= 8);
    a.releaseBuffer(from_a);

    const from_b = b.allocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expect(from_b >= 9 and from_b <= 16);
    b.releaseBuffer(from_b);

    const from_a_again = a.allocBuffer() orelse return error.TestUnexpectedResult;
    try testing.expect(from_a_again >= 1 and from_a_again <= 8);
}

test "shm: ShmContext.deinit releases local mappings, resets state, and is idempotent" {
    const memory = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    var hdr = std.mem.zeroes(shm.ShmPoolHeader);
    var ctx = shm.ShmContext{
        .pool_header = &hdr,
        .registered_pool_memory = memory,
    };

    ctx.deinit(true);

    try std.testing.expect(ctx.pool_header == null);
    try std.testing.expect(ctx.registered_pool_memory == null);
    try std.testing.expect(!ctx.hasUmemMapped());

    ctx.deinit(true);
}

test "shm: abandonForkMappings drops pointers without unmapping inherited memory" {
    const memory = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    var ctx = shm.ShmContext{
        .registered_pool_memory = memory,
        .umem_memory = @splat(null),
    };

    ctx.abandonForkMappings();

    try std.testing.expect(ctx.registered_pool_memory == null);
    try std.testing.expect(!ctx.hasUmemMapped());
    // abandonForkMappings 不得 unmap：调用方仍拥有该映射。
    std.posix.munmap(memory);
}
