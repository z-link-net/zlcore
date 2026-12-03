//! UMEM Chunk Lending helpers for zero-copy TX (app side).
const std = @import("std");
const zabi = @import("zlstack_abi");
const shm = @import("shm.zig");

pub const LendToken = zabi.shm_pool.LendToken;

pub var g_lend_hit_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);
pub var g_lend_spill_count: std.atomic.Value(u64) = std.atomic.Value(u64).init(0);

pub fn lendAcquireTokenForQueue(queue_id: u32) ?LendToken {
    const header = shm.default_context.pool_header orelse return null;
    return zabi.shm_pool.lendAcquireTokenFromQueue(header, shm.default_context.lend_stack, queue_id);
}

pub fn lendAcquireToken() ?LendToken {
    return lendAcquireTokenForQueue(0);
}

pub fn lendAcquireChunkForQueue(queue_id: u32) ?u64 {
    const header = shm.default_context.pool_header orelse return null;
    return zabi.shm_pool.lendAcquireFromQueue(header, shm.default_context.lend_stack, queue_id);
}

pub fn lendAcquireChunk() ?u64 {
    return lendAcquireChunkForQueue(0);
}

pub fn lendGetSlice(queue_id: u32, chunk_idx: u64, payload_len: usize) ?[]u8 {
    const header = shm.default_context.pool_header orelse return null;
    if (queue_id >= header.lend_queue_count or queue_id >= shm.MAX_AF_XDP_QUEUES) return null;
    const umem = shm.default_context.umem_maps[queue_id] orelse return null;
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

pub fn lendPayloadCapacity(chunk_size: usize, headroom: usize) ?usize {
    if (chunk_size <= headroom) return null;
    return chunk_size - headroom;
}

pub fn lendPushTxWithGen(conn_id: u64, chunk_idx: u64, offset: u32, len: u32, generation: u32) bool {
    if (chunk_idx > std.math.maxInt(u32) or generation == 0 or generation > zabi.shm_pool.NODE_GEN_MASK) return false;
    return shm.txPush(.{
        .conn_id = conn_id,
        .buf_index = @intCast(chunk_idx),
        .offset = offset,
        .len = len,
        .flags = zabi.ipc.ShmDescriptor.packLendFlags(generation),
    });
}

pub fn lendPushTx(conn_id: u64, chunk_idx: u64, offset: u32, len: u32) bool {
    const token = zabi.shm_pool.LendToken.unpack(chunk_idx);
    return lendPushTxWithGen(conn_id, token.chunk_idx, offset, len, token.generation);
}

pub fn lendReturnChunkForQueueWithGen(queue_id: u32, chunk_idx: u64, generation: u32) bool {
    const header = shm.default_context.pool_header orelse return false;
    return zabi.shm_pool.lendReturnToQueueWithGen(header, shm.default_context.lend_stack, queue_id, chunk_idx, generation);
}

pub fn lendReturnChunkForQueue(queue_id: u32, chunk_idx: u64) void {
    const header = shm.default_context.pool_header orelse return;
    zabi.shm_pool.lendReturnToQueue(header, shm.default_context.lend_stack, queue_id, chunk_idx);
}

pub fn lendTxMode() zabi.shm_pool.LendTxMode {
    const header = shm.default_context.pool_header orelse return .copy;
    const raw = header.lend_tx_mode.load(.acquire);
    return if (raw == @intFromEnum(zabi.shm_pool.LendTxMode.zero_copy))
        .zero_copy
    else
        .copy;
}

pub fn lendReturnChunk(chunk_idx: u64) void {
    lendReturnChunkForQueue(0, chunk_idx);
}

test "shm_lend: lendPayloadCapacity rejects headroom underflow" {
    try std.testing.expectEqual(@as(?usize, null), lendPayloadCapacity(256, 256));
    try std.testing.expectEqual(@as(?usize, null), lendPayloadCapacity(128, 256));
    try std.testing.expectEqual(@as(?usize, 3840), lendPayloadCapacity(4096, 256));
}

test "shm_lend: lend slice rejects invalid queue and out of range mappings" {
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.lend_queue_count = 1;
    header.lend_queues[0].chunk_base = 1;
    header.lend_queues[0].chunk_count = 1;
    header.umem_chunk_size = 4096;
    header.umem_size = 8192;
    var backing: [8192]u8 = @splat(0);
    const old_header = shm.default_context.pool_header;
    const old_maps = shm.default_context.umem_maps;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.umem_maps = old_maps;
    }
    shm.default_context.pool_header = header;
    shm.default_context.umem_maps = [_]?[*]u8{null} ** shm.MAX_AF_XDP_QUEUES;
    shm.default_context.umem_maps[0] = &backing;
    try std.testing.expect(lendGetSlice(0, 1, 16) != null);
    try std.testing.expect(lendGetSlice(1, 1, 16) == null);
    try std.testing.expect(lendGetSlice(0, 2, 16) == null);
    header.umem_size = 4096;
    try std.testing.expect(lendGetSlice(0, 1, 16) == null);
    header.lend_queues[0].chunk_base = std.math.maxInt(u64);
    try std.testing.expect(lendGetSlice(0, std.math.maxInt(u64), 16) == null);
}

test "shm_lend: lend aliases share queue ownership and return advances tag" {
    const header = try std.testing.allocator.create(shm.ShmPoolHeader);
    defer std.testing.allocator.destroy(header);
    header.lend_queue_count = 1;
    const geom = &header.lend_queues[0];
    geom.chunk_base = 100;
    geom.chunk_count = 2;
    geom.free_count = .init(2);
    geom.free_head = .init(zabi.shm_pool.packHead(7, 100));
    var stack = [_]u64{ 101, zabi.shm_pool.INVALID_CHUNK_U32 };
    const old_header = shm.default_context.pool_header;
    const old_stack = shm.default_context.lend_stack;
    defer {
        shm.default_context.pool_header = old_header;
        shm.default_context.lend_stack = old_stack;
    }
    shm.default_context.pool_header = header;
    shm.default_context.lend_stack = &stack;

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
