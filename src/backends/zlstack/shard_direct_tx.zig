//! Shard-Direct copy TX 发布（P3 D3.2）。
//!
//! App worker 在已协商的独立 region 中按 per-(worker, shard) SPSC lane 发布
//! copy TX 提交，daemon 的 AppShard 直接消费；不再写入旧 App SHM TX ring。

const std = @import("std");
const zabi = @import("zlstack_abi");
const shm = @import("shm.zig");
const sd = zabi.shard_direct_shm;

pub const Route = struct {
    worker: u16,
    shard: u16,
    lane_index: usize,
};

pub fn isAttached(shm_ctx: *const shm.ShmContext) bool {
    return shm_ctx.shard_direct_region != null and shm_ctx.shard_direct_layout != null;
}

/// 每线程采样计数：仅 1/64 的提交写入单调时钟，控制 D3.7 排队年龄采样开销。
threadlocal var tx_timestamp_tick: u32 = 0;

fn monotonicNowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub fn laneIndex(layout: sd.Layout, worker: u16, shard: u16) usize {
    return (@as(usize, worker) * @as(usize, layout.shard_count) + @as(usize, shard)) * 2 +
        @intFromEnum(sd.LaneKind.app_tx_submit);
}

/// 解析当前线程（worker）与连接所属 AppShard 对应的 TX lane。
/// 未知 worker/连接路由返回 null，调用方必须拒绝而不是回退旧 ring。
pub fn routeFor(shm_ctx: *const shm.ShmContext, conn_shard: u16) ?Route {
    const layout = shm_ctx.shard_direct_layout orelse return null;
    const worker: u16 = shm.tl_worker_id orelse 0;
    if (worker >= layout.worker_count) return null;
    if (conn_shard >= layout.shard_count) return null;
    return .{
        .worker = worker,
        .shard = conn_shard,
        .lane_index = laneIndex(layout, worker, conn_shard),
    };
}

fn pushSubmit(
    shm_ctx: *const shm.ShmContext,
    route: Route,
    conn_id: u64,
    buf_index: u32,
    offset: u32,
    len: u32,
    flags: u16,
    generation: u32,
    kind: sd.SubmitKind,
) bool {
    const layout = shm_ctx.shard_direct_layout orelse return false;
    const region = shm_ctx.shard_direct_region orelse return false;
    if (route.lane_index >= layout.lane_count) return false;
    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    const capacity: u64 = lane.capacity;
    if (capacity == 0) return false;
    const w = lane.write_index.load(.monotonic);
    const r = lane.read_index.load(.acquire);
    if (w -% r >= capacity) return false;
    const slot = sd.slotDescPtr(region, layout, route.lane_index, w);
    slot.* = .{
        .conn_id = conn_id,
        .submit_seq = @truncate(w),
        .generation = generation,
        .buf_index = buf_index,
        .buf_offset = offset,
        .len = len,
        .worker_index = route.worker,
        .shard_index = route.shard,
        .flags = flags,
        .kind = @intFromEnum(kind),
    };
    tx_timestamp_tick +%= 1;
    if ((tx_timestamp_tick & 63) == 0) slot.setEnqueueNs(monotonicNowNs());
    // release 发布描述符与 write_index；消费者 acquire 读取 write_index。
    lane.write_index.store(w + 1, .release);
    return true;
}

/// 向 lane 发布一条 copy TX 提交；lane 满返回 false（调用方归还 buffer 并
/// 返回 WouldBlock）。单生产者 SPSC：仅由拥有该 worker 身份的线程调用。
pub fn pushCopy(
    shm_ctx: *const shm.ShmContext,
    route: Route,
    conn_id: u64,
    buf_index: u32,
    offset: u32,
    len: u32,
    flags: u16,
) bool {
    return pushSubmit(shm_ctx, route, conn_id, buf_index, offset, len, flags, 0, .copy_tx);
}

/// D4.2: 向 lane 发布 lent TX 提交（UMEM chunk 序号 + 借出代次）。
/// generation 存入描述符 `generation` 字段，flags 只保留 FLAG_LENT 低 16 位。
pub fn pushLent(
    shm_ctx: *const shm.ShmContext,
    route: Route,
    conn_id: u64,
    chunk_idx: u32,
    offset: u32,
    len: u32,
    generation: u32,
) bool {
    if (generation == 0 or generation > 0x00FF_FFFF) return false;
    return pushSubmit(
        shm_ctx,
        route,
        conn_id,
        chunk_idx,
        offset,
        len,
        @intCast(zabi.ipc.ShmDescriptor.FLAG_LENT),
        generation,
        .lent_tx,
    );
}

fn initTestRegion(region: []u8, layout: sd.Layout, generation: u64) void {
    const header: *sd.ShardDirectRegionHeader = @ptrCast(@alignCast(region.ptr));
    sd.initHeader(header, 1, generation, layout);
    for (0..layout.lane_count) |lane_index| {
        const lane = sd.laneControlPtr(region, layout, lane_index);
        lane.* = .{
            .capacity = layout.ring_capacity,
            .mask = layout.ring_mask,
            .epoch = generation,
        };
    }
}

test "shard_direct_tx: pushCopy publishes copy descriptor with release ordering" {
    const layout = try sd.computeLayout(2, 2, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 9);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 1;

    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const route = routeFor(&ctx, 1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, 1), route.worker);
    try std.testing.expectEqual(@as(u16, 1), route.shard);
    try std.testing.expectEqual(@as(usize, (1 * 2 + 1) * 2), route.lane_index);

    tx_timestamp_tick = 63;
    try std.testing.expect(pushCopy(&ctx, route, 0x1234, 7, 3, 11, 0));
    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    try std.testing.expectEqual(@as(u64, 0), lane.read_index.load(.acquire));
    try std.testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    const desc = sd.slotDescPtr(region, layout, route.lane_index, 0);
    try std.testing.expectEqual(@as(u64, 0x1234), desc.conn_id);
    try std.testing.expectEqual(@as(u32, 7), desc.buf_index);
    try std.testing.expectEqual(@as(u32, 3), desc.buf_offset);
    try std.testing.expectEqual(@as(u32, 11), desc.len);
    try std.testing.expectEqual(@as(u16, 1), desc.worker_index);
    try std.testing.expectEqual(@as(u16, 1), desc.shard_index);
    try std.testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.copy_tx)), desc.kind);
    try std.testing.expect(desc.enqueueNs() != 0);
}

test "shard_direct_tx: full lane backpressures and wraps after consumer release" {
    const layout = try sd.computeLayout(1, 1, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 5);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 0;

    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const route = routeFor(&ctx, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(pushCopy(&ctx, route, 1, 1, 0, 1, 0));
    try std.testing.expect(pushCopy(&ctx, route, 2, 2, 0, 1, 0));
    try std.testing.expect(!pushCopy(&ctx, route, 3, 3, 0, 1, 0));

    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    lane.read_index.store(1, .release);
    try std.testing.expect(pushCopy(&ctx, route, 4, 4, 0, 1, 0));
    const wrapped = sd.slotDescPtr(region, layout, route.lane_index, 2);
    try std.testing.expectEqual(@as(u64, 4), wrapped.conn_id);
}

test "shard_direct_tx: unknown worker or shard route is rejected" {
    const layout = try sd.computeLayout(1, 2, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 1);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    shm.tl_worker_id = 1;
    try std.testing.expect(routeFor(&ctx, 0) == null);
    shm.tl_worker_id = 0;
    try std.testing.expect(routeFor(&ctx, 0) != null);
    try std.testing.expect(routeFor(&ctx, 2) == null);
}
test "shard_direct_tx: pushLent publishes lent descriptor carrying generation" {
    const layout = try sd.computeLayout(1, 1, 2);
    const region = try std.testing.allocator.alignedAlloc(u8, std.mem.Alignment.fromByteUnits(4096), layout.total_size);
    defer std.testing.allocator.free(region);
    initTestRegion(region, layout, 3);

    const old_worker = shm.tl_worker_id;
    defer shm.tl_worker_id = old_worker;
    shm.tl_worker_id = 0;

    var ctx = shm.ShmContext{
        .shard_direct_region = region,
        .shard_direct_layout = layout,
    };
    const route = routeFor(&ctx, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expect(!pushLent(&ctx, route, 9, 4096, 0, 32, 0));
    try std.testing.expect(pushLent(&ctx, route, 9, 4096, 0, 32, 7));
    const lane = sd.laneControlPtr(region, layout, route.lane_index);
    try std.testing.expectEqual(@as(u64, 1), lane.write_index.load(.acquire));
    const desc = sd.slotDescPtr(region, layout, route.lane_index, 0);
    try std.testing.expectEqual(@as(u8, @intFromEnum(sd.SubmitKind.lent_tx)), desc.kind);
    try std.testing.expectEqual(@as(u32, 4096), desc.buf_index);
    try std.testing.expectEqual(@as(u32, 7), desc.generation);
    try std.testing.expectEqual(@as(u16, @intCast(zabi.ipc.ShmDescriptor.FLAG_LENT)), desc.flags);
    try std.testing.expectEqual(@as(u64, 9), desc.conn_id);
}
