// zlcore/src/backends/zlstack/control_ring.zig
// 基于共享内存的跨进程 SPSC 生命周期控制环读写原语

const std = @import("std");
const zabi = @import("zlstack_abi");
const AppControlShm = zabi.AppControlShm;
const AppAcceptEntry = zabi.AppAcceptEntry;
const AppCloseEntry = zabi.AppCloseEntry;

/// Accept 环批量推入 (Worker Shard 独占单生产者)
pub fn pushAcceptBatch(ctrl: *AppControlShm, entries: []const AppAcceptEntry) usize {
    if (entries.len == 0) return 0;
    const cap = AppControlShm.RING_CAPACITY;
    const mask = AppControlShm.RING_MASK;

    const w = ctrl.accept_write_index.load(.monotonic);
    const r = ctrl.accept_read_index.load(.acquire);
    const used = w -% r;
    if (used >= cap) {
        _ = ctrl.accept_drop_count.fetchAdd(entries.len, .monotonic);
        return 0;
    }

    const available = cap - used;
    const to_push: usize = @min(entries.len, available);

    var i: usize = 0;
    while (i < to_push) : (i += 1) {
        ctrl.accept_entries[(w + i) & mask] = entries[i];
    }

    ctrl.accept_write_index.store(w + to_push, .release);

    if (to_push < entries.len) {
        _ = ctrl.accept_drop_count.fetchAdd(entries.len - to_push, .monotonic);
    }
    return to_push;
}

/// Accept 环批量弹出 (App 侧独占单消费者)
pub fn popAcceptBatch(ctrl: *AppControlShm, out: []AppAcceptEntry) usize {
    if (out.len == 0) return 0;
    const mask = AppControlShm.RING_MASK;

    const r = ctrl.accept_read_index.load(.monotonic);
    const w = ctrl.accept_write_index.load(.acquire);
    if (r == w) return 0;

    const available = w -% r;
    const to_pop: usize = @min(out.len, available);

    var i: usize = 0;
    while (i < to_pop) : (i += 1) {
        out[i] = ctrl.accept_entries[(r + i) & mask];
    }

    ctrl.accept_read_index.store(r + to_pop, .release);
    return to_pop;
}

/// Close 环批量推入 (App 侧独占单生产者)
pub fn pushCloseBatch(ctrl: *AppControlShm, entries: []const AppCloseEntry) usize {
    if (entries.len == 0) return 0;
    const cap = AppControlShm.RING_CAPACITY;
    const mask = AppControlShm.RING_MASK;

    const w = ctrl.close_write_index.load(.monotonic);
    const r = ctrl.close_read_index.load(.acquire);
    const used = w -% r;
    if (used >= cap) {
        _ = ctrl.close_drop_count.fetchAdd(entries.len, .monotonic);
        return 0;
    }

    const available = cap - used;
    const to_push: usize = @min(entries.len, available);

    var i: usize = 0;
    while (i < to_push) : (i += 1) {
        ctrl.close_entries[(w + i) & mask] = entries[i];
    }

    ctrl.close_write_index.store(w + to_push, .release);

    if (to_push < entries.len) {
        _ = ctrl.close_drop_count.fetchAdd(entries.len - to_push, .monotonic);
    }
    return to_push;
}

/// Close 环批量弹出 (Worker Shard 独占单消费者)
pub fn popCloseBatch(ctrl: *AppControlShm, out: []AppCloseEntry) usize {
    if (out.len == 0) return 0;
    const mask = AppControlShm.RING_MASK;

    const r = ctrl.close_read_index.load(.monotonic);
    const w = ctrl.close_write_index.load(.acquire);
    if (r == w) return 0;

    const available = w -% r;
    const to_pop: usize = @min(out.len, available);

    var i: usize = 0;
    while (i < to_pop) : (i += 1) {
        out[i] = ctrl.close_entries[(r + i) & mask];
    }

    ctrl.close_read_index.store(r + to_pop, .release);
    return to_pop;
}

// ----------------------------------------------------------------------------
// 单元测试
// ----------------------------------------------------------------------------
test "control_ring push and pop batch operations" {
    var ctrl: AppControlShm = undefined;
    ctrl.init();

    var entries: [3]AppAcceptEntry = undefined;
    for (&entries, 0..) |*e, idx| {
        e.conn_id = idx + 100;
        e.listener_id = 8080;
        e.shard_id = 1;
        e.queue_id = 0;
    }

    const pushed = pushAcceptBatch(&ctrl, entries[0..3]);
    try std.testing.expectEqual(@as(usize, 3), pushed);
    try std.testing.expectEqual(@as(u64, 3), ctrl.accept_write_index.load(.monotonic));

    var out: [4]AppAcceptEntry = undefined;
    const popped = popAcceptBatch(&ctrl, out[0..]);
    try std.testing.expectEqual(@as(usize, 3), popped);
    try std.testing.expectEqual(@as(u64, 100), out[0].conn_id);
    try std.testing.expectEqual(@as(u64, 101), out[1].conn_id);
    try std.testing.expectEqual(@as(u64, 102), out[2].conn_id);

    // 再次 pop 应为空
    try std.testing.expectEqual(@as(usize, 0), popAcceptBatch(&ctrl, out[0..]));
}

test "control_ring close batch operations" {
    var ctrl: AppControlShm = undefined;
    ctrl.init();

    var close_entries: [2]AppCloseEntry = undefined;
    close_entries[0] = .{ .conn_id = 200, .shard_id = 0, .flags = AppCloseEntry.FLAG_FIN };
    close_entries[1] = .{ .conn_id = 201, .shard_id = 0, .flags = AppCloseEntry.FLAG_RST };

    const pushed = pushCloseBatch(&ctrl, close_entries[0..]);
    try std.testing.expectEqual(@as(usize, 2), pushed);

    var out: [2]AppCloseEntry = undefined;
    const popped = popCloseBatch(&ctrl, out[0..]);
    try std.testing.expectEqual(@as(usize, 2), popped);
    try std.testing.expectEqual(@as(u64, 200), out[0].conn_id);
    try std.testing.expectEqual(@as(u16, AppCloseEntry.FLAG_FIN), out[0].flags);
    try std.testing.expectEqual(@as(u64, 201), out[1].conn_id);
    try std.testing.expectEqual(@as(u16, AppCloseEntry.FLAG_RST), out[1].flags);
}
