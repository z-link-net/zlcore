// zlcore/src/backends/zlstack/control_ring.zig
// 基于共享内存的跨进程 SPSC 生命周期控制环读写原语

const std = @import("std");
const zabi = @import("zlstack_abi");
const AppControlShm = zabi.AppControlShm;
const AppAcceptEntry = zabi.AppAcceptEntry;
const AppCloseEntry = zabi.AppCloseEntry;

/// Accept 环批量推入 (Worker Shard 独占单生产者)
pub fn pushAcceptBatch(ctrl: *AppControlShm, entries: []const AppAcceptEntry) usize {
    return ctrl.pushAcceptBatch(entries);
}

/// Accept 环批量弹出 (App 侧独占单消费者)
pub fn popAcceptBatch(ctrl: *AppControlShm, out: []AppAcceptEntry) usize {
    return ctrl.popAcceptBatch(out);
}

/// Close 环批量推入 (App 侧独占单生产者)
pub fn pushCloseBatch(ctrl: *AppControlShm, entries: []const AppCloseEntry) usize {
    return ctrl.pushCloseBatch(entries);
}

/// Close 环批量弹出 (Worker Shard 独占单消费者)
pub fn popCloseBatch(ctrl: *AppControlShm, out: []AppCloseEntry) usize {
    return ctrl.popCloseBatch(out);
}

// ----------------------------------------------------------------------------
// 单元测试
// ----------------------------------------------------------------------------
test "control_ring: control_ring push and pop batch operations" {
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

test "control_ring: control_ring close batch operations" {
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
