// abi_layout_test.zig — zlcore ↔ zlstack daemon 共享内存/IPC 的 extern struct
// 布局 witness（P1-3 门禁）。这些类型经 SHM/UDS 跨进程按字节共享，没有版本协商：
// zlstack-abi 里任何字段增删、换序、换宽都会变成静默数据损坏。本文件用显式
// 数值冻结 size/offset，布局一变测试即红，强制两仓同步评审（字段改名同样红：
// @offsetOf 在 comptime 校验字段存在性）。数值基线采集于 2026-10-27。
const std = @import("std");
const testing = std.testing;
const zabi = @import("zlstack_abi");

test "abi_layout: AppAcceptEntry layout frozen (AppControlShm accept ring)" {
    try testing.expectEqual(@as(usize, 128), @sizeOf(zabi.AppAcceptEntry));
    try testing.expectEqual(@as(usize, 8), @alignOf(zabi.AppAcceptEntry));
    try testing.expectEqual(@as(usize, 0), @offsetOf(zabi.AppAcceptEntry, "conn_id"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(zabi.AppAcceptEntry, "listener_id"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(zabi.AppAcceptEntry, "local_addr"));
    try testing.expectEqual(@as(usize, 48), @offsetOf(zabi.AppAcceptEntry, "remote_addr"));
    try testing.expectEqual(@as(usize, 80), @offsetOf(zabi.AppAcceptEntry, "rx_ring_offset"));
    try testing.expectEqual(@as(usize, 88), @offsetOf(zabi.AppAcceptEntry, "tx_ring_offset"));
    try testing.expectEqual(@as(usize, 96), @offsetOf(zabi.AppAcceptEntry, "shard_id"));
    try testing.expectEqual(@as(usize, 98), @offsetOf(zabi.AppAcceptEntry, "queue_id"));
}

test "cross-process entry sizes frozen: AppCloseEntry / ShmDescriptor / AsyncEvent / Event / SocketAddr" {
    try testing.expectEqual(@as(usize, 32), @sizeOf(zabi.AppCloseEntry));
    try testing.expectEqual(@as(usize, 24), @sizeOf(zabi.ipc.ShmDescriptor));
    try testing.expectEqual(@as(usize, 8), @offsetOf(zabi.ipc.ShmDescriptor, "buf_index"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(zabi.ipc.ShmDescriptor, "len"));
    try testing.expectEqual(@as(usize, 16), @sizeOf(zabi.ipc.AsyncEvent));
    try testing.expectEqual(@as(usize, 64), @sizeOf(zabi.Event));
    try testing.expectEqual(@as(usize, 32), @sizeOf(zabi.SocketAddr));
}

// 注：shm_pool.zig 的类型（ShmPoolHeader/ShmCloseSlot/ShmSlot 等）已由
// zlstack-abi/src/shm_layout_test.zig 冻结 size/offset/layout_hash；本文件
// 继续覆盖 control/ipc/event/addr 的跨仓 witness。
