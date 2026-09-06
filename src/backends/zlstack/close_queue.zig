const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const ipc = @import("ipc.zig");
const stats = @import("stats.zig");
const pending_rx = @import("pending_rx.zig");

const CloseConnReq = zabi.ipc.CloseConnReq;

var pending_closes_mutex = Mutex{};
var pending_closes = std.ArrayList(u64).empty;

pub fn flushPendingCloses() void {
    pending_rx.cleanupPendingRx();
    pending_closes_mutex.lock();
    defer pending_closes_mutex.unlock();
    if (pending_closes.items.len == 0) return;

    var i: usize = 0;
    const conn_count = if (ipc.ipc_connection_count > 0) ipc.ipc_connection_count else 1;
    var blocked_count: usize = 0;
    while (i < pending_closes.items.len) {
        // P0-PERF 2026-08-21: 一条 UDS fd 打满不应阻塞其它 fd 上的 close。
        // 只有所有 fd 都 WouldBlock 才让整个队列暂停，否则其余 close 照发，
        // 避免 close_conn 永不到 daemon 导致 est_live 无限累积。
        const conn_idx = i % conn_count;
        const target_fd = if (ipc.ipc_connections[conn_idx].uds_fd >= 0) ipc.ipc_connections[conn_idx].uds_fd else ipc.uds_fd;
        const req = CloseConnReq{ .conn_id = pending_closes.items[i] };
        if (ipc.sendIpcRecord(target_fd, .close_conn, std.mem.asBytes(&req))) {
            i += 1;
            _ = stats.g_ipc_close_calls.fetchAdd(1, .monotonic);
        } else |err| {
            if (err == error.WouldBlock) {
                blocked_count += 1;
                if (blocked_count >= conn_count) {
                    break; // every UDS fd is full; nothing more we can do this pass
                }
                i += 1; // skip this conn; try the next fd later in the loop
            } else {
                i += 1; // permanent error: drop this conn's close request
            }
        }
    }
    if (i > 0) {
        const remaining = pending_closes.items.len - i;
        if (remaining > 0) {
            std.mem.copyForwards(u64, pending_closes.items[0..remaining], pending_closes.items[i..pending_closes.items.len]);
        }
        pending_closes.items.len = remaining;
    }
}

pub fn enqueuePendingClose(conn_id: u64) void {
    pending_closes_mutex.lock();
    pending_closes.append(std.heap.c_allocator, conn_id) catch {};
    pending_closes_mutex.unlock();
}
