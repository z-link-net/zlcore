const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const event_queue = @import("event_queue.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const EventType = zabi.EventType;

var pending_rx_mutex = Mutex{};
const PendingRxQueue = struct {
    descs: std.ArrayList(ShmDescriptor),
    created_at_ms: i64,
};
var pending_rx = std.AutoHashMap(u64, PendingRxQueue).init(std.heap.c_allocator);
var last_pending_rx_cleanup_ms = std.atomic.Value(i64).init(0);
pub var g_pending_rx_count = std.atomic.Value(usize).init(0);

pub fn appendPendingRx(conn_id: u64, desc: ShmDescriptor) void {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();

    var now_ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &now_ts);
    const now_ms: i64 = @as(i64, @intCast(now_ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(now_ts.nsec)), 1_000_000);

    const gop = pending_rx.getOrPut(conn_id) catch {
        std.log.warn("ZLCORE appendPendingRx: getOrPut failed conn_id={}", .{conn_id});
        if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
        return;
    };
    if (!gop.found_existing) {
        gop.value_ptr.* = PendingRxQueue{
            .descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch {
                std.log.warn("ZLCORE appendPendingRx: init list failed conn_id={}", .{conn_id});
                if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
                _ = pending_rx.remove(conn_id);
                return;
            },
            .created_at_ms = now_ms,
        };
        _ = g_pending_rx_count.fetchAdd(1, .release);
    }
    gop.value_ptr.descs.append(std.heap.c_allocator, desc) catch {
        std.log.warn("ZLCORE appendPendingRx: append failed conn_id={}", .{conn_id});
        if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
    };
}

pub fn hasPendingRx(conn_id: u64) bool {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();
    return pending_rx.contains(conn_id);
}

pub fn replayPendingRxForConn(conn_id: u64) void {
    pending_rx_mutex.lock();
    const entry = pending_rx.fetchRemove(conn_id) orelse {
        pending_rx_mutex.unlock();
        return;
    };
    _ = g_pending_rx_count.fetchSub(1, .release);
    pending_rx_mutex.unlock();

    var val = entry.value;
    defer val.descs.deinit(std.heap.c_allocator);

    const c = conn.getConn(conn_id) orelse {
        for (val.descs.items) |desc| {
            if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
        }
        return;
    };

    c.mutex.lock();

    c.rx_descs.ensureTotalCapacity(std.heap.c_allocator, c.rx_descs.items.len + val.descs.items.len) catch {
        c.mutex.unlock();
        for (val.descs.items) |desc| {
            if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
        }
        return;
    };

    var has_data = false;
    var close_evt: ?EventType = null;
    for (val.descs.items) |desc| {
        c.rx_descs.appendAssumeCapacity(desc);
        if (desc.len > 0) {
            has_data = true;
        } else {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                close_evt = .closed;
                c.state = .closing;
            } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                close_evt = .reset;
                c.state = .closed;
            } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                close_evt = .err;
                c.state = .closed;
            }
        }
    }
    const shard_idx = c.owner_worker_id;
    c.mutex.unlock();

    if (has_data) {
        event_queue.enqueueLocalEvent(shard_idx, .{
            .typ = .recv_ready,
            .conn_id = conn_id,
            .listener_id = null,
            .data = null,
            .data_len = 0,
        }) catch {};
    }
    if (close_evt) |evt| {
        event_queue.enqueueLocalEvent(shard_idx, .{
            .typ = evt,
            .conn_id = conn_id,
            .listener_id = null,
            .data = null,
            .data_len = 0,
        }) catch {};
    }
}

pub fn cleanupPendingRx() void {
    if (g_pending_rx_count.load(.acquire) == 0) return;

    var now_ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &now_ts);
    const now_ms: i64 = @as(i64, @intCast(now_ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(now_ts.nsec)), 1_000_000);

    // Only cleanup once per second to avoid lock contention
    const last_ms = last_pending_rx_cleanup_ms.load(.acquire);
    if (now_ms - last_ms < 1000) return;

    pending_rx_mutex.lock();
    last_pending_rx_cleanup_ms.store(now_ms, .release);
    var it = pending_rx.iterator();
    var to_remove = std.ArrayList(u64).empty;
    defer to_remove.deinit(std.heap.c_allocator);

    while (it.next()) |entry| {
        if (now_ms - entry.value_ptr.created_at_ms > 1000) {
            to_remove.append(std.heap.c_allocator, entry.key_ptr.*) catch continue;
        }
    }

    for (to_remove.items) |conn_id| {
        if (pending_rx.fetchRemove(conn_id)) |entry| {
            var val = entry.value;
            for (val.descs.items) |desc| {
                if (desc.len > 0) shm.shmReleaseBuffer(desc.buf_index);
            }
            val.descs.deinit(std.heap.c_allocator);
            _ = g_pending_rx_count.fetchSub(1, .release);
        }
    }
    pending_rx_mutex.unlock();
}
