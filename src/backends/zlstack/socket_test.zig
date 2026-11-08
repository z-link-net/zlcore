const std = @import("std");
const socket = @import("socket.zig");
const zabi = @import("zlstack_abi");

const CSocketEvent = extern struct {
    typ: zabi.EventType,
    conn_id: u64,
    listener_id: u64,
    data_ptr: ?*const u8,
    data_len: u64,
};

pub export fn __zlstack_runtime_ready() bool {
    return false;
}

pub export fn zlstack_reap_on(_: u16) CSocketEvent {
    return .{ .typ = .recv_ready, .conn_id = 0, .listener_id = 0, .data_ptr = null, .data_len = 0 };
}

test "socket: bound listener local cache failures compensate the daemon bind" {
    const testing = std.testing;
    const FakeOps = struct {
        fail_allocate: bool = false,
        fail_cache: bool = false,
        allocated: bool = false,
        released: bool = false,
        cached: bool = false,
        rollback_count: usize = 0,
        local: bool = false,

        pub fn allocate(self: *@This()) !*bool {
            if (self.fail_allocate) return error.OutOfMemory;
            self.allocated = true;
            return &self.local;
        }

        pub fn initialize(_: *@This(), local: *bool, _: u64) void {
            local.* = true;
        }

        pub fn cache(self: *@This(), _: *bool) !void {
            if (self.fail_cache) return error.OutOfMemory;
            self.cached = true;
        }

        pub fn release(self: *@This(), local: *bool) void {
            self.released = true;
            local.* = false;
        }

        pub fn rollback(self: *@This(), _: u64) !void {
            self.rollback_count += 1;
        }
    };

    var allocation_failure = FakeOps{ .fail_allocate = true };
    try testing.expectError(error.OutOfMemory, socket.testCacheBoundListener(91, &allocation_failure));
    try testing.expectEqual(@as(usize, 1), allocation_failure.rollback_count);
    try testing.expect(!allocation_failure.allocated);

    var cache_failure = FakeOps{ .fail_cache = true };
    try testing.expectError(error.OutOfMemory, socket.testCacheBoundListener(92, &cache_failure));
    try testing.expectEqual(@as(usize, 1), cache_failure.rollback_count);
    try testing.expect(cache_failure.allocated);
    try testing.expect(cache_failure.released);
    try testing.expect(!cache_failure.local);

    var success = FakeOps{};
    try testing.expectEqual(@as(u64, 93), try socket.testCacheBoundListener(93, &success));
    try testing.expect(success.cached);
    try testing.expectEqual(@as(usize, 0), success.rollback_count);
}

const UdsPair = struct {
    client: i32,
    daemon: i32,

    fn init() !UdsPair {
        var fds: [2]i32 = undefined;
        const rc = std.os.linux.socketpair(
            std.os.linux.AF.UNIX,
            std.os.linux.SOCK.SEQPACKET | std.os.linux.SOCK.NONBLOCK,
            0,
            &fds,
        );
        if (std.os.linux.errno(rc) != .SUCCESS) return error.SocketPairFailed;
        return .{ .client = fds[0], .daemon = fds[1] };
    }

    fn deinit(self: UdsPair) void {
        _ = std.os.linux.close(self.client);
        _ = std.os.linux.close(self.daemon);
    }
};

fn daemonSend(fd: i32, msg_type: zabi.ipc.IpcMsgType, payload: []const u8) !void {
    var record: [zabi.ipc.MAX_IPC_RECORD_BYTES]u8 = undefined;
    const header = zabi.ipc.IpcHeader{ .msg_type = msg_type, .len = @intCast(payload.len) };
    const header_bytes = std.mem.asBytes(&header);
    @memcpy(record[0..header_bytes.len], header_bytes);
    @memcpy(record[header_bytes.len .. header_bytes.len + payload.len], payload);
    const rc = std.os.linux.write(fd, &record, header_bytes.len + payload.len);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SendFailed;
}

test "socket: pumpIpc queues accept_ready before matching response" {
    const pair = try UdsPair.init();
    defer pair.deinit();
    defer socket.testFinishIpcPump();

    const listener_id = zabi.Handle.encode(.listener, 7, 3);
    socket.testPrepareIpcPump(pair.client, .bind_port);
    const async = zabi.ipc.AsyncEvent{ .event_type = .accept_ready, .handle = listener_id };
    const response = zabi.ipc.BindPortResp{ .status = 0, .listener_id = listener_id };
    try daemonSend(pair.daemon, .async_event, std.mem.asBytes(&async));
    try daemonSend(pair.daemon, .bind_port, std.mem.asBytes(&response));

    try socket.testPumpIpc();
    const received = try socket.testTakeResponse(zabi.ipc.BindPortResp);
    try std.testing.expectEqual(listener_id, received.listener_id);
    const event = socket.reapOn(3) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(zabi.EventType.accept_ready, event.typ);
    try std.testing.expectEqual(@as(?u64, listener_id), event.listener_id);
}

test "socket: IPC event matrix routes async accepts around one response exactly once" {
    const pair = try UdsPair.init();
    defer pair.deinit();
    defer socket.testFinishIpcPump();

    const first_listener = zabi.Handle.encode(.listener, 12, 1);
    const second_listener = zabi.Handle.encode(.listener, 13, 4);
    socket.testPrepareIpcPump(pair.client, .bind_port);
    const first = zabi.ipc.AsyncEvent{ .event_type = .accept_ready, .handle = first_listener };
    const response = zabi.ipc.BindPortResp{ .status = 0, .listener_id = first_listener };
    const second = zabi.ipc.AsyncEvent{ .event_type = .accept_ready, .handle = second_listener };
    try daemonSend(pair.daemon, .async_event, std.mem.asBytes(&first));
    try daemonSend(pair.daemon, .bind_port, std.mem.asBytes(&response));
    try daemonSend(pair.daemon, .async_event, std.mem.asBytes(&second));

    try socket.testPumpIpc();
    _ = try socket.testTakeResponse(zabi.ipc.BindPortResp);

    // accept_ready 为全局广播信号，所有 Worker 均能按序收割到全部 listener 的事件
    const ev1_w1 = socket.reapOn(1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(zabi.EventType.accept_ready, ev1_w1.typ);
    try std.testing.expectEqual(@as(?u64, first_listener), ev1_w1.listener_id);

    const ev2_w1 = socket.reapOn(1) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(zabi.EventType.accept_ready, ev2_w1.typ);
    try std.testing.expectEqual(@as(?u64, second_listener), ev2_w1.listener_id);
    try std.testing.expect(socket.reapOn(1) == null);

    const ev1_w4 = socket.reapOn(4) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(zabi.EventType.accept_ready, ev1_w4.typ);
    try std.testing.expectEqual(@as(?u64, first_listener), ev1_w4.listener_id);

    const ev2_w4 = socket.reapOn(4) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(zabi.EventType.accept_ready, ev2_w4.typ);
    try std.testing.expectEqual(@as(?u64, second_listener), ev2_w4.listener_id);
    try std.testing.expect(socket.reapOn(4) == null);
}

test "socket: reapOn consumes SHM-generated local event before direct runtime" {
    const conn_id = zabi.Handle.encode(.conn, 11, 2);
    try socket.testQueueShmEvent(2, .{ .typ = .connected, .conn_id = conn_id });

    const event = socket.reapOn(2) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(zabi.EventType.connected, event.typ);
    try std.testing.expectEqual(@as(?u64, conn_id), event.conn_id);
}

test "socket: IPC event matrix reaps each local control and terminal event exactly once" {
    const conn_id = zabi.Handle.encode(.conn, 14, 6);
    const cases = [_]zabi.EventType{ .connected, .recv_ready, .send_ready, .closed, .reset, .err };
    for (cases) |typ| {
        try socket.testQueueShmEvent(6, .{ .typ = typ, .conn_id = conn_id });
        const event = socket.reapOn(6) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(typ, event.typ);
        try std.testing.expectEqual(@as(?u64, conn_id), event.conn_id);
        try std.testing.expect(socket.reapOn(6) == null);
    }
}
