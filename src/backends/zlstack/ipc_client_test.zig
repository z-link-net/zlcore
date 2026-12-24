//! 从 ipc_client.zig 拆分出的 IPC 客户端单测套件。

const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const stats = @import("stats.zig");
const runtime = @import("runtime.zig");
const conn = @import("conn.zig");
const ipc_client = @import("ipc_client.zig");
const context = @import("context.zig");
const worker_epoll = @import("worker_epoll.zig");
const close_queue = @import("close_queue.zig");
const pending_rx = @import("pending_rx.zig");
const udp = @import("udp.zig");

test "context: destroying one aggregate leaves another intact" {
    const testing = std.testing;
    var shm_a: shm.ShmContext = .{};
    var ipc_a: ipc.IpcContext = .{};
    var rt_a: runtime.RuntimeContext = .{};
    var wk_a: worker_epoll.WorkerContext = .{};
    var conn_a: conn.ConnTableContext = .{};
    var cq_a: close_queue.CloseQueueContext = .{};
    var pr_a: pending_rx.PendingRxContext = .{};
    var header_a = std.mem.zeroes(shm.ShmPoolHeader);
    shm_a.pool_header = &header_a;
    worker_epoll.initTestWorkersIn(&wk_a);

    var shm_b: shm.ShmContext = .{};
    var ipc_b: ipc.IpcContext = .{};
    var rt_b = runtime.RuntimeContext{ .worker_count = 7 };
    var wk_b: worker_epoll.WorkerContext = .{};
    var conn_b: conn.ConnTableContext = .{};
    var cq_b: close_queue.CloseQueueContext = .{};
    var pr_b: pending_rx.PendingRxContext = .{};
    var header_b = std.mem.zeroes(shm.ShmPoolHeader);
    shm_b.pool_header = &header_b;
    worker_epoll.initTestWorkersIn(&wk_b);

    var ctx_a = context.ZlstackContext{ .shm_ctx = &shm_a, .ipc_ctx = &ipc_a, .runtime_ctx = &rt_a, .worker_ctx = &wk_a, .conn_ctx = &conn_a, .close_queue_ctx = &cq_a, .pending_rx_ctx = &pr_a };
    var ctx_b = context.ZlstackContext{ .shm_ctx = &shm_b, .ipc_ctx = &ipc_b, .runtime_ctx = &rt_b, .worker_ctx = &wk_b, .conn_ctx = &conn_b, .close_queue_ctx = &cq_b, .pending_rx_ctx = &pr_b };

    const udp_a = try std.heap.c_allocator.create(udp.UdpTableContext);
    defer std.heap.c_allocator.destroy(udp_a);
    udp_a.* = .{};

    ipc_client.destroyQuiescedRuntimeInWithUdp(&ctx_a, udp_a, true);

    try testing.expectEqual(@as(u8, 0), @intFromEnum(@as(runtime.InitState, @enumFromInt(rt_a.init_state.load(.acquire)))));
    try testing.expect(shm_a.pool_header == null);
    try testing.expectEqual(@as(i32, -1), ipc_a.uds_fd);

    try testing.expect(ctx_b.shm_ctx.pool_header == &header_b);
    try testing.expectEqual(@as(usize, 7), ctx_b.runtime_ctx.worker_count);
    try testing.expectEqual(@as(i32, -1), ctx_b.ipc_ctx.uds_fd);

    var udp_b: udp.UdpTableContext = .{};
    ipc_client.destroyQuiescedRuntimeInWithUdp(&ctx_b, &udp_b, false);
}

test "ipc_client: in-flight slot is isolated per IpcContext" {
    var a: ipc.IpcContext = .{};
    var b: ipc.IpcContext = .{};
    defer {
        a.deinit();
        b.deinit();
    }
    var pa = ipc_client.PendingCommand{ .expected_type = .get_dns_config };
    var pb = ipc_client.PendingCommand{ .expected_type = .get_dns_config };

    try std.testing.expect(ipc_client.claimInFlightIn(&a, &pa));
    try std.testing.expect(ipc_client.claimInFlightIn(&b, &pb));
    try std.testing.expect(ipc_client.peekInFlightIn(&a).? == &pa);
    try std.testing.expect(ipc_client.peekInFlightIn(&b).? == &pb);
    try std.testing.expect(!ipc_client.claimInFlightIn(&a, &pb));

    ipc_client.releaseInFlightIn(&a);
    try std.testing.expect(ipc_client.peekInFlightIn(&a) == null);
    try std.testing.expect(ipc_client.peekInFlightIn(&b).? == &pb);
    ipc_client.releaseInFlightIn(&b);
}

test "ipc_client: in-flight command slot enforces single-owner acquisition" {
    ipc_client.releaseInFlight();
    var pending = ipc_client.PendingCommand{ .expected_type = .close_conn };
    try std.testing.expect(ipc_client.peekInFlight() == null);
    try std.testing.expect(ipc_client.claimInFlight(&pending));
    try std.testing.expect(ipc_client.peekInFlight().? == &pending);

    // 第二个占用者必须失败：修复前 "判空 → 赋值" 会让它静默覆盖栈帧指针。
    var other = ipc_client.PendingCommand{ .expected_type = .close_conn };
    try std.testing.expect(!ipc_client.claimInFlight(&other));

    ipc_client.releaseInFlight();
    try std.testing.expect(ipc_client.peekInFlight() == null);
    try std.testing.expect(ipc_client.claimInFlight(&other));
    ipc_client.releaseInFlight();
}

test "ipc_client: graceful close and daemon loss retain distinct terminal states" {
    const saved_state = runtime.default_runtime.init_state.load(.acquire);
    const saved_count = stats.g_ipc_session_lost.load(.monotonic);
    defer {
        runtime.default_runtime.init_state.store(saved_state, .release);
        stats.g_ipc_session_lost.store(saved_count, .monotonic);
    }

    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    ipc_client.closeIpcConnectionGracefully();
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.closed), runtime.default_runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count, stats.g_ipc_session_lost.load(.monotonic));
    try std.testing.expectError(error.IpcSessionClosed, ipc_client.initRuntime());

    // 由自身 fd 关闭导致的延迟 EOF 不得重新标记关闭原因。
    try std.testing.expect(!ipc_client.markIpcClosed(.lost));
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.closed), runtime.default_runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count, stats.g_ipc_session_lost.load(.monotonic));

    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    try std.testing.expect(ipc_client.markIpcClosed(.lost));
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.session_lost), runtime.default_runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count + 1, stats.g_ipc_session_lost.load(.monotonic));
    try std.testing.expectError(error.IpcSessionLost, ipc_client.initRuntime());

    // 检测到失败后的关闭不得抹除该失败。
    ipc_client.closeIpcConnectionGracefully();
    try std.testing.expectEqual(@intFromEnum(runtime.InitState.session_lost), runtime.default_runtime.init_state.load(.acquire));
    try std.testing.expectEqual(saved_count + 1, stats.g_ipc_session_lost.load(.monotonic));
}

test "ipc_client: repeated graceful close does not close a reused fd" {
    const saved_state = runtime.default_runtime.init_state.load(.acquire);
    const saved_connection = ipc.default_ipc.ipc_connections[0];
    const saved_count = ipc.default_ipc.ipc_connection_count;
    const saved_uds = ipc.default_ipc.uds_fd;
    const saved_epoll = ipc.default_ipc.backend_epoll_fd;
    const saved_queue = ipc.default_ipc.queue_eventfd;
    const saved_connected = ipc.default_ipc.ipc_connected;
    defer {
        runtime.default_runtime.init_state.store(saved_state, .release);
        ipc.default_ipc.ipc_connections[0] = saved_connection;
        ipc.default_ipc.ipc_connection_count = saved_count;
        ipc.default_ipc.uds_fd = saved_uds;
        ipc.default_ipc.backend_epoll_fd = saved_epoll;
        ipc.default_ipc.queue_eventfd = saved_queue;
        ipc.default_ipc.ipc_connected = saved_connected;
    }

    const first_raw = std.os.linux.eventfd(0, 0);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(first_raw));
    const first_fd: i32 = @intCast(first_raw);
    ipc.default_ipc.ipc_connections[0] = .{ .uds_fd = first_fd, .ipc_connected = true };
    ipc.default_ipc.ipc_connection_count = 1;
    ipc.default_ipc.uds_fd = first_fd;
    ipc.default_ipc.ipc_connected = true;
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    ipc_client.closeIpcConnectionGracefully();

    const reused_raw = std.os.linux.eventfd(0, 0);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(reused_raw));
    const reused_fd: i32 = @intCast(reused_raw);
    defer _ = std.os.linux.close(reused_fd);
    try std.testing.expectEqual(first_fd, reused_fd);
    ipc_client.closeIpcConnectionGracefully();
    var one: u64 = 1;
    try std.testing.expectEqual(@as(usize, 8), std.os.linux.write(reused_fd, std.mem.asBytes(&one).ptr, 8));
}

// ============================================================================
// P1-4 盲区确定性单测（2026-10-27 第二轮评估）
// ============================================================================

test "ipc_client: ipc_client.acceptBatch SHM fast path installs connections and compacts the returned prefix" {
    const testing = std.testing;
    const id_a: u64 = 94101;
    const id_b: u64 = 94102;

    const saved_count = ipc.default_ipc.ipc_connection_count;
    const saved_uds = ipc.default_ipc.uds_fd;
    const saved_ctrl = shm.default_context.control_shm;
    ipc.default_ipc.ipc_connection_count = 1;
    ipc.default_ipc.uds_fd = 0; // 入口校验要求已连接；SHM 快路径不触碰 fd（fd 0 非 socket，误走 UDS 必报硬错）。
    shm.default_context.control_shm = null;
    defer {
        ipc.default_ipc.ipc_connection_count = saved_count;
        ipc.default_ipc.uds_fd = saved_uds;
        shm.default_context.control_shm = saved_ctrl;
    }

    var ctrl: zabi.AppControlShm = undefined;
    ctrl.init();
    shm.default_context.control_shm = &ctrl;

    var entries: [2]zabi.AppAcceptEntry = .{
        std.mem.zeroes(zabi.AppAcceptEntry),
        std.mem.zeroes(zabi.AppAcceptEntry),
    };
    entries[0].conn_id = id_a;
    entries[0].queue_id = 3;
    entries[1].conn_id = id_b;
    entries[1].queue_id = 4;
    try testing.expectEqual(@as(usize, 2), ctrl.pushAcceptBatch(&entries));

    var out: [4]u64 = undefined;
    const n = try ipc_client.acceptBatch(0, 4, &out);
    // 压实语义：返回值只计安装成功的连接，两条都成功 → 2 且顺序保持。
    try testing.expectEqual(@as(usize, 2), n);
    try testing.expectEqual(id_a, out[0]);
    try testing.expectEqual(id_b, out[1]);

    const ca = conn.getConn(id_a) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(id_a, ca.conn_id);
    try testing.expect(ca.ipc_owned);
    try testing.expectEqual(@as(u8, 3), ca.queue_id);
    const cb = conn.getConnCached(id_b) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 4), cb.queue_id);

    // 环已排空：不得返回幽灵计数。无 control shm 时只能落到 UDS 命令路径。
    // UDS 路径，而 fd 0 非 socket → 必须硬失败而非假成功。
    shm.default_context.control_shm = null;
    if (ipc_client.acceptBatch(0, 4, &out)) |_| {
        return error.TestUnexpectedResult; // 关键断言在成功分支：空环绝不允许成功返回计数。
    } else |_| {
        // 失败形态不限（fd 0 非 socket / NotConnected），只要求「不可能成功」。
    }

    if (conn.removeConnCached(id_a)) |c| conn.releaseConn(c);
    if (conn.removeConnCached(id_b)) |c| conn.releaseConn(c);
}

// 普通 tmpfs 文件即可覆盖客户端真实 open/statx/mmap，不依赖 hugepage。
// O_EXCL 先占名，绝不截断或清理其他测试/进程的文件。
fn testRegisteredPool(tag: []const u8, version: u32) !zabi.shm_pool.ShmPool {
    var path_buf: [128:0]u8 = undefined;
    const path = try std.fmt.bufPrintZ(&path_buf, "/dev/shm/zlcore-ipc-{d}-{s}-v{d}", .{ std.os.linux.getpid(), tag, version });
    const raw = std.os.linux.open(path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600);
    if (std.os.linux.errno(raw) != .SUCCESS) return error.TestPoolCreateFailed;
    defer _ = std.os.linux.close(@intCast(raw));
    errdefer _ = std.os.linux.unlink(path);
    return zabi.shm_pool.ShmPool.createOrOpenWithControlCapacity(path, 8, 64, 8, if (version == 1) 32768 else 65536, version, true);
}

fn testRegisterResponse(pool: *const zabi.shm_pool.ShmPool) ipc_client.RegisterAppResp {
    const base = @intFromPtr(pool.header);
    var resp = ipc_client.RegisterAppResp{
        .status = 0,
        .hugepage_path = @splat(0),
        .pool_size = pool.header.pool_size,
        .rx_ring_offset = @intFromPtr(pool.rx_ring.ptr) - base,
        .tx_ring_offset = @intFromPtr(pool.tx_ring.ptr) - base,
        .control_shm_offset = @intFromPtr(pool.control_shm) - base,
        .control_shm_size = zabi.AppControlShm.calculateTotalSize(pool.control_shm.ring_capacity),
        .negotiated_abi_version = pool.control_shm.abi_version,
        .negotiated_ring_capacity = pool.control_shm.ring_capacity,
    };
    @memcpy(resp.hugepage_path[0..pool.hugepage_path.len], pool.hugepage_path);
    return resp;
}

const TestShmSnapshot = struct {
    default_context: shm.ShmContext,

    fn capture() TestShmSnapshot {
        return .{ .default_context = shm.default_context };
    }

    fn expectUnchanged(self: TestShmSnapshot) !void {
        const after = capture();
        try std.testing.expect(std.meta.eql(self.default_context, after.default_context));
    }
};

const TestProcResources = struct {
    fds: usize,
    mappings: usize,

    fn capture(path: []const u8) !TestProcResources {
        const dir = std.c.opendir("/proc/self/fd") orelse return error.TestProcOpenFailed;
        var fds: usize = 0;
        {
            defer _ = std.c.closedir(dir);
            while (std.c.readdir(dir)) |entry| {
                const name = std.mem.sliceTo(&entry.name, 0);
                if (!std.mem.eql(u8, name, ".") and !std.mem.eql(u8, name, "..")) fds += 1;
            }
        }
        const raw = std.os.linux.open("/proc/self/maps", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (std.os.linux.errno(raw) != .SUCCESS) return error.TestProcOpenFailed;
        const fd: i32 = @intCast(raw);
        defer _ = std.os.linux.close(fd);
        var contents: [256 * 1024]u8 = undefined;
        var used: usize = 0;
        while (true) {
            // 不允许截断后误报“无泄漏”。
            if (used == contents.len) return error.TestMapsTooLarge;
            const n = std.os.linux.read(fd, contents[used..].ptr, contents.len - used);
            if (std.os.linux.errno(n) != .SUCCESS) return error.TestProcReadFailed;
            if (n == 0) break;
            used += n;
        }
        var mappings: usize = 0;
        var lines = std.mem.splitScalar(u8, contents[0..used], '\n');
        while (lines.next()) |line| {
            if (std.mem.endsWith(u8, line, path)) mappings += 1;
        }
        return .{ .fds = fds, .mappings = mappings };
    }
};

fn testRejectedMapping(resp: ipc_client.RegisterAppResp, path: []const u8, expected: anyerror) !void {
    const before = try TestProcResources.capture(path);
    const snapshot = TestShmSnapshot.capture();
    for (0..8) |_| {
        if (ipc_client.mapRegisteredPool(resp)) |mapped| {
            std.posix.munmap(mapped.memory);
            return error.TestUnexpectedResult;
        } else |err| {
            try std.testing.expectEqual(expected, err);
        }
        try std.testing.expectEqual(before, try TestProcResources.capture(path));
        try snapshot.expectUnchanged();
    }
}

test "ipc_client: registered v1 and v2 files map creator regions without publishing globals" {
    for ([_]u32{ 1, 2 }) |version| {
        var pool = try testRegisteredPool("valid", version);
        defer pool.close();
        defer pool.unlink();
        const resp = testRegisterResponse(&pool);
        const before = try TestProcResources.capture(pool.hugepage_path);
        try std.testing.expectEqual(@as(usize, 1), before.mappings);
        const snapshot = TestShmSnapshot.capture();
        {
            const mapped = try ipc_client.mapRegisteredPool(resp);
            defer std.posix.munmap(mapped.memory);
            try std.testing.expectEqual(pool.mapped_size, mapped.memory.len);
            try std.testing.expect(mapped.memory.ptr != @as([*]u8, @ptrCast(pool.header)));
            const after = try TestProcResources.capture(pool.hugepage_path);
            try std.testing.expectEqual(before.fds, after.fds);
            try std.testing.expectEqual(before.mappings + 1, after.mappings);
            // 期望来自 creator 的实际指针，不用被测 helper 的偏移自证。
            const base = @intFromPtr(pool.header);
            inline for (.{ "rx_ring", "tx_ring", "ref_counts", "free_stack", "lend_stack", "close_ring", "udp_rx_ring", "buffers" }) |field| {
                try std.testing.expectEqual(@intFromPtr(@field(pool, field).ptr) - base, @field(mapped.regions, field));
            }
            try std.testing.expectEqual(@intFromPtr(pool.control_shm) - base, mapped.regions.control_shm);
            const control: *const zabi.AppControlShm = @ptrCast(@alignCast(mapped.memory[resp.control_shm_offset..].ptr));
            try std.testing.expectEqual(version, control.abi_version);
            try std.testing.expectEqual(pool.control_shm.ring_capacity, control.ring_capacity);
            // 双向可见性证明重新打开的是同一 backing，而非匿名/缓存映射。
            pool.buffers[0] = 0x5a;
            const buffer_offset = @intFromPtr(pool.buffers.ptr) - base;
            try std.testing.expectEqual(@as(u8, 0x5a), mapped.memory[buffer_offset]);
            mapped.memory[buffer_offset + 1] = 0xa5;
            try std.testing.expectEqual(@as(u8, 0xa5), pool.buffers[1]);
            try snapshot.expectUnchanged();
        }
        try std.testing.expectEqual(before, try TestProcResources.capture(pool.hugepage_path));
    }
}

test "ipc_client: malformed registered files and responses leave no fd mapping or global changes" {
    for ([_]u32{ 1, 2 }) |version| {
        var pool = try testRegisteredPool("invalid", version);
        defer pool.close();
        defer pool.unlink();
        const resp = testRegisterResponse(&pool);
        inline for (.{
            .{ "layout_hash", 0, error.LayoutMismatch },
            .{ "layout_hash", pool.header.layout_hash ^ 1, error.LayoutMismatch },
            .{ "pool_size", pool.header.pool_size - 1, error.SizeMismatch },
            .{ "ring_capacity", 0, error.InvalidRingCapacity },
            .{ "ring_capacity", 6, error.InvalidRingCapacity },
            .{ "ring_mask", 0, error.RingParamMismatch },
            .{ "sub_ring_capacity", 0, error.RingParamMismatch },
            .{ "lifecycle_ring_mask", 0, error.RingParamMismatch },
            .{ "udp_sub_ring_mask", 0, error.RingParamMismatch },
        }) |case| {
            const saved = @field(pool.header, case[0]);
            defer @field(pool.header, case[0]) = saved;
            @field(pool.header, case[0]) = @intCast(case[1]);
            try testRejectedMapping(resp, pool.hugepage_path, case[2]);
        }
        inline for (.{
            .{ "pool_size", 0, error.ShmTooSmall },
            .{ "pool_size", resp.pool_size - 1, error.SizeMismatch },
            .{ "pool_size", resp.pool_size + 1, error.ShmTooSmall },
            .{ "rx_ring_offset", resp.pool_size, error.InvalidPoolOffsets },
            .{ "rx_ring_offset", resp.rx_ring_offset + 1, error.InvalidPoolOffsets },
            .{ "tx_ring_offset", std.math.maxInt(u64), error.InvalidPoolOffsets },
            .{ "tx_ring_offset", resp.tx_ring_offset + 1, error.InvalidPoolOffsets },
            .{ "control_shm_offset", resp.pool_size, error.InvalidPoolOffsets },
            .{ "control_shm_offset", resp.control_shm_offset + 1, error.InvalidPoolOffsets },
            .{ "control_shm_size", std.math.maxInt(u64), error.InvalidPoolOffsets },
            .{ "control_shm_size", resp.control_shm_size - 1, error.InvalidPoolOffsets },
            .{ "negotiated_abi_version", 3, error.InvalidControlHeader },
            .{ "negotiated_ring_capacity", 3, error.InvalidRingCapacity },
        }) |case| {
            var bad = resp;
            @field(bad, case[0]) = @intCast(case[1]);
            try testRejectedMapping(bad, pool.hugepage_path, case[2]);
        }
        // 合法版本/容量也必须与文件内控制头匹配。
        inline for (.{ "abi_version", "ring_capacity", "ring_mask" }) |field| {
            const saved = @field(pool.control_shm, field);
            defer @field(pool.control_shm, field) = saved;
            @field(pool.control_shm, field) = if (std.mem.eql(u8, field, "abi_version")) 3 - version else saved / 2;
            try testRejectedMapping(resp, pool.hugepage_path, error.InvalidControlHeader);
        }
        for (0..3) |path_case| {
            var bad = resp;
            switch (path_case) {
                0 => bad.hugepage_path = @splat(0),
                1 => bad.hugepage_path[0] = '.',
                else => bad.hugepage_path = @splat('/'),
            }
            try testRejectedMapping(bad, pool.hugepage_path, error.InvalidPoolPath);
        }
        // 最后缩到零；此后不再访问 creator 映射，避免测试本身触发 SIGBUS。
        try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(std.os.linux.ftruncate(pool.fd, 0)));
        try testRejectedMapping(resp, pool.hugepage_path, error.ShmTooSmall);
    }
}

test "ipc client: registration response enforces descriptor ownership and count" {
    const Factory = struct {
        fn record(status: i32, count: u8) !ipc.IpcRecord {
            var result = ipc.IpcRecord{
                .header = .{ .msg_type = .register_app, .len = @sizeOf(ipc_client.RegisterAppResp) },
                .payload_len = @sizeOf(ipc_client.RegisterAppResp),
            };
            errdefer result.closeFds();
            var response = std.mem.zeroes(ipc_client.RegisterAppResp);
            response.status = status;
            @memcpy(result.payload[0..@sizeOf(ipc_client.RegisterAppResp)], std.mem.asBytes(&response));
            while (result.fd_count < count) {
                const raw = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
                if (std.os.linux.errno(raw) != .SUCCESS) return error.EventfdFailed;
                result.fds[result.fd_count] = @intCast(raw);
                result.fd_count += 1;
            }
            return result;
        }
    };
    for ([_]struct { status: i32, count: u8 }{
        .{ .status = 0, .count = 1 },
        .{ .status = -1, .count = 2 },
        .{ .status = -1, .count = 4 },
    }) |case| {
        var record = try Factory.record(case.status, case.count);
        const fds = record.fds;
        var rx: i32 = 111;
        var tx: i32 = 222;
        try std.testing.expectError(error.InvalidResponse, ipc_client.decodeCommandResponse(ipc_client.RegisterAppResp, .register_app, &record, &rx, &tx, null));
        try std.testing.expectEqual(@as(i32, -1), rx);
        try std.testing.expectEqual(@as(i32, -1), tx);
        record.closeFds();
        for (fds[0..case.count]) |fd| try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0)));
    }
    var legacy = try Factory.record(0, 0);
    defer legacy.closeFds();
    var legacy_rx: i32 = 111;
    var legacy_tx: i32 = 222;
    _ = try ipc_client.decodeCommandResponse(ipc_client.RegisterAppResp, .register_app, &legacy, &legacy_rx, &legacy_tx, null);
    try std.testing.expectEqual(@as(i32, -1), legacy_rx);
    try std.testing.expectEqual(@as(i32, -1), legacy_tx);
    var success = try Factory.record(0, 2);
    defer success.closeFds();
    var rx: i32 = -1;
    var tx: i32 = -1;
    _ = try ipc_client.decodeCommandResponse(ipc_client.RegisterAppResp, .register_app, &success, &rx, &tx, null);
    try std.testing.expectEqual(@as(u8, 0), success.fd_count);
    try std.testing.expect(rx >= 0 and tx >= 0 and rx != tx);
    _ = std.os.linux.close(rx);
    _ = std.os.linux.close(tx);
    var failure = try Factory.record(-1, 0);
    defer failure.closeFds();
    _ = try ipc_client.decodeCommandResponse(ipc_client.RegisterAppResp, .register_app, &failure, &rx, &tx, null);
    try std.testing.expectEqual(@as(i32, -1), rx);
    try std.testing.expectEqual(@as(i32, -1), tx);
}

test "ipc client: unsolicited descriptors stay owned by the record" {
    const raw_a = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(raw_a) != .SUCCESS) return error.EventfdFailed;
    const fd_a: i32 = @intCast(raw_a);
    const raw_b = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(raw_b) != .SUCCESS) {
        _ = std.os.linux.close(fd_a);
        return error.EventfdFailed;
    }
    const fd_b: i32 = @intCast(raw_b);
    var record = ipc.IpcRecord{ .header = .{ .msg_type = .get_dns_config, .len = @sizeOf(zabi.ipc.GetDnsConfigResp) }, .payload_len = @sizeOf(zabi.ipc.GetDnsConfigResp), .fd_count = 2 };
    defer record.closeFds();
    record.fds[0] = fd_a;
    record.fds[1] = fd_b;
    @memset(record.payload[0..record.payload_len], 0);
    try std.testing.expectError(error.InvalidResponse, ipc_client.decodeCommandResponse(zabi.ipc.GetDnsConfigResp, .get_dns_config, &record, null, null, null));
    record.closeFds();
    try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(fd_a, std.os.linux.F.GETFD, 0)));
    try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(fd_b, std.os.linux.F.GETFD, 0)));
}

test "ipc client: accept response v2 peer fields and legacy zero-extension" {
    const testing = std.testing;
    var record = ipc.IpcRecord{
        .header = .{ .msg_type = .accept_conn, .len = @sizeOf(zabi.ipc.AcceptConnResp) },
        .payload_len = @sizeOf(zabi.ipc.AcceptConnResp),
        .fd_count = 0,
    };
    const v2 = zabi.ipc.AcceptConnResp{
        .status = 0,
        .conn_id = 42,
        .peer_ip4 = 0x6401A8C0,
        .peer_port = 0x5000,
        .peer_family = 2,
        .generation = 77,
        .peer_ip6 = [_]u8{0} ** 16,
    };
    @memcpy(record.payload[0..@sizeOf(zabi.ipc.AcceptConnResp)], std.mem.asBytes(&v2));
    const decoded = try ipc_client.decodeCommandResponse(zabi.ipc.AcceptConnResp, .accept_conn, &record, null, null, null);
    try testing.expectEqual(@as(u64, 42), decoded.conn_id);
    try testing.expectEqual(@as(u32, 0x6401A8C0), decoded.peer_ip4);
    try testing.expectEqual(@as(u16, 0x5000), decoded.peer_port);
    try testing.expectEqual(@as(u16, 2), decoded.peer_family);
    try testing.expectEqual(@as(u64, 77), decoded.generation);

    var legacy_record = ipc.IpcRecord{
        .header = .{ .msg_type = .accept_conn, .len = zabi.ipc.ACCEPT_CONN_RESP_LEGACY_SIZE },
        .payload_len = zabi.ipc.ACCEPT_CONN_RESP_LEGACY_SIZE,
        .fd_count = 0,
    };
    const legacy = zabi.ipc.AcceptConnRespV1{ .status = 0, .conn_id = 43 };
    @memcpy(legacy_record.payload[0..zabi.ipc.ACCEPT_CONN_RESP_LEGACY_SIZE], std.mem.asBytes(&legacy));
    const old_decoded = try ipc_client.decodeCommandResponse(zabi.ipc.AcceptConnResp, .accept_conn, &legacy_record, null, null, null);
    try testing.expectEqual(@as(u64, 43), old_decoded.conn_id);
    try testing.expectEqual(@as(u16, 0), old_decoded.peer_family);
    try testing.expectEqual(@as(u32, 0), old_decoded.peer_ip4);
    try testing.expectEqual(@as(u64, 0), old_decoded.generation);
}

test "ipc client: register response installs per-worker rx eventfds when caps granted" {
    var ic = ipc.IpcContext{};
    var record = blk: {
        var result = ipc.IpcRecord{
            .header = .{ .msg_type = .register_app, .len = @sizeOf(ipc_client.RegisterAppResp) },
            .payload_len = @sizeOf(ipc_client.RegisterAppResp),
        };
        errdefer result.closeFds();
        var response = std.mem.zeroes(ipc_client.RegisterAppResp);
        response.status = 0;
        response.negotiated_capabilities = zabi.ipc.NEG_CAP_WORKER_RX_EFD;
        @memcpy(result.payload[0..@sizeOf(ipc_client.RegisterAppResp)], std.mem.asBytes(&response));
        while (result.fd_count < 4) : (_ = result.fd_count) {
            const raw = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
            if (std.os.linux.errno(raw) != .SUCCESS) {
                result.closeFds();
                return error.EventfdFailed;
            }
            result.fds[result.fd_count] = @intCast(raw);
            result.fd_count += 1;
        }
        break :blk result;
    };
    defer record.closeFds();
    var rx: i32 = -1;
    var tx: i32 = -1;
    _ = try ipc_client.decodeCommandResponse(ipc_client.RegisterAppResp, .register_app, &record, &rx, &tx, &ic);
    try std.testing.expectEqual(@as(u32, 2), ic.app_rx_worker_count);
    try std.testing.expect(ic.app_rx_worker_eventfds[0] >= 0);
    try std.testing.expect(ic.app_rx_worker_eventfds[1] >= 0);
    try std.testing.expectEqual(@as(usize, 0), record.fd_count);
    try std.testing.expect(ic.isAppRxWorkerEventfd(ic.app_rx_worker_eventfds[0]));
    try std.testing.expectEqual(ic.app_rx_worker_eventfds[0], ic.appRxWorkerEventfd(0));
    try std.testing.expectEqual(ic.app_rx_worker_eventfds[1], ic.appRxWorkerEventfd(1));
    // worker 3 回绕到 index 1（n=2）
    try std.testing.expectEqual(ic.app_rx_worker_eventfds[1], ic.appRxWorkerEventfd(3));
    ic.deinit();
}

test "ipc client: ungranted extra register fds are closed without ctx install" {
    var ic = ipc.IpcContext{};
    defer ic.deinit();
    var record = blk: {
        var result = ipc.IpcRecord{
            .header = .{ .msg_type = .register_app, .len = @sizeOf(ipc_client.RegisterAppResp) },
            .payload_len = @sizeOf(ipc_client.RegisterAppResp),
        };
        errdefer result.closeFds();
        var response = std.mem.zeroes(ipc_client.RegisterAppResp);
        response.status = 0;
        @memcpy(result.payload[0..@sizeOf(ipc_client.RegisterAppResp)], std.mem.asBytes(&response));
        while (result.fd_count < 3) : (_ = result.fd_count) {
            const raw = std.os.linux.eventfd(0, std.os.linux.EFD.CLOEXEC);
            if (std.os.linux.errno(raw) != .SUCCESS) {
                result.closeFds();
                return error.EventfdFailed;
            }
            result.fds[result.fd_count] = @intCast(raw);
            result.fd_count += 1;
        }
        break :blk result;
    };
    defer record.closeFds();
    const extra_fd = record.fds[2];
    var rx: i32 = -1;
    var tx: i32 = -1;
    _ = try ipc_client.decodeCommandResponse(ipc_client.RegisterAppResp, .register_app, &record, &rx, &tx, &ic);
    try std.testing.expectEqual(@as(u32, 0), ic.app_rx_worker_count);
    try std.testing.expectEqual(std.os.linux.E.BADF, std.os.linux.errno(std.os.linux.fcntl(extra_fd, std.os.linux.F.GETFD, 0)));
}
