//! 运行时状态、时钟与全局控制锁。
const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const stats = @import("stats.zig");

/// 初始化状态机。
/// - `.failed`：首次握手失败（daemon 尚未就绪等），允许后续重试（启动竞态容忍）。
/// - `.session_lost`：曾经 ready 后 daemon 断开（EOF/EPIPE）。本地 listener_id /
///   conn_id 已在 daemon 侧被级联清理，盲目重连会产生半失效会话；
///   恢复语义 = 进程重启（restart_clean.sh），initRuntime 对此状态直接失败。
/// - `.closed`：调用方主动关闭，后续访问同样拒绝复用已释放的控制面 fd。
pub const InitState = enum(u8) { uninit = 0, initing = 1, ready = 2, failed = 3, session_lost = 4, closed = 5 };

/// 显式运行时控制面上下文（支持多实例隔离与可重入测试）。
pub const RuntimeContext = struct {
    init_state: std.atomic.Value(u8) = std.atomic.Value(u8).init(@intFromEnum(InitState.uninit)),
    control_mutex: Mutex = .{},
    registered_worker_count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    conn_owner_counter: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    last_accept_ms: std.atomic.Value(i64) = std.atomic.Value(i64).init(0),
    worker_count: usize = 1,
    is_many_to_many: bool = false,
    queue_count: usize = 1,

    pub inline fn isReady(self: *const RuntimeContext) bool {
        return self.init_state.load(.acquire) == @intFromEnum(InitState.ready);
    }

    pub inline fn isSessionLost(self: *const RuntimeContext) bool {
        return self.init_state.load(.acquire) == @intFromEnum(InitState.session_lost);
    }

    pub inline fn recordAcceptActivity(self: *RuntimeContext) void {
        self.last_accept_ms.store(monotonicNowMs(), .release);
    }

    pub inline fn lockControlMutex(self: *RuntimeContext, comptime caller: []const u8) void {
        var ts_before: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_before);
        const t_before: u64 = @as(u64, @intCast(ts_before.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_before.nsec));

        self.control_mutex.lock();

        var ts_after: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_after);
        const t_after: u64 = @as(u64, @intCast(ts_after.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_after.nsec));

        if (t_after >= t_before) {
            const elapsed = t_after - t_before;
            _ = stats.g_ctrl_mutex_lock_calls.fetchAdd(1, .monotonic);
            _ = stats.g_ctrl_mutex_lock_total_ns.fetchAdd(elapsed, .monotonic);
            var cur_max = stats.g_ctrl_mutex_lock_max_ns.load(.monotonic);
            while (elapsed > cur_max) {
                if (stats.g_ctrl_mutex_lock_max_ns.cmpxchgWeak(cur_max, elapsed, .monotonic, .monotonic)) |actual| {
                    cur_max = actual;
                } else {
                    break;
                }
            }
            if (elapsed >= 100 * std.time.ns_per_ms) {
                std.log.warn("ZLCORE_CONTROL_LOCK_WAIT caller={s} wait_ms={d}", .{
                    caller,
                    @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(std.time.ns_per_ms)),
                });
            }
        }
    }
};

pub var default_runtime: RuntimeContext = .{};

pub inline fn isReadyIn(ctx: *RuntimeContext) bool {
    return ctx.isReady();
}

pub inline fn isReady() bool {
    return isReadyIn(&default_runtime);
}

/// daemon 断开会话后返回 true（上层 worker 循环据此快速失败而非静默空转）。
pub inline fn isSessionLostIn(ctx: *RuntimeContext) bool {
    return ctx.isSessionLost();
}

pub inline fn isSessionLost() bool {
    return isSessionLostIn(&default_runtime);
}

pub inline fn monotonicNowMs() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), 1_000_000);
}

pub inline fn recordAcceptActivityIn(ctx: *RuntimeContext) void {
    ctx.recordAcceptActivity();
}

pub inline fn recordAcceptActivity() void {
    recordAcceptActivityIn(&default_runtime);
}

pub inline fn lockControlMutexIn(ctx: *RuntimeContext, comptime caller: []const u8) void {
    ctx.lockControlMutex(caller);
}

pub inline fn lockControlMutex(comptime caller: []const u8) void {
    lockControlMutexIn(&default_runtime, caller);
}

fn readCountFromConfig(allocator: std.mem.Allocator, section_name: []const u8, key_name: []const u8) ?usize {
    const raw_path = std.c.getenv("ZLSTACK_CONFIG_FILE") orelse return null;
    const path = std.mem.span(raw_path);
    const io = std.Io.Threaded.global_single_threaded.io();
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return null;
    defer allocator.free(data);

    var in_section = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            const section = std.mem.trim(u8, trimmed, "[] ");
            in_section = std.mem.eql(u8, section, section_name);
            continue;
        }

        if (!in_section) continue;
        const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
        if (!std.mem.eql(u8, key, key_name)) continue;

        const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \"");
        return std.fmt.parseInt(usize, raw_val, 10) catch null;
    }

    return null;
}

fn isManyToManyFromFile(allocator: std.mem.Allocator) bool {
    const raw_path = std.c.getenv("ZLSTACK_CONFIG_FILE") orelse return false;
    const path = std.mem.span(raw_path);
    const io = std.Io.Threaded.global_single_threaded.io();
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return false;
    defer allocator.free(data);

    var in_section = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            const section = std.mem.trim(u8, trimmed, "[] ");
            in_section = std.mem.eql(u8, section, "global");
            continue;
        }

        if (!in_section) continue;
        const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
        if (!std.mem.eql(u8, key, "worker_mode")) continue;

        const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \"");
        return std.mem.eql(u8, raw_val, "many_to_many") or std.mem.eql(u8, raw_val, "adaptive");
    }

    return false;
}

pub fn isManyToManyIn(ctx: *RuntimeContext, allocator: std.mem.Allocator) bool {
    _ = allocator;
    return ctx.is_many_to_many;
}

pub fn isManyToMany(allocator: std.mem.Allocator) bool {
    return isManyToManyIn(&default_runtime, allocator);
}

pub fn getActualWorkerIdIn(ctx: *RuntimeContext, worker_id: u16) u16 {
    if (isManyToManyIn(ctx, std.heap.c_allocator)) {
        const q_count = getQueueCountIn(ctx, std.heap.c_allocator);
        return @intCast(q_count + worker_id);
    }
    return worker_id;
}

pub fn getActualWorkerId(worker_id: u16) u16 {
    return getActualWorkerIdIn(&default_runtime, worker_id);
}

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLWEBSERVER_WORKERS")) |w_str| {
        return std.fmt.parseInt(usize, std.mem.span(w_str), 10) catch 1;
    }
    if (std.c.getenv("ZLSTACK_WORKERS")) |w_str| {
        return std.fmt.parseInt(usize, std.mem.span(w_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "global", "workers")) |count| {
        return count;
    }
    return 1;
}

pub fn setWorkersCountIn(ctx: *RuntimeContext, count: usize) void {
    if (count > 0) {
        ctx.worker_count = count;
    }
}

pub fn setWorkersCount(count: usize) void {
    setWorkersCountIn(&default_runtime, count);
}

fn getQueueCountFromFile(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_AF_XDP_QUEUE_COUNT")) |count_str| {
        return std.fmt.parseInt(usize, std.mem.span(count_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "af_xdp", "queue_count")) |count| {
        return count;
    }
    return 1;
}

pub fn getQueueCountIn(ctx: *RuntimeContext, allocator: std.mem.Allocator) usize {
    _ = allocator;
    return ctx.queue_count;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    return getQueueCountIn(&default_runtime, allocator);
}

pub fn loadRuntimeConfigIn(ctx: *RuntimeContext, allocator: std.mem.Allocator) void {
    ctx.worker_count = getWorkersCount(allocator);
    ctx.is_many_to_many = isManyToManyFromFile(allocator);
    ctx.queue_count = getQueueCountFromFile(allocator);
}

pub fn loadRuntimeConfig(allocator: std.mem.Allocator) void {
    loadRuntimeConfigIn(&default_runtime, allocator);
}

// ============================================================================
// P1-3 盲区确定性单测：runtime 状态机 / 时钟 / worker 映射 / 配置加载
// ============================================================================

// Zig 0.16 std.c 不再导出 setenv/unsetenv；测试直接声明 libc extern（libc 已链接）。
extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;
extern "c" fn unsetenv(name: [*:0]const u8) c_int;

test "P1-3: init state machine exposes ready and session_lost distinctly" {
    const testing = std.testing;
    const saved = default_runtime.init_state.load(.monotonic);
    defer default_runtime.init_state.store(saved, .release);

    default_runtime.init_state.store(@intFromEnum(InitState.ready), .release);
    try testing.expect(isReady());
    try testing.expect(!isSessionLost());

    default_runtime.init_state.store(@intFromEnum(InitState.session_lost), .release);
    try testing.expect(!isReady());
    try testing.expect(isSessionLost());
}

test "P1-3: monotonic clock watermark and accept activity recording" {
    const testing = std.testing;
    const saved = default_runtime.last_accept_ms.load(.monotonic);
    defer default_runtime.last_accept_ms.store(saved, .release);

    const t0 = monotonicNowMs();
    recordAcceptActivity();
    const logged = default_runtime.last_accept_ms.load(.acquire);
    try testing.expect(logged >= t0);
    try testing.expect(monotonicNowMs() >= t0);
}

test "P1-3: getActualWorkerId identity vs many-to-many queue offset" {
    const testing = std.testing;
    const saved_m2m = default_runtime.is_many_to_many;
    const saved_qc = default_runtime.queue_count;
    defer {
        default_runtime.is_many_to_many = saved_m2m;
        default_runtime.queue_count = saved_qc;
    }

    default_runtime.is_many_to_many = false;
    try testing.expectEqual(@as(u16, 5), getActualWorkerId(5));

    default_runtime.is_many_to_many = true;
    default_runtime.queue_count = 3;
    try testing.expectEqual(@as(u16, 8), getActualWorkerId(5));
}

test "P1-3: loadRuntimeConfig env overrides take precedence deterministically" {
    const testing = std.testing;
    const saved_workers = default_runtime.worker_count;
    const saved_m2m = default_runtime.is_many_to_many;
    const saved_qc = default_runtime.queue_count;
    defer {
        default_runtime.worker_count = saved_workers;
        default_runtime.is_many_to_many = saved_m2m;
        default_runtime.queue_count = saved_qc;
        _ = unsetenv("ZLWEBSERVER_WORKERS");
        _ = unsetenv("ZLSTACK_WORKERS");
        _ = unsetenv("ZLSTACK_AF_XDP_QUEUE_COUNT");
        _ = unsetenv("ZLSTACK_CONFIG_FILE");
    }

    // 与真实配置文件隔离：指向不存在路径，文件读取全部回退默认值。
    _ = setenv("ZLSTACK_CONFIG_FILE", "/nonexistent/zlstack.p13-test.toml", 1);
    _ = unsetenv("ZLSTACK_WORKERS");

    _ = setenv("ZLWEBSERVER_WORKERS", "4", 1);
    loadRuntimeConfig(std.heap.c_allocator);
    try testing.expectEqual(@as(usize, 4), default_runtime.worker_count);
    try testing.expect(!default_runtime.is_many_to_many);
    try testing.expectEqual(@as(usize, 1), default_runtime.queue_count);

    // 非法数值 fail 到 1（而非崩溃或残留旧值）。
    _ = setenv("ZLWEBSERVER_WORKERS", "not-a-number", 1);
    try testing.expectEqual(@as(usize, 1), getWorkersCount(std.heap.c_allocator));

    _ = unsetenv("ZLWEBSERVER_WORKERS");
    _ = setenv("ZLSTACK_WORKERS", "6", 1);
    try testing.expectEqual(@as(usize, 6), getWorkersCount(std.heap.c_allocator));

    _ = setenv("ZLSTACK_AF_XDP_QUEUE_COUNT", "8", 1);
    loadRuntimeConfig(std.heap.c_allocator);
    try testing.expectEqual(@as(usize, 8), default_runtime.queue_count);
}

test "runtime: independent RuntimeContext instances isolate state" {
    var ctx_a: RuntimeContext = .{};
    var ctx_b: RuntimeContext = .{};

    try std.testing.expect(!ctx_a.isReady());
    try std.testing.expect(!ctx_b.isReady());
    try std.testing.expect(!default_runtime.isReady());

    ctx_a.init_state.store(@intFromEnum(InitState.ready), .release);
    ctx_a.recordAcceptActivity();

    try std.testing.expect(ctx_a.isReady());
    try std.testing.expect(!ctx_a.isSessionLost());
    try std.testing.expect(ctx_a.last_accept_ms.load(.acquire) > 0);

    try std.testing.expect(!ctx_b.isReady());
    try std.testing.expectEqual(@as(i64, 0), ctx_b.last_accept_ms.load(.acquire));

    ctx_b.init_state.store(@intFromEnum(InitState.session_lost), .release);
    try std.testing.expect(ctx_b.isSessionLost());
    try std.testing.expect(ctx_a.isReady());
    try std.testing.expect(!default_runtime.isReady());
    try std.testing.expect(!default_runtime.isSessionLost());
}
