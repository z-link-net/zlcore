const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const stats = @import("stats.zig");

pub const InitState = enum(u8) { uninit = 0, initing = 1, ready = 2, failed = 3 };
pub var init_state = std.atomic.Value(u8).init(@intFromEnum(InitState.uninit));

pub inline fn isReady() bool {
    return init_state.load(.acquire) == @intFromEnum(InitState.ready);
}

pub var control_mutex = Mutex{};
pub var registered_worker_count = std.atomic.Value(usize).init(0);
pub var g_conn_owner_counter = std.atomic.Value(u64).init(0);
pub var g_last_accept_ms = std.atomic.Value(i64).init(0);

pub inline fn monotonicNowMs() i64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), 1_000_000);
}

pub inline fn recordAcceptActivity() void {
    g_last_accept_ms.store(monotonicNowMs(), .release);
}

pub inline fn lockControlMutex(comptime caller: []const u8) void {
    var ts_before: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts_before);
    const t_before: u64 = @as(u64, @intCast(ts_before.sec)) * 1_000_000_000 + @as(u64, @intCast(ts_before.nsec));

    control_mutex.lock();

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

pub var g_worker_count: usize = 1;
pub var g_is_many_to_many: bool = false;
pub var g_queue_count: usize = 1;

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

pub fn isManyToMany(allocator: std.mem.Allocator) bool {
    _ = allocator;
    return g_is_many_to_many;
}

pub fn getActualWorkerId(worker_id: u16) u16 {
    if (isManyToMany(std.heap.c_allocator)) {
        const q_count = getQueueCount(std.heap.c_allocator);
        return @intCast(q_count + worker_id);
    }
    return worker_id;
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

fn getQueueCountFromFile(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_AF_XDP_QUEUE_COUNT")) |count_str| {
        return std.fmt.parseInt(usize, std.mem.span(count_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "af_xdp", "queue_count")) |count| {
        return count;
    }
    return 1;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    return g_queue_count;
}

pub fn loadRuntimeConfig(allocator: std.mem.Allocator) void {
    g_worker_count = getWorkersCount(allocator);
    g_is_many_to_many = isManyToManyFromFile(allocator);
    g_queue_count = getQueueCountFromFile(allocator);
}
