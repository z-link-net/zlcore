//! UDP 租约表，管理零拷贝接收描述符的槽位归属。
const std = @import("std");
const shm = @import("shm.zig");
const swallowed = @import("../../utils/swallowed.zig");

// 最高位用于区分 UDP 租约与旧版 TCP 槽位句柄。
// 每个槽位的代际从不重置，跨会话亦然。该表
// 覆盖 daemon 当前 65536 槽位池；更大的池按失败关闭处理。
// 句柄是进程内不透明值，不是地址或持久 ID。
// 释放前观察到的冲突会将槽位隔离至进程生命周期。
// 这不会认证描述符，也不会在崩溃后恢复租约。
const tagged = @as(u64, 1) << 63;
const max_generation = (@as(u64, 1) << 30) - 1;
const count = 65536;
const active: u64 = 1;
const releasing: u64 = 2;
const reserved: u64 = 3;
const quarantined: u64 = @as(u64, 1) << 63;
/// 显式 UDP 租约表上下文（支持多实例隔离与可重入测试）。
pub const UdpLeaseContext = struct {
    slots: [count]std.atomic.Value(u64) = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** count,
    /// SHM 依赖句柄；隔离租约表可指向自己的池。
    shm_ctx: *shm.ShmContext = &shm.default_context,
};

pub var default_lease_context: UdpLeaseContext = .{};

fn noteQuarantine(slot: u32) void {
    const previous = swallowed.notePrev(.udp_rx_descriptor);
    if (previous & 1023 == 0) std.log.warn("UDP RX slot {} quarantined after conflicting ownership (sampled 1/1024)", .{slot});
}

pub fn claimIn(ctx: *UdpLeaseContext, slot: u32) !*anyopaque {
    if (comptime @bitSizeOf(usize) < 64) return error.UnsupportedUdpLease;
    if (slot >= count) return error.UnsupportedUdpLease;

    const entry = &ctx.slots[slot];
    var previous = entry.load(.acquire);
    while (true) {
        if (previous & quarantined != 0) return error.UdpLeaseBusy;
        if (previous & 3 != 0) {
            // 槽位可能在释放开始后被重新分配。只有在此转变
            // 之前观察到的冲突才能证明所有权歧义。
            if (previous & 3 == releasing) return error.UdpLeaseBusy;
            if (entry.cmpxchgWeak(previous, previous | quarantined, .acq_rel, .acquire)) |actual| {
                previous = actual;
                continue;
            }
            noteQuarantine(slot);
            return error.UdpLeaseBusy;
        }
        const generation = previous >> 2;
        if (generation == max_generation) return error.UdpLeaseExhausted;
        const next = ((generation + 1) << 2) | active;
        if (entry.cmpxchgWeak(previous, next, .acq_rel, .acquire)) |actual| {
            previous = actual;
        } else {
            return @ptrFromInt(@as(usize, @intCast(tagged | ((generation + 1) << 32) | slot)));
        }
    }
}

// 内部拷贝/清理操作会预留槽位直到归还。
// 与公有租约不同，这些预留绝不逃逸出当前调用。
pub fn reserveIn(ctx: *UdpLeaseContext, slot: u32) !void {
    if (slot >= count) return error.UnsupportedUdpLease;

    const entry = &ctx.slots[slot];
    var previous = entry.load(.acquire);
    while (true) {
        if (previous & quarantined != 0) return error.UdpLeaseBusy;
        if (previous & 3 != 0) {
            // 槽位可能在释放开始后被重新分配。只有在此转变
            // 之前观察到的冲突才能证明所有权歧义。
            if (previous & 3 == releasing) return error.UdpLeaseBusy;
            if (entry.cmpxchgWeak(previous, previous | quarantined, .acq_rel, .acquire)) |actual| {
                previous = actual;
                continue;
            }
            noteQuarantine(slot);
            return error.UdpLeaseBusy;
        }
        if (entry.cmpxchgWeak(previous, previous | reserved, .acq_rel, .acquire)) |actual| {
            previous = actual;
        } else {
            return;
        }
    }
}

pub fn releaseReservedIn(ctx: *UdpLeaseContext, slot: u32) !void {
    return releaseReservedImpl(ctx, slot, false);
}

// 释放失败时端口清理会在环锁下保留描述符。
pub fn releaseReservedRetainedIn(ctx: *UdpLeaseContext, slot: u32) !void {
    return releaseReservedImpl(ctx, slot, true);
}

fn releaseReservedImpl(ctx: *UdpLeaseContext, slot: u32, descriptor_retained: bool) !void {
    const entry = &ctx.slots[slot];
    var state = entry.load(.acquire);
    while (true) {
        std.debug.assert(state & 3 == reserved);
        const next = (state & ~@as(u64, 3)) | releasing;
        if (entry.cmpxchgWeak(state, next, .acq_rel, .acquire)) |actual| {
            state = actual;
        } else {
            if (state & quarantined != 0) return error.UdpLeaseBusy;
            ctx.shm_ctx.releaseBufferDirectChecked(slot) catch |err| {
                if (descriptor_retained) entry.store(state & ~@as(u64, 3), .release);
                return err;
            };
            entry.store(state & ~@as(u64, 3), .release);
            return;
        }
    }
}

// 测试在恢复前显式丢弃其注入的损坏描述符。
pub fn testOnlyUnquarantineIn(ctx: *UdpLeaseContext, slot: u32) void {
    if (!@import("builtin").is_test) @compileError("test-only recovery");
    const state = ctx.slots[slot].load(.acquire);
    std.debug.assert(state & quarantined != 0 and state & 3 == releasing);
    ctx.slots[slot].store(state & ~(quarantined | @as(u64, 3)), .release);
}

pub fn isTagged(handle: *anyopaque) bool {
    return (@as(u64, @intFromPtr(handle)) & tagged) != 0;
}

pub fn releaseIn(ctx: *UdpLeaseContext, handle: *anyopaque) void {
    const value: u64 = @intFromPtr(handle);
    const slot: u32 = @truncate(value);
    if (slot >= count) return;
    const generation = (value & ~tagged) >> 32;
    if (generation == 0 or generation > max_generation) return;
    const entry = &ctx.slots[slot];
    var expected = (generation << 2) | active;
    while (true) {
        const next = (expected & ~@as(u64, 3)) | releasing;
        if (entry.cmpxchgWeak(expected, next, .acq_rel, .acquire)) |actual| {
            if (actual != expected and actual != ((generation << 2) | active | quarantined)) return;
            expected = actual;
        } else {
            if (expected & quarantined != 0) return;
            ctx.shm_ctx.releaseBufferDirectChecked(slot) catch return; // retain releasing on failure
            entry.store(generation << 2, .release);
            return;
        }
    }
}

pub fn testOnlyResetIn(ctx: *UdpLeaseContext, slot: u32) void {
    if (!@import("builtin").is_test) @compileError("test-only reset");
    ctx.slots[slot].store(0, .release);
}

pub fn claim(slot: u32) !*anyopaque {
    return claimIn(&default_lease_context, slot);
}

pub fn reserve(slot: u32) !void {
    return reserveIn(&default_lease_context, slot);
}

pub fn releaseReserved(slot: u32) !void {
    return releaseReservedIn(&default_lease_context, slot);
}

pub fn releaseReservedRetained(slot: u32) !void {
    return releaseReservedRetainedIn(&default_lease_context, slot);
}

pub fn release(handle: *anyopaque) void {
    return releaseIn(&default_lease_context, handle);
}

pub fn testOnlyUnquarantine(slot: u32) void {
    return testOnlyUnquarantineIn(&default_lease_context, slot);
}

pub fn testOnlyReset(slot: u32) void {
    return testOnlyResetIn(&default_lease_context, slot);
}

test "udp lease: release in progress is transient, not quarantined" {
    const slot = count - 1;
    const state: u64 = (13 << 2) | releasing;
    const old = default_lease_context.slots[slot].swap(state, .acq_rel);
    defer default_lease_context.slots[slot].store(old, .release);
    try std.testing.expectError(error.UdpLeaseBusy, reserve(slot));
    if (@bitSizeOf(usize) >= 64) try std.testing.expectError(error.UdpLeaseBusy, claim(slot));
    try std.testing.expectEqual(state, default_lease_context.slots[slot].load(.acquire));
}

test "udp lease: failed release after dequeue retains the slot" {
    const slot = count - 2;
    const old = default_lease_context.slots[slot].swap(0, .acq_rel);
    defer default_lease_context.slots[slot].store(old, .release);
    const old_header = shm.default_context.pool_header;
    defer shm.default_context.pool_header = old_header;
    shm.default_context.pool_header = null;
    try reserve(slot);
    try std.testing.expectError(error.MissingSharedBufferPool, releaseReserved(slot));
    try std.testing.expectError(error.UdpLeaseBusy, reserve(slot));
    if (@bitSizeOf(usize) >= 64) try std.testing.expectError(error.UdpLeaseBusy, claim(slot));
}

test "udp lease: independent UdpLeaseContext instances isolate state" {
    const alloc = std.testing.allocator;
    const ctx_a = try alloc.create(UdpLeaseContext);
    defer alloc.destroy(ctx_a);
    ctx_a.* = .{};

    const ctx_b = try alloc.create(UdpLeaseContext);
    defer alloc.destroy(ctx_b);
    ctx_b.* = .{};

    const before_default = default_lease_context.slots[3].load(.acquire);
    ctx_a.slots[3].store((5 << 2) | active, .release);

    try std.testing.expectEqual(@as(u64, 0), ctx_b.slots[3].load(.acquire));
    try std.testing.expectEqual(before_default, default_lease_context.slots[3].load(.acquire));
}
