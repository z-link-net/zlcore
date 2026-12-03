const std = @import("std");
const shm = @import("shm.zig");
const swallowed = @import("../../utils/swallowed.zig");

// The high bit distinguishes UDP leases from the legacy TCP slot handles.
// Each slot's generation is never reset, including across sessions. The table
// covers the daemon's current 65536-slot pool; larger pools fail closed.
// Handles are process-local opaque values, not addresses or persistent IDs.
// Conflicts observed before release quarantine the slot for the process lifetime.
// This does not authenticate descriptors or recover leases after a crash.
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
    ownership_generations: [count]std.atomic.Value(u64) = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** count,
    /// SHM dependency handle; isolated lease tables can point at their own pool.
    shm_ctx: *shm.ShmContext = &shm.default_context,
};

pub var default_lease_context: UdpLeaseContext = .{};

fn noteQuarantine(slot: u32) void {
    const previous = swallowed.notePrev(.udp_rx_descriptor);
    if (previous & 1023 == 0) std.log.warn("UDP RX slot {} quarantined after conflicting ownership (sampled 1/1024)", .{slot});
}

pub fn claimIn(ctx: *UdpLeaseContext, slot: u32) !*anyopaque {
    return claimWithGenerationIn(ctx, slot, null);
}

pub fn claimWithGenerationIn(ctx: *UdpLeaseContext, slot: u32, maybe_generation: ?u62) !*anyopaque {
    if (comptime @bitSizeOf(usize) < 64) return error.UnsupportedUdpLease;
    if (slot >= count) return error.UnsupportedUdpLease;

    if (ctx.shm_ctx.udp_ownership_table) |table| {
        if (maybe_generation) |gen| {
            const cell = table.cell(slot) catch return error.InvalidUdpDescriptor;
            cell.claim(gen) catch return error.UdpLeaseBusy;
        } else {
            return error.InvalidUdpDescriptor;
        }
    }

    errdefer {
        if (ctx.shm_ctx.udp_ownership_table) |table| {
            if (maybe_generation) |gen| {
                if (table.cell(slot)) |cell| {
                    cell.unclaim(gen) catch |err| {
                        std.log.warn("udp lease: rollback error: {any}", .{err});
                    };
                } else |_| {}
            }
        }
    }

    const entry = &ctx.slots[slot];
    var previous = entry.load(.acquire);
    while (true) {
        if (previous & quarantined != 0) return error.UdpLeaseBusy;
        if (previous & 3 != 0) {
            // A slot may be reallocated after release begins. Only conflicts
            // observed before that transition prove ambiguous ownership.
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
            if (maybe_generation) |gen| {
                ctx.ownership_generations[slot].store(gen, .release);
            }
            return @ptrFromInt(@as(usize, @intCast(tagged | ((generation + 1) << 32) | slot)));
        }
    }
}

// Internal copy/cleanup operations reserve the slot until it is returned.
// Unlike public leases, these reservations never escape the current call.
pub fn reserveIn(ctx: *UdpLeaseContext, slot: u32) !void {
    return reserveWithGenerationIn(ctx, slot, null);
}

pub fn reserveWithGenerationIn(ctx: *UdpLeaseContext, slot: u32, maybe_generation: ?u62) !void {
    if (slot >= count) return error.UnsupportedUdpLease;

    if (ctx.shm_ctx.udp_ownership_table) |table| {
        if (maybe_generation) |gen| {
            const cell = table.cell(slot) catch return error.InvalidUdpDescriptor;
            cell.claim(gen) catch return error.UdpLeaseBusy;
        } else {
            return error.InvalidUdpDescriptor;
        }
    }

    errdefer {
        if (ctx.shm_ctx.udp_ownership_table) |table| {
            if (maybe_generation) |gen| {
                if (table.cell(slot)) |cell| {
                    cell.unclaim(gen) catch |err| {
                        std.log.warn("udp lease: reserve rollback error: {any}", .{err});
                    };
                } else |_| {}
            }
        }
    }

    const entry = &ctx.slots[slot];
    var previous = entry.load(.acquire);
    while (true) {
        if (previous & quarantined != 0) return error.UdpLeaseBusy;
        if (previous & 3 != 0) {
            // A slot may be reallocated after release begins. Only conflicts
            // observed before that transition prove ambiguous ownership.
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
            if (maybe_generation) |gen| {
                ctx.ownership_generations[slot].store(gen, .release);
            }
            return;
        }
    }
}

pub fn releaseReservedIn(ctx: *UdpLeaseContext, slot: u32) !void {
    return releaseReservedImpl(ctx, slot, false);
}

// Port cleanup retains the descriptor under the ring lock on release failure.
pub fn releaseReservedRetainedIn(ctx: *UdpLeaseContext, slot: u32) !void {
    return releaseReservedImpl(ctx, slot, true);
}

/// A slot must stop being claimable under its previous sidecar generation
/// before it can be returned to the shared pool.
/// Failure leaves physical ownership with this process; after a crash between
/// these steps the slot requires separate quiescent recovery.
fn releaseOwnershipBeforeBuffer(ctx: *UdpLeaseContext, slot: u32) !void {
    const generation = ctx.ownership_generations[slot].load(.acquire);
    if (ctx.shm_ctx.udp_ownership_table) |table| {
        if (generation == 0) return error.InvalidUdpDescriptor;
        const cell = table.cell(slot) catch return error.InvalidUdpDescriptor;
        cell.release(@intCast(generation)) catch return error.UdpLeaseBusy;
        ctx.ownership_generations[slot].store(0, .release);
    } else if (generation != 0) {
        return error.MissingUdpOwnership;
    }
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
            try releaseOwnershipBeforeBuffer(ctx, slot);
            // If a tracked release fails after the sidecar became idle, the
            // slot stays unavailable; reusing its old descriptor is unsafe.
            ctx.shm_ctx.releaseBufferDirectChecked(slot) catch |err| {
                if (descriptor_retained and ctx.shm_ctx.udp_ownership_table == null) entry.store(state & ~@as(u64, 3), .release);
                return err;
            };
            entry.store(state & ~@as(u64, 3), .release);
            return;
        }
    }
}

// Tests explicitly discard their injected corrupt descriptor before recovery.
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
            releaseOwnershipBeforeBuffer(ctx, slot) catch return;
            ctx.shm_ctx.releaseBufferDirectChecked(slot) catch return; // retain releasing on failure
            entry.store(generation << 2, .release);
            return;
        }
    }
}

pub fn testOnlyResetIn(ctx: *UdpLeaseContext, slot: u32) void {
    if (!@import("builtin").is_test) @compileError("test-only reset");
    ctx.slots[slot].store(0, .release);
    ctx.ownership_generations[slot].store(0, .release);
}

pub fn claim(slot: u32) !*anyopaque {
    return claimIn(&default_lease_context, slot);
}

pub fn claimWithGeneration(slot: u32, maybe_generation: ?u62) !*anyopaque {
    return claimWithGenerationIn(&default_lease_context, slot, maybe_generation);
}

pub fn reserve(slot: u32) !void {
    return reserveIn(&default_lease_context, slot);
}

pub fn reserveWithGeneration(slot: u32, maybe_generation: ?u62) !void {
    return reserveWithGenerationIn(&default_lease_context, slot, maybe_generation);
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

test "udp lease: failed local claim restores queued sidecar state" {
    if (comptime @bitSizeOf(usize) < 64) return;
    const ownership = @import("zlstack_abi").udp_ownership;
    const memory = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(memory);
    const table = try ownership.Table.initialize(memory[0..try ownership.Table.requiredBytes(4)], 4, [_]u8{1} ** 16);
    const old_table = shm.default_context.udp_ownership_table;
    defer shm.default_context.udp_ownership_table = old_table;
    shm.default_context.udp_ownership_table = table;
    const slot: u32 = 1;
    const old_state = default_lease_context.slots[slot].swap((7 << 2) | active, .acq_rel);
    defer default_lease_context.slots[slot].store(old_state, .release);
    const cell = try table.cell(slot);
    const generation = try cell.begin();
    try cell.publish(generation);
    try std.testing.expectError(error.UdpLeaseBusy, claimWithGeneration(slot, generation));
    // The descriptor remains in the ring and may be claimed after the local
    // conflict has been resolved by its owner.
    try cell.claim(generation);
    try cell.release(generation);
}

test "udp lease: rejected sidecar release does not return physical slot" {
    if (comptime @bitSizeOf(usize) < 64) return;
    const ownership = @import("zlstack_abi").udp_ownership;
    const memory = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(memory);
    const table = try ownership.Table.initialize(memory[0..try ownership.Table.requiredBytes(4)], 4, [_]u8{2} ** 16);
    const saved = shm.default_context;
    defer shm.default_context = saved;
    var header = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 4;
    var refs = [_]std.atomic.Value(u32){.init(0)} ** 4;
    refs[1].store(1, .release);
    var free_stack = [_]u32{0} ** 4;
    shm.default_context.pool_header = &header;
    shm.default_context.ref_counts = &refs;
    shm.default_context.free_stack = &free_stack;
    shm.default_context.udp_ownership_table = table;
    const slot: u32 = 1;
    const old_state = default_lease_context.slots[slot].swap((7 << 2) | active, .acq_rel);
    const old_generation = default_lease_context.ownership_generations[slot].swap(1, .acq_rel);
    defer {
        default_lease_context.slots[slot].store(old_state, .release);
        default_lease_context.ownership_generations[slot].store(old_generation, .release);
    }
    // Cell is idle, so it refuses the borrowed-to-idle transition.
    const token: *anyopaque = @ptrFromInt(@as(usize, @intCast(tagged | (@as(u64, 7) << 32) | slot)));
    release(token);
    try std.testing.expectEqual(@as(u32, 1), refs[slot].load(.acquire));
    try std.testing.expectEqual(@as(u32, 0), header.free_stack_top);
}

test "udp lease: final release returns slot to shared free stack" {
    if (comptime @bitSizeOf(usize) < 64) return;
    const ownership = @import("zlstack_abi").udp_ownership;
    const memory = try std.posix.mmap(null, std.heap.page_size_min, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    defer std.posix.munmap(memory);
    const table = try ownership.Table.initialize(memory[0..try ownership.Table.requiredBytes(4)], 4, [_]u8{3} ** 16);
    const saved = shm.default_context;
    defer shm.default_context = saved;
    var header = std.mem.zeroes(shm.ShmPoolHeader);
    header.buffer_count = 4;
    var refs = [_]std.atomic.Value(u32){.init(0)} ** 4;
    refs[1].store(1, .release);
    var free_stack = [_]u32{0} ** 4;
    shm.default_context.pool_header = &header;
    shm.default_context.ref_counts = &refs;
    shm.default_context.free_stack = &free_stack;
    shm.default_context.udp_ownership_table = table;
    const slot: u32 = 1;
    const old_state = default_lease_context.slots[slot].swap(0, .acq_rel);
    const old_generation = default_lease_context.ownership_generations[slot].swap(0, .acq_rel);
    defer {
        default_lease_context.slots[slot].store(old_state, .release);
        default_lease_context.ownership_generations[slot].store(old_generation, .release);
    }
    const cell = try table.cell(slot);
    const generation = try cell.begin();
    try cell.publish(generation);
    const token = try claimWithGeneration(slot, generation);
    release(token);
    try std.testing.expectEqual(@as(u32, 0), refs[slot].load(.acquire));
    try std.testing.expectEqual(@as(u32, 1), header.free_stack_top);
    try std.testing.expectEqual(slot, free_stack[0]);
    _ = try cell.begin();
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
    ctx_a.ownership_generations[3].store(9, .release);

    try std.testing.expectEqual(@as(u64, 0), ctx_b.slots[3].load(.acquire));
    try std.testing.expectEqual(@as(u64, 0), ctx_b.ownership_generations[3].load(.acquire));
    try std.testing.expectEqual(before_default, default_lease_context.slots[3].load(.acquire));
}
