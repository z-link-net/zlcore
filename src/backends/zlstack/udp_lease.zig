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
var slots = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** count;

fn noteQuarantine(slot: u32) void {
    const previous = swallowed.notePrev(.udp_rx_descriptor);
    if (previous & 1023 == 0) std.log.warn("UDP RX slot {} quarantined after conflicting ownership (sampled 1/1024)", .{slot});
}

pub fn claim(slot: u32) !*anyopaque {
    if (comptime @bitSizeOf(usize) < 64) return error.UnsupportedUdpLease;
    if (slot >= count) return error.UnsupportedUdpLease;
    const entry = &slots[slot];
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
            return @ptrFromInt(@as(usize, @intCast(tagged | ((generation + 1) << 32) | slot)));
        }
    }
}

// Internal copy/cleanup operations reserve the slot until it is returned.
// Unlike public leases, these reservations never escape the current call.
pub fn reserve(slot: u32) !void {
    if (slot >= count) return error.UnsupportedUdpLease;
    const entry = &slots[slot];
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
        } else return;
    }
}

pub fn releaseReserved(slot: u32) !void {
    return releaseReservedImpl(slot, false);
}

// Port cleanup retains the descriptor under the ring lock on release failure.
pub fn releaseReservedRetained(slot: u32) !void {
    return releaseReservedImpl(slot, true);
}

fn releaseReservedImpl(slot: u32, descriptor_retained: bool) !void {
    const entry = &slots[slot];
    var state = entry.load(.acquire);
    while (true) {
        std.debug.assert(state & 3 == reserved);
        const next = (state & ~@as(u64, 3)) | releasing;
        if (entry.cmpxchgWeak(state, next, .acq_rel, .acquire)) |actual| {
            state = actual;
        } else {
            if (state & quarantined != 0) return error.UdpLeaseBusy;
            // Errors precede refcount changes. Only a descriptor still held in
            // the ring can safely retry; dequeued slots stay unavailable.
            shm.shmReleaseBufferChecked(slot) catch |err| {
                if (descriptor_retained) entry.store(state & ~@as(u64, 3), .release);
                return err;
            };
            entry.store(state & ~@as(u64, 3), .release);
            return;
        }
    }
}

// Tests explicitly discard their injected corrupt descriptor before recovery.
pub fn testOnlyUnquarantine(slot: u32) void {
    if (!@import("builtin").is_test) @compileError("test-only recovery");
    const state = slots[slot].load(.acquire);
    std.debug.assert(state & quarantined != 0 and state & 3 == releasing);
    slots[slot].store(state & ~(quarantined | @as(u64, 3)), .release);
}

pub fn isTagged(handle: *anyopaque) bool {
    return (@as(u64, @intFromPtr(handle)) & tagged) != 0;
}

pub fn release(handle: *anyopaque) void {
    const value: u64 = @intFromPtr(handle);
    const slot: u32 = @truncate(value);
    if (slot >= count) return;
    const generation = (value & ~tagged) >> 32;
    if (generation == 0 or generation > max_generation) return;
    const entry = &slots[slot];
    var expected = (generation << 2) | active;
    while (true) {
        const next = (expected & ~@as(u64, 3)) | releasing;
        if (entry.cmpxchgWeak(expected, next, .acq_rel, .acquire)) |actual| {
            if (actual != expected and actual != ((generation << 2) | active | quarantined)) return;
            expected = actual;
        } else {
            if (expected & quarantined != 0) return;
            shm.shmReleaseBufferChecked(slot) catch return; // retain releasing on failure
            entry.store(generation << 2, .release);
            return;
        }
    }
}

test "udp lease: release in progress is transient, not quarantined" {
    const slot = count - 1;
    const state: u64 = (13 << 2) | releasing;
    const old = slots[slot].swap(state, .acq_rel);
    defer slots[slot].store(old, .release);
    try std.testing.expectError(error.UdpLeaseBusy, reserve(slot));
    if (@bitSizeOf(usize) >= 64) try std.testing.expectError(error.UdpLeaseBusy, claim(slot));
    try std.testing.expectEqual(state, slots[slot].load(.acquire));
}

test "udp lease: failed release after dequeue retains the slot" {
    const slot = count - 2;
    const old = slots[slot].swap(0, .acq_rel);
    defer slots[slot].store(old, .release);
    const old_header = shm.g_pool_header;
    defer shm.g_pool_header = old_header;
    shm.g_pool_header = null;
    try reserve(slot);
    try std.testing.expectError(error.MissingSharedBufferPool, releaseReserved(slot));
    try std.testing.expectError(error.UdpLeaseBusy, reserve(slot));
    if (@bitSizeOf(usize) >= 64) try std.testing.expectError(error.UdpLeaseBusy, claim(slot));
}
