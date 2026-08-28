const std = @import("std");
const zabi = @import("zlstack_abi");

const ShmDescriptor = zabi.ipc.ShmDescriptor;

const ShmPoolHeader = extern struct {
    magic: u32 = 0x5A4C5350,
    version: u32 = 1,
    pool_size: u64,
    buffer_count: u32,
    buffer_size: u32,
    rx_write_index: std.atomic.Value(u64) align(64),
    rx_read_index: std.atomic.Value(u64) align(64),
    tx_write_index: std.atomic.Value(u64) align(64),
    tx_read_index: std.atomic.Value(u64) align(64),
    ring_capacity: u32 align(64),
    ring_mask: u32,
    alloc_lock: std.atomic.Value(bool) align(64),
    free_stack_top: u32,
};

pub const ShmSlot = extern struct {
    sequence: std.atomic.Value(u64) align(64),
    desc: ShmDescriptor,
};

pub var g_pool_header: ?*ShmPoolHeader = null;
pub var g_rx_ring: ?[*]ShmSlot = null;
pub var g_tx_ring: ?[*]ShmSlot = null;
pub var g_ref_counts: ?[*]std.atomic.Value(u32) = null;
pub var g_free_stack: ?[*]u32 = null;
pub var g_buffers: ?[*]u8 = null;
pub var g_buffer_count: u32 = 0;
pub var g_buffer_size: u32 = 0;

pub fn shmAllocBuffer() ?u32 {
    const header = g_pool_header orelse return null;
    const free_stack = g_free_stack orelse return null;
    const ref_counts = g_ref_counts orelse return null;

    while (header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    defer header.alloc_lock.store(false, .release);
    if (header.free_stack_top == 0) return null;
    header.free_stack_top -= 1;
    const buf_idx = free_stack[header.free_stack_top];
    if (buf_idx == 0 or buf_idx >= header.buffer_count) return null;
    ref_counts[buf_idx].store(1, .release);
    return buf_idx;
}

pub fn shmReleaseBuffer(buf_idx: u32) void {
    const header = g_pool_header orelse return;
    const free_stack = g_free_stack orelse return;
    const ref_counts = g_ref_counts orelse return;
    if (buf_idx == 0 or buf_idx >= header.buffer_count) return;

    while (true) {
        const current = ref_counts[buf_idx].load(.acquire);
        if (current == 0) return;
        if (ref_counts[buf_idx].cmpxchgWeak(current, current - 1, .acq_rel, .acquire) == null) {
            if (current != 1) return;
            while (header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
            if (header.free_stack_top < header.buffer_count - 1) {
                free_stack[header.free_stack_top] = buf_idx;
                header.free_stack_top += 1;
            }
            header.alloc_lock.store(false, .release);
            return;
        }
    }
}

pub fn txPush(desc: ShmDescriptor) bool {
    if (g_tx_ring == null or g_pool_header == null) return false;

    const ring = g_tx_ring.?;
    const header = g_pool_header.?;
    const mask = header.ring_mask;

    while (true) {
        const w = header.tx_write_index.load(.monotonic);
        const slot = &ring[w & mask];
        const seq = slot.sequence.load(.acquire);
        if (seq == w) {
            if (header.tx_write_index.cmpxchgWeak(w, w + 1, .acq_rel, .acquire) == null) {
                slot.desc = desc;
                slot.sequence.store(w + 1, .release);
                return true;
            }
            continue;
        }
        const r = header.tx_read_index.load(.monotonic);
        if (w -% r >= header.ring_capacity) return false;
        std.atomic.spinLoopHint();
    }
}

pub fn poolRxPop(out_desc: *ShmDescriptor) bool {
    if (g_rx_ring == null or g_pool_header == null) return false;

    const ring = g_rx_ring.?;
    const header = g_pool_header.?;
    const mask = header.ring_mask;

    while (true) {
        const r = header.rx_read_index.load(.monotonic);
        const slot = &ring[r & mask];
        const seq = slot.sequence.load(.acquire);

        if (seq == r + 1) {
            if (header.rx_read_index.cmpxchgWeak(r, r + 1, .acq_rel, .acquire) == null) {
                out_desc.* = slot.desc;
                slot.sequence.store(r + header.ring_capacity, .release);
                return true;
            }
            continue;
        }

        const w = header.rx_write_index.load(.monotonic);
        if (r == w) return false;

        std.atomic.spinLoopHint();
    }
}