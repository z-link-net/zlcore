//! 无锁单生产者单消费者（SPSC）环形缓冲区，基于原子操作实现高性能无等待并发。
// 容量必须为 2 的幂，利用位运算替代取模，读写指针分别对齐到缓存行以避免伪共享
const std = @import("std");
const swallowed = @import("swallowed.zig");

/// 高性能无锁无 CAS 的单生产单消费环形缓冲区 (Utils)
pub fn SpscRing(comptime T: type, comptime capacity: usize) type {
    comptime {
        if (!std.math.isPowerOfTwo(capacity)) {
            @compileError("SpscRing 容量必须是 2 的幂，以便进行位运算取模");
        }
    }

    return struct {
        const Self = @This();
        const Mask = capacity - 1;

        // 数据缓冲区
        buffer: [capacity]T = undefined,

        // 关键：将读写指针分别对齐到 Cache Line (通常是 64 字节)
        write_ptr: std.atomic.Value(usize) align(64) = std.atomic.Value(usize).init(0),
        read_ptr: std.atomic.Value(usize) align(64) = std.atomic.Value(usize).init(0),

        // 初始化环形缓冲区，返回一个空实例
        pub fn init() Self {
            return Self{};
        }

        /// 生产者尝试推入数据
        pub fn push(self: *Self, data: T) bool {
            const w = self.write_ptr.load(.monotonic);
            const r = self.read_ptr.load(.acquire);

            if (w -% r >= capacity) return false;

            self.buffer[w & Mask] = data;
            self.write_ptr.store(w +% 1, .release);
            return true;
        }

        /// 消费者尝试弹出数据
        pub fn pop(self: *Self) ?T {
            const r = self.read_ptr.load(.monotonic);
            const w = self.write_ptr.load(.acquire);

            if (r == w) return null;

            const data = self.buffer[r & Mask];
            self.read_ptr.store(r +% 1, .release);
            return data;
        }

        // 返回当前缓冲区中未读的元素数量
        pub fn count(self: *Self) usize {
            const w = self.write_ptr.load(.monotonic);
            const r = self.read_ptr.load(.monotonic);
            return w -% r;
        }

        /// 批量推入数据——减少原子操作开销（P2-9）。
        /// 返回实际推入的元素数量（可能小于 slice.len）。
        pub fn pushBatch(self: *Self, slice: []const T) usize {
            const w = self.write_ptr.load(.monotonic);
            const r = self.read_ptr.load(.acquire);
            const avail = capacity - (w -% r);
            const n = @min(slice.len, avail);
            for (slice[0..n], 0..) |data, i| {
                self.buffer[(w +% i) & Mask] = data;
            }
            self.write_ptr.store(w +% n, .release);
            return n;
        }

        /// 批量弹出数据——减少原子操作开销（P2-9）。
        /// 返回实际弹出的元素数量。输出写入到 out_slice[0..returned]。
        pub fn popBatch(self: *Self, out_slice: []T) usize {
            const r = self.read_ptr.load(.monotonic);
            const w = self.write_ptr.load(.acquire);
            const avail = w -% r;
            const n = @min(out_slice.len, avail);
            for (0..n) |i| {
                out_slice[i] = self.buffer[(r +% i) & Mask];
            }
            self.read_ptr.store(r +% n, .release);
            return n;
        }
    };
}

test "ring_buffer: SpscRing keeps FIFO order, rejects overflow and wraps around" {
    const testing = std.testing;
    var ring = SpscRing(u32, 4).init();

    try testing.expectEqual(@as(usize, 0), ring.count());
    try testing.expect(ring.pop() == null);

    try testing.expect(ring.push(1));
    try testing.expect(ring.push(2));
    try testing.expect(ring.push(3));
    try testing.expect(ring.push(4));
    // 满：拒绝写入且不破坏已有数据
    try testing.expect(!ring.push(5));
    try testing.expectEqual(@as(usize, 4), ring.count());

    try testing.expectEqual(@as(?u32, 1), ring.pop());
    // 环绕写：写指针越过容量边界后仍按位掩码落位
    try testing.expect(ring.push(5));

    var expected: u32 = 2;
    while (ring.pop()) |v| : (expected += 1) {
        try testing.expectEqual(expected, v);
    }
    try testing.expectEqual(@as(u32, 6), expected);
    try testing.expectEqual(@as(usize, 0), ring.count());
}

test "ring_buffer: SpscRing batch push/pop preserves FIFO order" {
    const testing = std.testing;
    var ring = SpscRing(u32, 8).init();

    // 批量推入 5 个元素
    const in_data = [_]u32{ 10, 20, 30, 40, 50 };
    const pushed = ring.pushBatch(&in_data);
    try testing.expectEqual(@as(usize, 5), pushed);
    try testing.expectEqual(@as(usize, 5), ring.count());

    // 批量弹出，out_slice 比可用元素大
    var out_data: [10]u32 = undefined;
    const popped = ring.popBatch(&out_data);
    try testing.expectEqual(@as(usize, 5), popped);
    try testing.expectEqual(@as(usize, 0), ring.count());
    for (in_data[0..5], 0..) |expected, i| {
        try testing.expectEqual(expected, out_data[i]);
    }

    // 批量推入超过容量
    const big_in = [_]u32{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    const pushed2 = ring.pushBatch(&big_in);
    try testing.expectEqual(@as(usize, 8), pushed2); // 容量只有 8

    // 批量弹出部分
    var partial: [3]u32 = undefined;
    const popped2 = ring.popBatch(&partial);
    try testing.expectEqual(@as(usize, 3), popped2);
    try testing.expectEqual(@as(u32, 1), partial[0]);
    try testing.expectEqual(@as(u32, 2), partial[1]);
    try testing.expectEqual(@as(u32, 3), partial[2]);
    try testing.expectEqual(@as(usize, 5), ring.count());
}

test "ring_buffer: SpscRing producer/consumer threads observe every element in order" {
    const testing = std.testing;
    const total: u64 = 50_000;
    const Ring = SpscRing(u64, 1024);

    const Producer = struct {
        fn run(r: *Ring) void {
            var i: u64 = 0;
            while (i < total) : (i += 1) {
                while (!r.push(i)) std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
            }
        }
    };

    var ring = Ring.init();
    const thread = try std.Thread.spawn(.{}, Producer.run, .{&ring});
    defer thread.join();

    var next: u64 = 0;
    while (next < total) {
        if (ring.pop()) |v| {
            try testing.expectEqual(next, v);
            next += 1;
        } else {
            std.Thread.yield() catch {
                swallowed.note(.thread_yield);
            };
        }
    }
    try testing.expectEqual(@as(usize, 0), ring.count());
}

test "ring_buffer: SpscRing batch push/pop handles pointer wrapping near usize.max" {
    const testing = std.testing;
    var ring = SpscRing(u32, 4).init();

    // 将指针设为接近 usize.max，验证回绕计算不 panic
    const near_max = std.math.maxInt(usize) - 1;
    ring.write_ptr.store(near_max, .monotonic);
    ring.read_ptr.store(near_max, .monotonic);

    const in_data = [_]u32{ 100, 200, 300 };
    const pushed = ring.pushBatch(&in_data);
    try testing.expectEqual(@as(usize, 3), pushed);

    var out_data: [3]u32 = undefined;
    const popped = ring.popBatch(&out_data);
    try testing.expectEqual(@as(usize, 3), popped);
    try testing.expectEqual(@as(u32, 100), out_data[0]);
    try testing.expectEqual(@as(u32, 200), out_data[1]);
    try testing.expectEqual(@as(u32, 300), out_data[2]);
}
