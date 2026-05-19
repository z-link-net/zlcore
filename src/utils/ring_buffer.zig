const std = @import("std");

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

        pub fn count(self: *Self) usize {
            const w = self.write_ptr.load(.monotonic);
            const r = self.read_ptr.load(.monotonic);
            return w -% r;
        }
    };
}
