// 通用 TCP 连接池，基于空闲栈实现连接对象的高效分配与回收
// 通过泛型 T 支持不同应用的自定义上下文注入
const std = @import("std");

/// 通用连接对象：通过泛型 T 支持不同应用的上下文注入
pub fn TcpConn(comptime T: type) type {
    return struct {
        id: u64,
        user_ctx: *T,
        last_active: i128,
    };
}

/// 通用连接池：可复用于任何基于 TCP 的高性能应用
pub fn TcpConnPool(comptime T: type) type {
    return struct {
        const Self = @This();
        const C = TcpConn(T);
        
        conns: []C,
        free_stack: []usize,
        free_top: usize,

        // 初始化连接池，预分配 conns 数组和空闲栈
        pub fn init(allocator: std.mem.Allocator, capacity: usize) !Self {
            const conns = try allocator.alloc(C, capacity);
            const free_stack = try allocator.alloc(usize, capacity);
            for (0..capacity) |i| free_stack[i] = capacity - 1 - i;

            return Self{
                .conns = conns,
                .free_stack = free_stack,
                .free_top = capacity,
            };
        }

        // 释放连接池，回收分配的内存
        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.conns);
            allocator.free(self.free_stack);
            self.conns = &.{};
            self.free_stack = &.{};
            self.free_top = 0;
        }

        // 从空闲栈分配一个连接对象，无可用时返回 null
        pub fn acquire(self: *Self) ?*C {
            if (self.free_top == 0) return null;
            self.free_top -= 1;
            return &self.conns[self.free_stack[self.free_top]];
        }

        // 将连接对象归还空闲栈，通过指针地址计算索引
        pub fn release(self: *Self, conn: *C) void {
            const addr = @intFromPtr(conn);
            const base = @intFromPtr(self.conns.ptr);
            if (addr < base) return;
            const bytes_offset = addr - base;
            if (bytes_offset >= self.conns.len * @sizeOf(C)) return;
            if (bytes_offset % @sizeOf(C) != 0) return;
            
            const idx = bytes_offset / @sizeOf(C);
            if (self.free_top >= self.free_stack.len) return;
            
            self.free_stack[self.free_top] = idx;
            self.free_top += 1;
        }
    };
}
