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

            // 重复归还保护：同一对象二次入栈会让 free_stack 出现重复索引，
            // 之后两次 acquire 会返回同一对象（别名），导致两个连接共享上下文。
            // release 不在热路径，线性扫描的 O(n) 成本可接受。
            for (self.free_stack[0..self.free_top]) |existing| {
                if (existing == idx) return;
            }
            
            self.free_stack[self.free_top] = idx;
            self.free_top += 1;
        }
    };
}

test "TcpConnPool acquire/release round-trip rejects duplicate release" {
    const allocator = std.testing.allocator;
    var pool = try TcpConnPool(u32).init(allocator, 2);
    defer pool.deinit(allocator);

    const a = pool.acquire().?;
    const b = pool.acquire().?;
    try std.testing.expect(a != b);
    try std.testing.expect(pool.acquire() == null);

    pool.release(a);
    pool.release(a); // 重复归还必须被忽略

    const c = pool.acquire().?;
    try std.testing.expect(c == a);
    // 若重复归还生效，这里会再次拿到 a，造成两个持有者指向同一对象
    try std.testing.expect(pool.acquire() == null);

    pool.release(c);
    pool.release(b);
    try std.testing.expect(pool.acquire() != null);
}
