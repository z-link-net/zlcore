//! @deprecated P3-22: 早期内核无预分配分配器包装实现。
// 归档状态：默认不编入编译图（需 -Denable_deprecated_direct=true 才编入）。
// 生产环境使用 default_buffer_pool 或 zlstack 共享内存池。
// 保留此文件仅供历史参考，禁止在生产代码中新增引用。
const std = @import("std");
const traits = @import("../../traits/buffer_pool.zig");

// 内核缓冲区池，每次 acquire 直接从系统分配器分配内存
pub const KernelBufferPool = struct {
    allocator: std.mem.Allocator,
    buffer_size: usize,

    // 初始化内核缓冲区池
    pub fn init(allocator: std.mem.Allocator, buffer_size: usize, pool_size: usize) KernelBufferPool {
        _ = pool_size;
        return .{
            .allocator = allocator,
            .buffer_size = buffer_size,
        };
    }

    // 从系统分配器获取一个缓冲区
    pub fn acquire(self: *KernelBufferPool) ?[]u8 {
        return self.allocator.alloc(u8, self.buffer_size) catch null;
    }

    // 释放缓冲区回系统分配器
    pub fn release(self: *KernelBufferPool, buffer: []u8) void {
        self.allocator.free(buffer);
    }

    // 返回 traits.BufferPool 接口（虚表模式）
    pub fn bufferPool(self: *KernelBufferPool) traits.BufferPool {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .acquire = vAcquire,
                .release = vRelease,
                .getStats = vGetStats,
            },
        };
    }

    fn vInit(ptr: *anyopaque, buf_size: usize, pool_size: usize) void {
        _ = ptr;
        _ = buf_size;
        _ = pool_size;
    }

    fn vDeinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    // vtable：获取缓冲区
    fn vAcquire(ptr: *anyopaque) ?[]u8 {
        const self = @as(*KernelBufferPool, @ptrCast(@alignCast(ptr)));
        return self.acquire();
    }

    fn vRelease(ptr: *anyopaque, buffer: []u8) void {
        const self = @as(*KernelBufferPool, @ptrCast(@alignCast(ptr)));
        self.release(buffer);
    }

    // vtable：获取统计信息
    fn vGetStats(ptr: *anyopaque) traits.BufferPoolStats {
        _ = ptr;
        return .{
            .total_buffers = 0,
            .free_buffers = 0,
            .used_buffers = 0,
            .hit_rate = 0,
        };
    }
};
