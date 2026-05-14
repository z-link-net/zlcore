const std = @import("std");
const traits = @import("../traits/buffer_pool.zig");

pub const DefaultBufferPool = struct {
    buffers: [*]u8,
    free_indices: []usize,
    free_top: usize,
    buffer_size: usize,
    pool_size: usize,
    allocator: std.mem.Allocator,

    pub fn init(allocator: std.mem.Allocator, buffer_size: usize, pool_size: usize) !*DefaultBufferPool {
        const total_size = pool_size * buffer_size;
        
        // Try hugepages first
        var ptr = std.os.linux.mmap(
            null,
            total_size,
            std.os.linux.PROT{ .READ = true, .WRITE = true },
            std.os.linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true, .HUGETLB = true },
            -1,
            0,
        );
        
        if (isMmapError(ptr)) {
            ptr = std.os.linux.mmap(
                null,
                total_size,
                std.os.linux.PROT{ .READ = true, .WRITE = true },
                std.os.linux.MAP{ .TYPE = .PRIVATE, .ANONYMOUS = true },
                -1,
                0,
            );
            if (isMmapError(ptr)) return error.MmapFailed;
        }

        const self = try allocator.create(DefaultBufferPool);
        const free_indices = try allocator.alloc(usize, pool_size);
        for (0..pool_size) |i| free_indices[i] = i;

        self.* = .{
            .buffers = @as([*]u8, @ptrFromInt(ptr)),
            .free_indices = free_indices,
            .free_top = pool_size,
            .buffer_size = buffer_size,
            .pool_size = pool_size,
            .allocator = allocator,
        };
        return self;
    }

    pub fn deinit(self: *DefaultBufferPool) void {
        const total_size = self.pool_size * self.buffer_size;
        _ = std.os.linux.munmap(self.buffers, total_size);
        self.allocator.free(self.free_indices);
        self.allocator.destroy(self);
    }

    pub fn acquire(self: *DefaultBufferPool) ?[]u8 {
        if (self.free_top == 0) return null;
        self.free_top -= 1;
        const idx = self.free_indices[self.free_top];
        return self.buffers[idx * self.buffer_size .. (idx + 1) * self.buffer_size];
    }

    pub fn release(self: *DefaultBufferPool, buffer: []u8) void {
        const addr = @intFromPtr(buffer.ptr);
        const base_addr = @intFromPtr(self.buffers);
        const total_size = self.pool_size * self.buffer_size;

        if (addr < base_addr) return;

        const offset = addr - base_addr;
        if (offset >= total_size) return;
        if (offset % self.buffer_size != 0) return;
        if (self.free_top >= self.pool_size) return;

        const idx = offset / self.buffer_size;
        self.free_indices[self.free_top] = idx;
        self.free_top += 1;
    }

    pub fn getStats(self: *DefaultBufferPool) traits.BufferPoolStats {
        return .{
            .total_buffers = self.pool_size,
            .free_buffers = self.free_top,
            .used_buffers = self.pool_size - self.free_top,
            .hit_rate = 1.0, // placeholder
        };
    }

    pub fn bufferPool(self: *DefaultBufferPool) traits.BufferPool {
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

    fn isMmapError(ptr: usize) bool {
        return ptr >= @as(usize, @bitCast(@as(isize, -4095)));
    }

    fn vInit(ptr: *anyopaque, buffer_size: usize, pool_size: usize) void {
        // This is tricky because we usually want to return a result or handle allocator.
        // For the sake of the trait, we might assume it's already initialized or use a global.
        // Or we change the trait to be more flexible.
        _ = ptr; _ = buffer_size; _ = pool_size;
    }

    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    fn vAcquire(ptr: *anyopaque) ?[]u8 {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        return self.acquire();
    }

    fn vRelease(ptr: *anyopaque, buffer: []u8) void {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        self.release(buffer);
    }

    fn vGetStats(ptr: *anyopaque) traits.BufferPoolStats {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        return self.getStats();
    }
};
