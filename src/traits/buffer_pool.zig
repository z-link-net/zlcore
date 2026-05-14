const std = @import("std");

pub const BufferPool = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize, usize) void,
        deinit: *const fn (*anyopaque) void,
        acquire: *const fn (*anyopaque) ?[]u8,
        release: *const fn (*anyopaque, []u8) void,
        getStats: *const fn (*anyopaque) BufferPoolStats,
    };

    pub fn init(self: *BufferPool, buffer_size: usize, pool_size: usize) void {
        self.vtable.init(self.ptr, buffer_size, pool_size);
    }

    pub fn deinit(self: *BufferPool) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn acquire(self: *BufferPool) ?[]u8 {
        return self.vtable.acquire(self.ptr);
    }

    pub fn release(self: *BufferPool, buffer: []u8) void {
        self.vtable.release(self.ptr, buffer);
    }

    pub fn getStats(self: *BufferPool) BufferPoolStats {
        return self.vtable.getStats(self.ptr);
    }

    /// 编译期接口校验
    pub fn isBufferPool(comptime T: type) bool {
        return @hasDecl(T, "acquire") and 
               @hasDecl(T, "release") and 
               @hasDecl(T, "getStats");
    }
};

pub const BufferPoolStats = struct {
    total_buffers: usize,
    free_buffers: usize,
    used_buffers: usize,
    hit_rate: f32,
};
