// 缓冲区池抽象接口 - 定义缓冲区的获取、释放和统计功能，用于高效管理内存缓冲区
const std = @import("std");

/// 缓冲区池抽象对象，支持缓冲区的预分配、获取和回收，减少内存分配开销
pub const BufferPool = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize, usize) void,      // 初始化缓冲区池，指定缓冲区大小和池容量
        deinit: *const fn (*anyopaque) void,                    // 销毁缓冲区池，释放所有缓冲区内存
        acquire: *const fn (*anyopaque) ?[]u8,                 // 从池中获取一个缓冲区，池空时返回 null
        release: *const fn (*anyopaque, []u8) void,            // 将缓冲区归还到池中
        getStats: *const fn (*anyopaque) BufferPoolStats,      // 获取缓冲区池的统计信息
    };

    /// 初始化缓冲区池
    pub fn init(self: *BufferPool, buffer_size: usize, pool_size: usize) void {
        self.vtable.init(self.ptr, buffer_size, pool_size);
    }

    /// 销毁缓冲区池
    pub fn deinit(self: *BufferPool) void {
        self.vtable.deinit(self.ptr);
    }

    /// 从池中获取一个缓冲区，没有可用缓冲区时返回 null
    pub fn acquire(self: *BufferPool) ?[]u8 {
        return self.vtable.acquire(self.ptr);
    }

    /// 将使用完的缓冲区归还到池中
    pub fn release(self: *BufferPool, buffer: []u8) void {
        self.vtable.release(self.ptr, buffer);
    }

    /// 获取缓冲区池的统计信息（总数、空闲数、使用数、命中率）
    pub fn getStats(self: *BufferPool) BufferPoolStats {
        return self.vtable.getStats(self.ptr);
    }

    /// 编译时检查类型 T 是否符合缓冲区池接口
    pub fn isBufferPool(comptime T: type) bool {
        return @hasDecl(T, "acquire") and
               @hasDecl(T, "release") and
               @hasDecl(T, "getStats");
    }
};

/// 缓冲区池统计信息
pub const BufferPoolStats = struct {
    total_buffers: usize,    // 缓冲区总数
    free_buffers: usize,     // 空闲缓冲区数量
    used_buffers: usize,     // 已使用缓冲区数量
    hit_rate: f32,           // 缓冲区获取命中率
};