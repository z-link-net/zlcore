const std = @import("std");

/// 现代 CPU 典型的缓存行大小 (64 字节)
pub const CACHE_LINE_SIZE = 64;

/// 强制缓存行对齐的包装器
pub fn CacheAligned(comptime T: type) type {
    return struct {
        data: T,
        // 自动计算并填充
        _padding: [computePadding(T)]u8 = undefined,

        fn computePadding(comptime Type: type) usize {
            const size = @sizeOf(Type);
            if (size >= CACHE_LINE_SIZE) return 0;
            return CACHE_LINE_SIZE - size;
        }
    };
}
