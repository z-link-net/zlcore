// 缓存行对齐工具，提供缓存行大小常量和对齐包装类型
// 用于在多核场景下避免伪共享（False Sharing）导致的性能问题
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
