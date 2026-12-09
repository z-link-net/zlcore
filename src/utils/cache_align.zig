//! 缓存行对齐工具：提供缓存行大小常量和对齐包装类型，避免伪共享。
// 用于在多核场景下避免伪共享（False Sharing）导致的性能问题
const std = @import("std");

/// 现代 CPU 典型的缓存行大小 (64 字节)
pub const CACHE_LINE_SIZE = 64;

/// 强制缓存行对齐的包装器
pub fn CacheAligned(comptime T: type) type {
    return struct {
        // data 显式按缓存行对齐：仅靠尾部 padding 只能让 @sizeOf 达到 64，
        // @alignOf 仍是 T 的自然对齐，数组相邻元素依旧可能共享缓存行。
        data: T align(CACHE_LINE_SIZE),
        // 自动计算并填充，使整个结构体占满整数个缓存行
        _padding: [computePadding(T)]u8 = undefined,

        fn computePadding(comptime Type: type) usize {
            const size = @sizeOf(Type);
            if (size >= CACHE_LINE_SIZE) return 0;
            return CACHE_LINE_SIZE - size;
        }
    };
}

test "cache_align: CacheAligned pads to a full cache line and keeps cache-line alignment" {
    const Small = CacheAligned(u64);
    try std.testing.expectEqual(@as(usize, CACHE_LINE_SIZE), @sizeOf(Small));
    // 关键断言：仅 padding 不够，必须显式对齐才能避免数组元素伪共享
    try std.testing.expectEqual(@as(usize, CACHE_LINE_SIZE), @alignOf(Small));

    const Big = CacheAligned([128]u8);
    try std.testing.expectEqual(@as(usize, 128), @sizeOf(Big));
    try std.testing.expectEqual(@as(usize, CACHE_LINE_SIZE), @alignOf(Big));
}
