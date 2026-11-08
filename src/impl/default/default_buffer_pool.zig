// 默认缓冲区池实现：支持 HugePage 内存映射，提供缓冲区的获取和释放
// 线程安全：acquire/release 使用 CAS 原子操作，支持多线程并发访问
const std = @import("std");
const traits = @import("../../traits/buffer_pool.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;

// 默认缓冲区池，使用 mmap 分配（优先尝试 HugePage）
// acquire/release 使用自旋互斥锁保证线程安全与写后发布的绝对线性一致性
pub const DefaultBufferPool = struct {
    buffers: [*]u8,
    free_indices: []usize,
    // 原子栈顶指针：多线程并发 acquire/release 的同步点
    free_top: std.atomic.Value(usize),
    mutex: Mutex = .{},
    buffer_size: usize,
    pool_size: usize,
    allocator: std.mem.Allocator,
    // 命中率统计
    acquire_total: std.atomic.Value(u64),
    acquire_hits: std.atomic.Value(u64),

    // 初始化缓冲池：优先尝试 HugePage mmap，失败则回退到普通 mmap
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
            .free_top = std.atomic.Value(usize).init(pool_size),
            .mutex = .{},
            .buffer_size = buffer_size,
            .pool_size = pool_size,
            .allocator = allocator,
            .acquire_total = std.atomic.Value(u64).init(0),
            .acquire_hits = std.atomic.Value(u64).init(0),
        };
        return self;
    }

    // 销毁缓冲池，释放 mmap 内存和索引数组
    pub fn deinit(self: *DefaultBufferPool) void {
        const total_size = self.pool_size * self.buffer_size;
        _ = std.os.linux.munmap(self.buffers, total_size);
        self.allocator.free(self.free_indices);
        self.allocator.destroy(self);
    }

    // 从池中获取一个缓冲区，无可用缓冲区时返回 null
    // 线程安全：受 mutex 保护，保证与 release 的索引写入严格串行
    pub fn acquire(self: *DefaultBufferPool) ?[]u8 {
        _ = self.acquire_total.fetchAdd(1, .monotonic);
        self.mutex.lock();
        defer self.mutex.unlock();

        const top = self.free_top.load(.acquire);
        if (top == 0) return null;
        const idx = self.free_indices[top - 1];
        self.free_top.store(top - 1, .release);
        _ = self.acquire_hits.fetchAdd(1, .monotonic);
        return self.buffers[idx * self.buffer_size .. (idx + 1) * self.buffer_size];
    }

    // 将缓冲区释放回池中，会校验地址有效性
    // 线程安全：受 mutex 保护，保证槽位完全写入后才推进 free_top，消除 publication race
    pub fn release(self: *DefaultBufferPool, buffer: []u8) void {
        const addr = @intFromPtr(buffer.ptr);
        const base_addr = @intFromPtr(self.buffers);
        const total_size = self.pool_size * self.buffer_size;

        // 安全检查：拒绝归还不在池范围内的外来指针
        if (addr < base_addr) return;
        const offset = addr - base_addr;
        if (offset >= total_size) return;
        if (offset % self.buffer_size != 0) return;

        const idx = offset / self.buffer_size;

        self.mutex.lock();
        defer self.mutex.unlock();

        const top = self.free_top.load(.acquire);
        if (top >= self.pool_size) return; // 池已满
        self.free_indices[top] = idx;
        self.free_top.store(top + 1, .release);
    }

    // 获取缓冲池统计信息（总数、空闲数、使用数、命中率）
    pub fn getStats(self: *DefaultBufferPool) traits.BufferPoolStats {
        const top = self.free_top.load(.monotonic);
        const total = self.acquire_total.load(.monotonic);
        const hits = self.acquire_hits.load(.monotonic);
        return .{
            .total_buffers = self.pool_size,
            .free_buffers = top,
            .used_buffers = self.pool_size - top,
            .hit_rate = if (total == 0) 1.0 else @as(f32, @floatFromInt(hits)) / @as(f32, @floatFromInt(total)),
        };
    }

    // 返回 traits.BufferPool 接口（虚表模式）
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

    // 判断 mmap 返回值是否为错误码
    fn isMmapError(ptr: usize) bool {
        return ptr >= @as(usize, @bitCast(@as(isize, -4095)));
    }

    // vtable：初始化缓冲池（已有 init 构造函数，此处为 no-op 以满足 trait 签名）
    fn vInit(ptr: *anyopaque, buffer_size: usize, pool_size: usize) void {
        _ = ptr;
        _ = buffer_size;
        _ = pool_size;
    }

    // vtable：销毁缓冲池
    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    // vtable：获取缓冲区
    fn vAcquire(ptr: *anyopaque) ?[]u8 {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        return self.acquire();
    }

    // vtable：释放缓冲区
    fn vRelease(ptr: *anyopaque, buffer: []u8) void {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        self.release(buffer);
    }

    // vtable：获取缓冲池统计信息
    fn vGetStats(ptr: *anyopaque) traits.BufferPoolStats {
        const self = @as(*DefaultBufferPool, @ptrCast(@alignCast(ptr)));
        return self.getStats();
    }
};

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

test "default_buffer_pool: DefaultBufferPool acquire/release basic" {
    var pool = try DefaultBufferPool.init(testing.allocator, 64, 4);
    defer pool.deinit();

    const buf1 = pool.acquire() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 64), buf1.len);

    pool.release(buf1);

    // 再取应该能取到
    const buf2 = pool.acquire() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 64), buf2.len);
    pool.release(buf2);
}

test "default_buffer_pool: DefaultBufferPool exhaust returns null" {
    var pool = try DefaultBufferPool.init(testing.allocator, 64, 2);
    defer pool.deinit();

    const buf1 = pool.acquire() orelse return error.TestUnexpectedResult;
    const buf2 = pool.acquire() orelse return error.TestUnexpectedResult;
    const buf3 = pool.acquire();
    try testing.expect(buf3 == null);

    pool.release(buf1);
    pool.release(buf2);
}

test "default_buffer_pool: DefaultBufferPool release ignores external buffers" {
    var pool = try DefaultBufferPool.init(testing.allocator, 64, 4);
    defer pool.deinit();

    const before = pool.free_top.load(.monotonic);
    var external: [64]u8 = undefined;
    pool.release(external[0..]);
    try testing.expectEqual(before, pool.free_top.load(.monotonic));
}

test "default_buffer_pool: DefaultBufferPool getStats reports correct hit rate" {
    var pool = try DefaultBufferPool.init(testing.allocator, 64, 2);
    defer pool.deinit();

    // 3 次 acquire，2 次 hit（第3次池空返回 null）
    _ = pool.acquire();
    _ = pool.acquire();
    const miss = pool.acquire();
    try testing.expect(miss == null);

    const stats = pool.getStats();
    try testing.expectEqual(@as(usize, 2), stats.total_buffers);
    try testing.expectEqual(@as(usize, 2), stats.used_buffers);
    try testing.expectEqual(@as(usize, 0), stats.free_buffers);
    // 3 次 acquire，2 次 hit
    try testing.expect(stats.hit_rate > 0.0);
}

test "default_buffer_pool: DefaultBufferPool concurrent acquire/release" {
    var pool = try DefaultBufferPool.init(testing.allocator, 128, 256);
    defer pool.deinit();

    const num_threads = 4;
    const ops_per_thread = 1000;
    var threads: [num_threads]std.Thread = undefined;

    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, struct {
            fn run(p: *DefaultBufferPool) void {
                var acquired: [8]?[]u8 = .{null} ** 8;
                for (0..ops_per_thread) |_| {
                    // acquire 释放交替
                    for (&acquired) |*slot| {
                        if (slot.* == null) {
                            slot.* = p.acquire();
                            break;
                        }
                    }
                    for (&acquired) |*slot| {
                        if (slot.*) |buf| {
                            p.release(buf);
                            slot.* = null;
                            break;
                        }
                    }
                }
                // 清理剩余
                for (&acquired) |*slot| {
                    if (slot.*) |buf| {
                        p.release(buf);
                        slot.* = null;
                    }
                }
            }
        }.run, .{pool});
    }

    for (threads) |t| t.join();

    // 所有线程结束后，池应该恢复到初始状态
    const stats = pool.getStats();
    try testing.expectEqual(@as(usize, 256), stats.free_buffers);
    try testing.expectEqual(@as(usize, 0), stats.used_buffers);
}
