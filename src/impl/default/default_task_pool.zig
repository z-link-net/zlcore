//! 默认任务池实现：基于 lock-free MPSC 有界环形队列。
//
// 使用 CAS + commit gate 实现多生产者单消费者无锁队列：
// - submit（多生产者）：CAS 原子地_claim 槽位，写入数据后通过 commit gate 有序发布
// - steal（单消费者）：仅消费者线程读取已提交的数据
// - getPendingCount：返回已提交但未消费的任务数
//
// 相比原互斥锁实现，消除了锁竞争，提升多线程提交性能
const std = @import("std");
const traits = @import("../../traits/task_pool.zig");
const swallowed = @import("../../utils/swallowed.zig");

// 默认任务池，使用 lock-free MPSC 有界环形队列
pub const DefaultTaskPool = struct {
    allocator: std.mem.Allocator,
    buffer: []traits.Task,
    mask: usize, // capacity - 1，用于快速取模
    capacity: usize,
    // 生产者侧：下一个待 claim 的槽位（多生产者通过 CAS 竞争）
    enqueue_pos: std.atomic.Value(usize),
    // 提交门控：已完全写入的最高槽位（生产者按序发布）
    commit_pos: std.atomic.Value(usize),
    // 消费者侧：下一个待读取的槽位（仅消费者修改）
    dequeue_pos: std.atomic.Value(usize),

    // 初始化任务池，容量向上取整为 2 的幂
    pub fn init(allocator: std.mem.Allocator, capacity: usize) !*DefaultTaskPool {
        const real_cap = nextPowerOf2(@max(capacity, 2));
        const self = try allocator.create(DefaultTaskPool);
        const buffer = try allocator.alloc(traits.Task, real_cap);
        self.* = .{
            .allocator = allocator,
            .buffer = buffer,
            .mask = real_cap - 1,
            .capacity = real_cap,
            .enqueue_pos = std.atomic.Value(usize).init(0),
            .commit_pos = std.atomic.Value(usize).init(0),
            .dequeue_pos = std.atomic.Value(usize).init(0),
        };
        return self;
    }

    // 销毁任务池
    pub fn deinit(self: *DefaultTaskPool) void {
        self.allocator.free(self.buffer);
        self.allocator.destroy(self);
    }

    // 提交任务到队列（多生产者安全）
    // 使用 CAS 原子地 claim 槽位，写入数据后通过 commit gate 有序发布
    pub fn submit(self: *DefaultTaskPool, task: traits.Task) !void {
        while (true) {
            const pos = self.enqueue_pos.load(.acquire);
            const dq = self.dequeue_pos.load(.acquire);
            // 检查队列是否已满（使用 wrapping 减法处理回绕）
            if (pos -% dq >= self.capacity) {
                return error.QueueFull;
            }
            // CAS：尝试原子地将 enqueue_pos 从 pos 递增到 pos + 1
            if (self.enqueue_pos.cmpxchgWeak(pos, pos + 1, .acq_rel, .monotonic) == null) {
                // CAS 成功，槽位 pos 属于当前线程
                const idx = pos & self.mask;
                self.buffer[idx] = task;
                // 等待前序生产者完成提交（确保 FIFO 顺序）
                while (self.commit_pos.load(.acquire) != pos) {
                    std.atomic.spinLoopHint();
                }
                // 发布：commit_pos 递增，消费者可以看到此槽位的数据
                self.commit_pos.store(pos + 1, .release);
                return;
            }
            // CAS 失败，重试
        }
    }

    // 从队列头部窃取任务（单消费者安全）
    // 仅读取已提交的数据，避免读到未完成写入的槽位
    pub fn steal(self: *DefaultTaskPool) ?traits.Task {
        const dq = self.dequeue_pos.load(.acquire);
        const commit = self.commit_pos.load(.acquire);
        if (dq == commit) {
            return null; // 队列为空（无已提交数据）
        }
        const idx = dq & self.mask;
        const task = self.buffer[idx];
        self.dequeue_pos.store(dq + 1, .release);
        return task;
    }

    // 返回已提交但未消费的任务数（近似值，多线程下可能略有偏差）
    pub fn getPendingCount(self: *DefaultTaskPool) usize {
        const commit = self.commit_pos.load(.acquire);
        const dq = self.dequeue_pos.load(.acquire);
        return commit -% dq;
    }

    // 返回 traits.TaskPool 接口（虚表模式）
    pub fn taskPool(self: *DefaultTaskPool) traits.TaskPool {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .submit = vSubmit,
                .steal = vSteal,
                .getPendingCount = vGetPendingCount,
            },
        };
    }

    // 将容量向上取整为 2 的幂
    fn nextPowerOf2(n: usize) usize {
        if (n <= 1) return 2;
        var v = n - 1;
        v |= v >> 1;
        v |= v >> 2;
        v |= v >> 4;
        v |= v >> 8;
        v |= v >> 16;
        if (@sizeOf(usize) > 4) v |= v >> 32;
        return v + 1;
    }

    // vtable：初始化任务池（no-op，已有 init 构造函数）
    fn vInit(ptr: *anyopaque, capacity: usize) anyerror!void {
        _ = ptr;
        _ = capacity;
    }

    // vtable：销毁任务池
    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    // vtable：提交任务
    fn vSubmit(ptr: *anyopaque, task: traits.Task) anyerror!void {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        return self.submit(task);
    }

    // vtable：窃取任务
    fn vSteal(ptr: *anyopaque) ?traits.Task {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        return self.steal();
    }

    // vtable：获取待处理任务数
    fn vGetPendingCount(ptr: *anyopaque) usize {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        return self.getPendingCount();
    }
};

// ============================================================================
// 测试
// ============================================================================

const testing = std.testing;

test "default_task_pool: DefaultTaskPool submit/steal basic" {
    var pool = try DefaultTaskPool.init(testing.allocator, 16);
    defer pool.deinit();

    const cb: *const fn (*anyopaque, []const u8) void = struct {
        fn run(_: *anyopaque, _: []const u8) void {}
    }.run;

    var data: [4]u8 = .{ 1, 2, 3, 4 };
    try pool.submit(.{ .id = 1, .data = data[0..], .callback = cb });

    const task = pool.steal() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u64, 1), task.id);
    try testing.expectEqual(@as(usize, 0), pool.getPendingCount());
}

test "default_task_pool: DefaultTaskPool steal from empty returns null" {
    var pool = try DefaultTaskPool.init(testing.allocator, 16);
    defer pool.deinit();

    try testing.expect(pool.steal() == null);
    try testing.expectEqual(@as(usize, 0), pool.getPendingCount());
}

test "default_task_pool: DefaultTaskPool queue full returns error" {
    var pool = try DefaultTaskPool.init(testing.allocator, 4);
    defer pool.deinit();

    const cb: *const fn (*anyopaque, []const u8) void = struct {
        fn run(_: *anyopaque, _: []const u8) void {}
    }.run;

    var data: [4]u8 = .{ 0, 0, 0, 0 };
    // 容量 4，可放入 4 个任务
    try pool.submit(.{ .id = 1, .data = data[0..], .callback = cb });
    try pool.submit(.{ .id = 2, .data = data[0..], .callback = cb });
    try pool.submit(.{ .id = 3, .data = data[0..], .callback = cb });
    try pool.submit(.{ .id = 4, .data = data[0..], .callback = cb });
    // 第 5 个应该失败
    try testing.expectError(error.QueueFull, pool.submit(.{ .id = 5, .data = data[0..], .callback = cb }));
}

test "default_task_pool: DefaultTaskPool FIFO order" {
    var pool = try DefaultTaskPool.init(testing.allocator, 16);
    defer pool.deinit();

    const cb: *const fn (*anyopaque, []const u8) void = struct {
        fn run(_: *anyopaque, _: []const u8) void {}
    }.run;

    var data: [4]u8 = .{ 0, 0, 0, 0 };
    for (1..6) |i| {
        try pool.submit(.{ .id = @intCast(i), .data = data[0..], .callback = cb });
    }

    for (1..6) |i| {
        const task = pool.steal() orelse return error.TestUnexpectedResult;
        try testing.expectEqual(@as(u64, @intCast(i)), task.id);
    }
    try testing.expect(pool.steal() == null);
}

test "default_task_pool: DefaultTaskPool concurrent submit single steal" {
    var pool = try DefaultTaskPool.init(testing.allocator, 1024);
    defer pool.deinit();

    const cb: *const fn (*anyopaque, []const u8) void = struct {
        fn run(_: *anyopaque, _: []const u8) void {}
    }.run;

    const num_threads = 4;
    const tasks_per_thread = 100;
    var threads: [num_threads]std.Thread = undefined;

    for (&threads, 0..) |*t, ti| {
        t.* = try std.Thread.spawn(.{}, struct {
            fn run(p: *DefaultTaskPool, thread_id: usize) void {
                var data: [8]u8 = undefined;
                for (0..tasks_per_thread) |i| {
                    data[0] = @intCast(thread_id);
                    data[1] = @intCast(i);
                    p.submit(.{
                        .id = @as(u64, thread_id) * 1000 + i,
                        .data = data[0..],
                        .callback = cb,
                    }) catch {
                        swallowed.note(.task_submit);
                    };
                }
            }
        }.run, .{ pool, ti });
    }

    for (threads) |t| t.join();

    // 消费所有任务
    var count: usize = 0;
    while (pool.steal()) |_| {
        count += 1;
    }
    try testing.expectEqual(@as(usize, num_threads * tasks_per_thread), count);
}
