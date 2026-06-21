// 默认任务池实现：基于互斥锁保护的 ArrayList，支持提交和窃取任务
const std = @import("std");
const traits = @import("../../traits/task_pool.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;

// 默认任务池，使用互斥锁保护任务队列
pub const DefaultTaskPool = struct {
    allocator: std.mem.Allocator,
    tasks: std.ArrayList(traits.Task),
    mutex: Mutex,


    // 初始化任务池，预分配指定容量
    pub fn init(allocator: std.mem.Allocator, capacity: usize) !*DefaultTaskPool {
        const self = try allocator.create(DefaultTaskPool);
        self.* = .{
            .allocator = allocator,
            .tasks = try std.ArrayList(traits.Task).initCapacity(allocator, capacity),
            .mutex = .{},
        };
        return self;
    }

    // 销毁任务池
    pub fn deinit(self: *DefaultTaskPool) void {
        self.tasks.deinit();
        self.allocator.destroy(self);
    }

    // 提交任务到队列尾部
    pub fn submit(self: *DefaultTaskPool, task: traits.Task) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        try self.tasks.append(task);
    }

    // 从队列头部窃取任务（使用 swapRemove O(1) 操作）
    pub fn steal(self: *DefaultTaskPool) ?traits.Task {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.tasks.items.len == 0) return null;
        // swapRemove(0) 是 O(1)：将末尾元素移到索引 0，避免 O(n) 移位
        return self.tasks.swapRemove(0);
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

    // vtable：初始化任务池
    fn vInit(ptr: *anyopaque, capacity: usize) anyerror!void {
        _ = ptr; _ = capacity;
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
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.tasks.items.len;
    }
};
