const std = @import("std");
const traits = @import("../traits/task_pool.zig");
const Mutex = @import("../utils/mutex.zig").Mutex;

pub const DefaultTaskPool = struct {
    allocator: std.mem.Allocator,
    tasks: std.ArrayList(traits.Task),
    mutex: Mutex,


    pub fn init(allocator: std.mem.Allocator, capacity: usize) !*DefaultTaskPool {
        const self = try allocator.create(DefaultTaskPool);
        self.* = .{
            .allocator = allocator,
            .tasks = try std.ArrayList(traits.Task).initCapacity(allocator, capacity),
            .mutex = .{},
        };
        return self;
    }

    pub fn deinit(self: *DefaultTaskPool) void {
        self.tasks.deinit();
        self.allocator.destroy(self);
    }

    pub fn submit(self: *DefaultTaskPool, task: traits.Task) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        try self.tasks.append(task);
    }

    pub fn steal(self: *DefaultTaskPool) ?traits.Task {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.tasks.items.len == 0) return null;
        // swapRemove(0) 是 O(1)：将末尾元素移到索引 0，避免 O(n) 移位
        return self.tasks.swapRemove(0);
    }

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

    fn vInit(ptr: *anyopaque, capacity: usize) anyerror!void {
        _ = ptr; _ = capacity;
    }

    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    fn vSubmit(ptr: *anyopaque, task: traits.Task) anyerror!void {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        return self.submit(task);
    }

    fn vSteal(ptr: *anyopaque) ?traits.Task {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        return self.steal();
    }

    fn vGetPendingCount(ptr: *anyopaque) usize {
        const self = @as(*DefaultTaskPool, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();
        return self.tasks.items.len;
    }
};
