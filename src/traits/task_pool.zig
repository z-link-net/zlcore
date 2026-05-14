const std = @import("std");

pub const TaskPool = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        submit: *const fn (*anyopaque, Task) anyerror!void,
        steal: *const fn (*anyopaque) ?Task,
        getPendingCount: *const fn (*anyopaque) usize,
    };

    pub fn init(self: *TaskPool, capacity: usize) !void {
        return self.vtable.init(self.ptr, capacity);
    }

    pub fn deinit(self: *TaskPool) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn submit(self: *TaskPool, task: Task) !void {
        return self.vtable.submit(self.ptr, task);
    }

    pub fn steal(self: *TaskPool) ?Task {
        return self.vtable.steal(self.ptr);
    }

    pub fn getPendingCount(self: *TaskPool) usize {
        return self.vtable.getPendingCount(self.ptr);
    }
};

pub const Task = struct {
    id: u64,
    data: []const u8,
    callback: *const fn (*anyopaque, []const u8) void,
};
