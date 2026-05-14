const std = @import("std");
const event_loop = @import("event_loop.zig");
const buffer_pool = @import("buffer_pool.zig");
const task_pool = @import("task_pool.zig");

pub const Worker = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize, usize) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        run: *const fn (*anyopaque) anyerror!void,
        stop: *const fn (*anyopaque) void,
        getEventLoop: *const fn (*anyopaque) event_loop.EventLoop,
        getBufferPool: *const fn (*anyopaque, bool) buffer_pool.BufferPool, // bool for RX/TX or similar
        getTaskPool: *const fn (*anyopaque) task_pool.TaskPool,
        getId: *const fn (*anyopaque) usize,
    };

    pub fn init(self: *Worker, cpu_id: usize, capacity: usize) !void {
        return self.vtable.init(self.ptr, cpu_id, capacity);
    }

    pub fn deinit(self: *Worker) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn run(self: *Worker) !void {
        return self.vtable.run(self.ptr);
    }

    pub fn stop(self: *Worker) void {
        self.vtable.stop(self.ptr);
    }

    pub fn getEventLoop(self: *Worker) event_loop.EventLoop {
        return self.vtable.getEventLoop(self.ptr);
    }

    pub fn getBufferPool(self: *Worker, rx: bool) buffer_pool.BufferPool {
        return self.vtable.getBufferPool(self.ptr, rx);
    }

    pub fn getTaskPool(self: *Worker) task_pool.TaskPool {
        return self.vtable.getTaskPool(self.ptr);
    }

    pub fn getId(self: *Worker) usize {
        return self.vtable.getId(self.ptr);
    }
};
