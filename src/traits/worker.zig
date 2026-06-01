// Worker 抽象接口 - 定义工作线程的核心操作，包括事件循环、缓冲池、任务池管理等
const std = @import("std");
const event_loop = @import("event_loop.zig");
const buffer_pool = @import("buffer_pool.zig");
const task_pool = @import("task_pool.zig");

/// Worker 抽象对象，每个 Worker 绑定一个 CPU 核心，拥有独立的事件循环、缓冲池和任务池
pub const Worker = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize, usize) anyerror!void,          // 初始化 Worker，指定 CPU ID 和容量
        deinit: *const fn (*anyopaque) void,                                 // 销毁 Worker
        run: *const fn (*anyopaque) anyerror!void,                          // 启动 Worker 的事件处理循环
        stop: *const fn (*anyopaque) void,                                   // 停止 Worker
        getEventLoop: *const fn (*anyopaque) event_loop.EventLoop,           // 获取 Worker 的事件循环
        getBufferPool: *const fn (*anyopaque, bool) buffer_pool.BufferPool, // 获取 Worker 的缓冲池（rx=true 为接收池）
        getTaskPool: *const fn (*anyopaque) task_pool.TaskPool,              // 获取 Worker 的任务池
        getId: *const fn (*anyopaque) usize,                                 // 获取 Worker 的唯一标识
    };

    /// 初始化 Worker，绑定到指定 CPU 核心
    pub fn init(self: *Worker, cpu_id: usize, capacity: usize) !void {
        return self.vtable.init(self.ptr, cpu_id, capacity);
    }

    /// 销毁 Worker
    pub fn deinit(self: *Worker) void {
        self.vtable.deinit(self.ptr);
    }

    /// 启动 Worker 的主事件循环
    pub fn run(self: *Worker) !void {
        return self.vtable.run(self.ptr);
    }

    /// 停止 Worker
    pub fn stop(self: *Worker) void {
        self.vtable.stop(self.ptr);
    }

    /// 获取关联的事件循环
    pub fn getEventLoop(self: *Worker) event_loop.EventLoop {
        return self.vtable.getEventLoop(self.ptr);
    }

    /// 获取缓冲池，rx=true 返回接收缓冲池，rx=false 返回发送缓冲池
    pub fn getBufferPool(self: *Worker, rx: bool) buffer_pool.BufferPool {
        return self.vtable.getBufferPool(self.ptr, rx);
    }

    /// 获取关联的任务池
    pub fn getTaskPool(self: *Worker) task_pool.TaskPool {
        return self.vtable.getTaskPool(self.ptr);
    }

    /// 获取 Worker 的 ID
    pub fn getId(self: *Worker) usize {
        return self.vtable.getId(self.ptr);
    }
};