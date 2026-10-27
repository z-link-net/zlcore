// 默认 Worker 实现：包含事件循环、发送/接收缓冲池和任务池
const std = @import("std");
const traits = @import("../../traits/worker.zig");
const el_traits = @import("../../traits/event_loop.zig");
const bp_traits = @import("../../traits/buffer_pool.zig");
const tp_traits = @import("../../traits/task_pool.zig");
const el_impl = @import("default_event_loop.zig");
const bp_impl = @import("default_buffer_pool.zig");
const tp_impl = @import("default_task_pool.zig");

// 默认 Worker 结构体，包含事件循环、缓冲池和任务池
pub const DefaultWorker = struct {
    id: usize,
    cpu_id: usize,
    allocator: std.mem.Allocator,
    event_loop: el_impl.DefaultEventLoop,
    rx_pool: *bp_impl.DefaultBufferPool,
    tx_pool: *bp_impl.DefaultBufferPool,
    task_pool: *tp_impl.DefaultTaskPool,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),

    // 初始化 Worker，创建事件循环、接收/发送缓冲池和任务池
    pub fn init(allocator: std.mem.Allocator, cpu_id: usize, capacity: usize) !*DefaultWorker {
        const self = try allocator.create(DefaultWorker);
        self.* = .{
            .id = cpu_id,
            .cpu_id = cpu_id,
            .allocator = allocator,
            .event_loop = try el_impl.DefaultEventLoop.init(cpu_id),
            .rx_pool = try bp_impl.DefaultBufferPool.init(allocator, 4096, capacity),
            .tx_pool = try bp_impl.DefaultBufferPool.init(allocator, 4096, capacity),
            .task_pool = try tp_impl.DefaultTaskPool.init(allocator, capacity),
        };
        return self;
    }

    pub fn deinit(self: *DefaultWorker) void {
        self.rx_pool.deinit();
        self.tx_pool.deinit();
        self.task_pool.deinit();
        self.allocator.destroy(self);
    }

    // 运行 Worker 主循环，不断等待事件并处理
    pub fn run(self: *DefaultWorker) !void {
        while (self.running.load(.monotonic)) {
            _ = try self.event_loop.wait(100);
            while (self.event_loop.reap()) |_| {
                // Default implementation does nothing with events
            }
        }
    }

    // 停止 Worker 主循环
    pub fn stop(self: *DefaultWorker) void {
        self.running.store(false, .monotonic);
    }

    // 返回 traits.Worker 接口（虚表模式）
    pub fn worker(self: *DefaultWorker) traits.Worker {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .run = vRun,
                .stop = vStop,
                .getEventLoop = vGetEventLoop,
                .getBufferPool = vGetBufferPool,
                .getTaskPool = vGetTaskPool,
                .getId = vGetId,
            },
        };
    }

    // vtable：初始化 Worker
    fn vInit(ptr: *anyopaque, cpu_id: usize, capacity: usize) anyerror!void {
        _ = ptr;
        _ = cpu_id;
        _ = capacity;
    }

    // vtable：销毁 Worker
    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    // vtable：运行 Worker 主循环
    fn vRun(ptr: *anyopaque) anyerror!void {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.run();
    }

    // vtable：停止 Worker
    fn vStop(ptr: *anyopaque) void {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        self.stop();
    }

    // vtable：获取事件循环接口
    fn vGetEventLoop(ptr: *anyopaque) el_traits.EventLoop {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.event_loop.eventLoop();
    }

    // vtable：获取缓冲池接口（rx 为 true 时返回接收池，否则返回发送池）
    fn vGetBufferPool(ptr: *anyopaque, rx: bool) bp_traits.BufferPool {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return if (rx) self.rx_pool.bufferPool() else self.tx_pool.bufferPool();
    }

    // vtable：获取任务池接口
    fn vGetTaskPool(ptr: *anyopaque) tp_traits.TaskPool {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.task_pool.taskPool();
    }

    // vtable：获取 Worker ID
    fn vGetId(ptr: *anyopaque) usize {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.id;
    }
};
