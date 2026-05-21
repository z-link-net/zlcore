const std = @import("std");
const traits = @import("../traits/worker.zig");
const el_traits = @import("../traits/event_loop.zig");
const bp_traits = @import("../traits/buffer_pool.zig");
const tp_traits = @import("../traits/task_pool.zig");
const el_impl = @import("default_event_loop.zig");
const bp_impl = @import("default_buffer_pool.zig");
const tp_impl = @import("default_task_pool.zig");

pub const DefaultWorker = struct {
    id: usize,
    cpu_id: usize,
    allocator: std.mem.Allocator,
    event_loop: el_impl.DefaultEventLoop,
    rx_pool: *bp_impl.DefaultBufferPool,
    tx_pool: *bp_impl.DefaultBufferPool,
    task_pool: *tp_impl.DefaultTaskPool,
    running: std.atomic.Value(bool) = std.atomic.Value(bool).init(true),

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

    pub fn run(self: *DefaultWorker) !void {
        while (self.running.load(.monotonic)) {
            _ = try self.event_loop.wait(100);
            while (self.event_loop.reap()) |_| {
                // Default implementation does nothing with events
            }
        }
    }

    pub fn stop(self: *DefaultWorker) void {
        self.running.store(false, .monotonic);
    }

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

    fn vInit(ptr: *anyopaque, cpu_id: usize, capacity: usize) anyerror!void {
        _ = ptr; _ = cpu_id; _ = capacity;
    }

    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    fn vRun(ptr: *anyopaque) anyerror!void {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.run();
    }

    fn vStop(ptr: *anyopaque) void {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        self.stop();
    }

    fn vGetEventLoop(ptr: *anyopaque) el_traits.EventLoop {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.event_loop.eventLoop();
    }

    fn vGetBufferPool(ptr: *anyopaque, rx: bool) bp_traits.BufferPool {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return if (rx) self.rx_pool.bufferPool() else self.tx_pool.bufferPool();
    }

    fn vGetTaskPool(ptr: *anyopaque) tp_traits.TaskPool {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.task_pool.taskPool();
    }

    fn vGetId(ptr: *anyopaque) usize {
        const self = @as(*DefaultWorker, @ptrCast(@alignCast(ptr)));
        return self.id;
    }
};
