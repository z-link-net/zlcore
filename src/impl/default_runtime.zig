const std = @import("std");
const traits = @import("../traits/runtime.zig");
const config_traits = @import("../traits/config.zig");
const worker_traits = @import("../traits/worker.zig");
const worker_impl = @import("default_worker.zig");
const config_impl = @import("default_config.zig");

pub const DefaultRuntime = struct {
    allocator: std.mem.Allocator,
    workers: []*worker_impl.DefaultWorker,
    config: *config_impl.DefaultConfig,

    pub fn init(allocator: std.mem.Allocator) !*DefaultRuntime {
        const self = try allocator.create(DefaultRuntime);
        self.* = .{
            .allocator = allocator,
            .workers = &.{},
            .config = undefined,
        };
        return self;
    }

    pub fn builder(allocator: std.mem.Allocator) traits.RuntimeBuilder {
        return traits.RuntimeBuilder.init(allocator);
    }

    pub fn start(self: *DefaultRuntime, cfg: config_traits.Config) !void {
        _ = cfg;
        // In reality, would create workers based on config
        const count = 1; // placeholder
        self.workers = try self.allocator.alloc(*worker_impl.DefaultWorker, count);
        for (0..count) |i| {
            self.workers[i] = try worker_impl.DefaultWorker.init(self.allocator, i, 1024);
        }
    }

    pub fn runtime(self: *DefaultRuntime) traits.Runtime {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .start = vStart,
                .stop = vStop,
                .getWorker = vGetWorker,
                .getWorkerCount = vGetWorkerCount,
                .getConfig = vGetConfig,
            },
        };
    }

    fn vInit(ptr: *anyopaque, cfg: config_traits.Config) anyerror!void {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        _ = cfg;
        self.config = try self.allocator.create(config_impl.DefaultConfig);
        self.config.* = config_impl.DefaultConfig.init(self.allocator);
    }

    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        for (self.workers) |w| w.deinit();
        self.allocator.free(self.workers);
        self.config.deinit();
        self.allocator.destroy(self.config);
        self.allocator.destroy(self);
    }

    fn vStart(ptr: *anyopaque) anyerror!void {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        // Normally would start threads here
        _ = self;
    }

    fn vStop(ptr: *anyopaque) void {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        for (self.workers) |w| w.stop();
    }

    fn vGetWorker(ptr: *anyopaque, id: usize) ?worker_traits.Worker {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        if (id >= self.workers.len) return null;
        return self.workers[id].worker();
    }

    fn vGetWorkerCount(ptr: *anyopaque) usize {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        return self.workers.len;
    }

    fn vGetConfig(ptr: *anyopaque) config_traits.Config {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        return self.config.config();
    }
};
