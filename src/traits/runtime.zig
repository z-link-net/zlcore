const std = @import("std");
const config = @import("config.zig");
const worker = @import("worker.zig");

pub const StackType = enum {
    kernel,
    userspace,
};

pub const Runtime = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, config.Config) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        start: *const fn (*anyopaque) anyerror!void,
        stop: *const fn (*anyopaque) void,
        getWorker: *const fn (*anyopaque, usize) ?worker.Worker,
        getWorkerCount: *const fn (*anyopaque) usize,
        getConfig: *const fn (*anyopaque) config.Config,
    };

    pub fn init(self: *Runtime, cfg: config.Config) !void {
        return self.vtable.init(self.ptr, cfg);
    }

    pub fn deinit(self: *Runtime) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn start(self: *Runtime) !void {
        return self.vtable.start(self.ptr);
    }

    pub fn stop(self: *Runtime) void {
        self.vtable.stop(self.ptr);
    }

    pub fn getWorker(self: *Runtime, id: usize) ?worker.Worker {
        return self.vtable.getWorker(self.ptr, id);
    }

    pub fn getWorkerCount(self: *Runtime) usize {
        return self.vtable.getWorkerCount(self.ptr);
    }

    pub fn getConfig(self: *Runtime) config.Config {
        return self.vtable.getConfig(self.ptr);
    }
};

pub const RuntimeBuilder = struct {
    allocator: std.mem.Allocator,
    config: ?config.Config = null,
    logger: ?@import("logger.zig").Logger = null,
    resource_limit: ?@import("resource_limit.zig").ResourceLimit = null,
    metrics: ?@import("metrics.zig").Metrics = null,
    stack_type: StackType = .userspace,
    /// 由具体 impl（如 DefaultRuntime.builder()）注入，避免 trait 层依赖 impl 层
    buildFn: ?*const fn (*RuntimeBuilder) anyerror!Runtime = null,

    pub fn init(allocator: std.mem.Allocator) RuntimeBuilder {
        return .{ .allocator = allocator };
    }

    pub fn withConfig(self: *RuntimeBuilder, cfg: config.Config) *RuntimeBuilder {
        self.config = cfg;
        return self;
    }

    pub fn withLogger(self: *RuntimeBuilder, log: @import("logger.zig").Logger) *RuntimeBuilder {
        self.logger = log;
        return self;
    }

    pub fn withMetrics(self: *RuntimeBuilder, met: @import("metrics.zig").Metrics) *RuntimeBuilder {
        self.metrics = met;
        return self;
    }

    pub fn withStackType(self: *RuntimeBuilder, st: StackType) *RuntimeBuilder {
        self.stack_type = st;
        return self;
    }

    pub fn build(self: *RuntimeBuilder) !Runtime {
        if (self.buildFn) |f| return f(self);
        return error.NoBuildFunctionSet;
    }
};
