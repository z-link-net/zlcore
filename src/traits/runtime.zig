// 运行时抽象接口 - 定义网络运行时的生命周期管理（初始化、启动、停止等）
const std = @import("std");
const config = @import("config.zig");
const worker = @import("worker.zig");

/// 运行时协议栈类型：内核协议栈或用户态协议栈
pub const StackType = enum {
    kernel,
    userspace,
};

/// 运行时抽象对象，管理整个网络栈的生命周期和 Worker 资源
pub const Runtime = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, config.Config) anyerror!void,           // 初始化运行时，加载配置
        deinit: *const fn (*anyopaque) void,                                  // 反初始化运行时，释放全部资源
        start: *const fn (*anyopaque) anyerror!void,                         // 启动运行时，开始处理网络事件
        stop: *const fn (*anyopaque) void,                                    // 停止运行时
        getWorker: *const fn (*anyopaque, usize) ?worker.Worker,             // 获取指定 ID 的 Worker
        getWorkerCount: *const fn (*anyopaque) usize,                         // 获取 Worker 总数
        getConfig: *const fn (*anyopaque) config.Config,                      // 获取当前运行时的配置
    };

    /// 使用指定配置初始化运行时
    pub fn init(self: *Runtime, cfg: config.Config) !void {
        return self.vtable.init(self.ptr, cfg);
    }

    /// 销毁运行时，释放所有资源
    pub fn deinit(self: *Runtime) void {
        self.vtable.deinit(self.ptr);
    }

    /// 启动运行时，开始事件处理循环
    pub fn start(self: *Runtime) !void {
        return self.vtable.start(self.ptr);
    }

    /// 停止运行时
    pub fn stop(self: *Runtime) void {
        self.vtable.stop(self.ptr);
    }

    /// 获取指定 ID 的 Worker，不存在时返回 null
    pub fn getWorker(self: *Runtime, id: usize) ?worker.Worker {
        return self.vtable.getWorker(self.ptr, id);
    }

    /// 获取当前运行时管理的 Worker 总数
    pub fn getWorkerCount(self: *Runtime) usize {
        return self.vtable.getWorkerCount(self.ptr);
    }

    /// 获取运行时配置
    pub fn getConfig(self: *Runtime) config.Config {
        return self.vtable.getConfig(self.ptr);
    }
};

/// 运行时构建器，采用 Builder 模式组装运行时配置和组件
pub const RuntimeBuilder = struct {
    allocator: std.mem.Allocator,                                          // 内存分配器
    config: ?config.Config = null,                                          // 运行时配置
    logger: ?@import("logger.zig").Logger = null,                           // 日志记录器
    resource_limit: ?@import("resource_limit.zig").ResourceLimit = null,   // 资源限制器
    metrics: ?@import("metrics.zig").Metrics = null,                        // 监控指标收集器
    stack_type: StackType = .userspace,                                     // 协议栈类型，默认用户态
    buildFn: ?*const fn (*RuntimeBuilder) anyerror!Runtime = null,          // 自定义构建函数

    /// 创建新的运行时构建器
    pub fn init(allocator: std.mem.Allocator) RuntimeBuilder {
        return .{ .allocator = allocator };
    }

    /// 设置运行时配置
    pub fn withConfig(self: *RuntimeBuilder, cfg: config.Config) *RuntimeBuilder {
        self.config = cfg;
        return self;
    }

    /// 设置日志记录器
    pub fn withLogger(self: *RuntimeBuilder, log: @import("logger.zig").Logger) *RuntimeBuilder {
        self.logger = log;
        return self;
    }

    /// 设置监控指标收集器
    pub fn withMetrics(self: *RuntimeBuilder, met: @import("metrics.zig").Metrics) *RuntimeBuilder {
        self.metrics = met;
        return self;
    }

    /// 设置协议栈类型（内核态/用户态）
    pub fn withStackType(self: *RuntimeBuilder, st: StackType) *RuntimeBuilder {
        self.stack_type = st;
        return self;
    }

    /// 构建运行时实例，默认回退至 DefaultRuntime 实现
    pub fn build(self: *RuntimeBuilder) !Runtime {
        if (self.buildFn) |f| return f(self);
        return @import("../impl/default/default_runtime.zig").DefaultRuntime.buildDefault(self);
    }
};

test "RuntimeBuilder defaults to DefaultRuntime" {
    const allocator = std.testing.allocator;
    var builder = RuntimeBuilder.init(allocator);
    _ = builder.withStackType(.kernel);
    var rt = try builder.build();
    defer rt.deinit();
    try rt.start();
    try std.testing.expectEqual(@as(usize, 1), rt.getWorkerCount());
    rt.stop();
}