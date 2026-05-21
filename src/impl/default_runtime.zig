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
        const cfg = try allocator.create(config_impl.DefaultConfig);
        cfg.* = config_impl.DefaultConfig.init(allocator);
        self.* = .{
            .allocator = allocator,
            .workers = &.{},
            .config = cfg,
        };
        return self;
    }

    /// 创建 RuntimeBuilder 并注入 buildFn，上层调用 .build() 即可得到 Runtime 接口
    pub fn builder(allocator: std.mem.Allocator) traits.RuntimeBuilder {
        var b = traits.RuntimeBuilder.init(allocator);
        b.buildFn = &buildDefault;
        return b;
    }

    /// RuntimeBuilder.buildFn 实现：根据 builder 配置创建 DefaultRuntime
    fn buildDefault(b: *traits.RuntimeBuilder) anyerror!traits.Runtime {
        const rt = try DefaultRuntime.init(b.allocator);

        // 若 builder 持有外部 Config，读取 worker_count 写入内部 config
        if (b.config) |ext_cfg| {
            var c = ext_cfg;
            const wc = c.getInt(config_traits.Config.keys.worker_count, 0);
            if (wc > 0) {
                const wc_str = try std.fmt.allocPrint(b.allocator, "{d}", .{wc});
                defer b.allocator.free(wc_str);
                try rt.config.set(config_traits.Config.keys.worker_count, wc_str);
            }
        }

        return rt.runtime();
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
        // 若调用方传入了 Config，将其 worker_count 同步进内部 DefaultConfig
        var c = cfg;
        const wc = c.getInt(config_traits.Config.keys.worker_count, 0);
        if (wc > 0) {
            const wc_str = try std.fmt.allocPrint(self.allocator, "{d}", .{wc});
            defer self.allocator.free(wc_str);
            try self.config.set(config_traits.Config.keys.worker_count, wc_str);
        }
    }

    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        for (self.workers) |w| w.deinit();
        if (self.workers.len > 0) self.allocator.free(self.workers);
        self.config.deinit();
        self.allocator.destroy(self.config);
        self.allocator.destroy(self);
    }

    fn vStart(ptr: *anyopaque) anyerror!void {
        const self = @as(*DefaultRuntime, @ptrCast(@alignCast(ptr)));
        // 读取 Config 中的 worker_count，默认为 1
        const raw = self.config.get(config_traits.Config.keys.worker_count);
        const count: usize = if (raw) |s|
            std.fmt.parseUnsigned(usize, s, 10) catch 1
        else
            1;

        self.workers = try self.allocator.alloc(*worker_impl.DefaultWorker, count);
        for (0..count) |i| {
            self.workers[i] = try worker_impl.DefaultWorker.init(self.allocator, i, 1024);
        }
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
