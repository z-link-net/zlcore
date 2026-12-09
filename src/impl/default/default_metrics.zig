//! 默认监控指标实现：基于 Counters 和 Gauges，支持数据源注册和快照采集。
const std = @import("std");
const traits = @import("../../traits/metrics.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;

// 默认监控指标结构体，包含计数器、仪表盘和数据源注册表
pub const DefaultMetrics = struct {
    allocator: std.mem.Allocator,
    counters: std.StringHashMap(*std.atomic.Value(u64)),
    gauges: std.StringHashMap(*std.atomic.Value(i64)),
    sources: std.ArrayList(SourceEntry),
    mutex: Mutex = .{},

    // 数据源注册条目
    const SourceEntry = struct {
        name: []const u8,
        source: traits.MetricsSource,
    };

    // 初始化监控指标实例
    pub fn init(allocator: std.mem.Allocator) DefaultMetrics {
        return .{
            .allocator = allocator,
            .counters = std.StringHashMap(*std.atomic.Value(u64)).init(allocator),
            .gauges = std.StringHashMap(*std.atomic.Value(i64)).init(allocator),
            .sources = .empty,
        };
    }

    // 销毁监控指标，释放所有计数器、仪表盘和数据源
    pub fn deinit(self: *DefaultMetrics) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var c_it = self.counters.iterator();
        while (c_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.destroy(entry.value_ptr.*);
        }
        var g_it = self.gauges.iterator();
        while (g_it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.destroy(entry.value_ptr.*);
        }
        for (self.sources.items) |entry| {
            self.allocator.free(entry.name);
        }
        self.counters.deinit();
        self.gauges.deinit();
        self.sources.deinit(self.allocator);
    }

    // 计数器自增：如果不存在则创建新计数器
    pub fn counterInc(self: *DefaultMetrics, name: []const u8, value: u64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.counters.get(name)) |v| {
            _ = v.fetchAdd(value, .monotonic);
        } else {
            const key = self.allocator.dupe(u8, name) catch return;
            const v = self.allocator.create(std.atomic.Value(u64)) catch return;
            v.* = std.atomic.Value(u64).init(value);
            self.counters.put(key, v) catch return;
        }
    }

    // 设置仪表盘值：如果不存在则创建新仪表盘
    pub fn gaugeSet(self: *DefaultMetrics, name: []const u8, value: i64) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.gauges.get(name)) |v| {
            v.store(value, .monotonic);
        } else {
            const key = self.allocator.dupe(u8, name) catch return;
            const v = self.allocator.create(std.atomic.Value(i64)) catch return;
            v.* = std.atomic.Value(i64).init(value);
            self.gauges.put(key, v) catch return;
        }
    }

    // 返回 traits.Metrics 接口（虚表模式）
    pub fn metrics(self: *DefaultMetrics) traits.Metrics {
        return .{
            .ptr = self,
            .vtable = &.{
                .counterInc = vCounterInc,
                .gaugeSet = vGaugeSet,
                .histogramRecord = vHistogramRecord,
                .getSnapshot = vGetSnapshot,
            },
        };
    }

    // 返回 traits.StatsCollector 接口（虚表模式），用于注册和采集数据源
    pub fn statsCollector(self: *DefaultMetrics) traits.StatsCollector {
        return .{
            .ptr = self,
            .vtable = &.{
                .register = vRegister,
                .collectAll = vCollectAll,
            },
        };
    }

    // vtable：计数器自增
    fn vCounterInc(ptr: *anyopaque, name: []const u8, value: u64) void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.counterInc(name, value);
    }

    // vtable：设置仪表盘值
    fn vGaugeSet(ptr: *anyopaque, name: []const u8, value: i64) void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.gaugeSet(name, value);
    }

    // vtable：记录直方图（当前为空操作）
    fn vHistogramRecord(ptr: *anyopaque, name: []const u8, value: f64) void {
        _ = ptr;
        _ = name;
        _ = value;
    }

    // 追加一个单样本指标族；失败时只回收本次自己的分配，
    // 成功追加后所有权移交 families（由调用方的 errdefer 统一回收）。
    fn appendFamily(
        allocator: std.mem.Allocator,
        families: *std.ArrayList(traits.MetricFamily),
        name: []const u8,
        kind: traits.MetricType,
        value: f64,
    ) !void {
        const owned_name = try allocator.dupe(u8, name);
        errdefer allocator.free(owned_name);
        const samples = try allocator.alloc(traits.MetricSample, 1);
        errdefer allocator.free(samples);
        samples[0] = .{ .value = value };
        try families.append(allocator, .{
            .name = owned_name,
            .help = "",
            .type = kind,
            .metrics = samples,
        });
    }

    // vtable：获取所有指标快照
    // 返回的每个 MetricFamily 的 name/metrics 以及外层切片都由 allocator 分配，
    // 调用方需自行释放（参见 default_traits_test.zig 的 freeFamilies）。
    fn vGetSnapshot(ptr: *anyopaque, allocator: std.mem.Allocator) anyerror![]const traits.MetricFamily {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();

        var families: std.ArrayList(traits.MetricFamily) = .empty;
        errdefer {
            for (families.items) |fam| {
                allocator.free(fam.name);
                allocator.free(fam.metrics);
            }
            families.deinit(allocator);
        }

        var c_it = self.counters.iterator();
        while (c_it.next()) |entry| {
            try appendFamily(
                allocator,
                &families,
                entry.key_ptr.*,
                .counter,
                @floatFromInt(entry.value_ptr.*.load(.monotonic)),
            );
        }

        var g_it = self.gauges.iterator();
        while (g_it.next()) |entry| {
            try appendFamily(
                allocator,
                &families,
                entry.key_ptr.*,
                .gauge,
                @floatFromInt(entry.value_ptr.*.load(.monotonic)),
            );
        }

        return families.toOwnedSlice(allocator);
    }

    // vtable：注册数据源
    fn vRegister(ptr: *anyopaque, name: []const u8, source: traits.MetricsSource) anyerror!void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = try self.allocator.dupe(u8, name);
        errdefer self.allocator.free(k);
        try self.sources.append(self.allocator, .{ .name = k, .source = source });
    }

    // vtable：采集所有注册数据源的指标并返回快照
    fn vCollectAll(ptr: *anyopaque, allocator: std.mem.Allocator) anyerror![]const traits.MetricFamily {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));

        // 先快照数据源列表，再在锁外采集：collect 期间若 register() 触发扩容，
        // 直接沿用内部 items 切片会得到悬垂引用（UAF）。
        var sources: std.ArrayList(SourceEntry) = .empty;
        defer sources.deinit(self.allocator);
        {
            self.mutex.lock();
            defer self.mutex.unlock();
            try sources.appendSlice(self.allocator, self.sources.items);
        }

        // 让所有 source 把数据写入 self（通过 Metrics 接口）
        var m = self.metrics();
        for (sources.items) |entry| {
            entry.source.collect(&m);
        }

        // 再收集快照（包含 source 刚写入的数据）
        return vGetSnapshot(ptr, allocator);
    }
};
