// 默认监控指标实现：基于 Counters 和 Gauges，支持数据源注册和快照采集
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
            .sources = std.ArrayList(SourceEntry).init(allocator),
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
        self.sources.deinit();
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
        _ = ptr; _ = name; _ = value;
    }

    // vtable：获取所有指标快照
    fn vGetSnapshot(ptr: *anyopaque, allocator: std.mem.Allocator) anyerror![]const traits.MetricFamily {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();

        var families = std.ArrayList(traits.MetricFamily).init(allocator);
        errdefer families.deinit();
        
        var c_it = self.counters.iterator();
        while (c_it.next()) |entry| {
            const samples = try allocator.alloc(traits.MetricSample, 1);
            samples[0] = .{ .value = @floatFromInt(entry.value_ptr.*.load(.monotonic)) };
            try families.append(.{
                .name = try allocator.dupe(u8, entry.key_ptr.*),
                .help = "",
                .type = .counter,
                .metrics = samples,
            });
        }

        var g_it = self.gauges.iterator();
        while (g_it.next()) |entry| {
            const samples = try allocator.alloc(traits.MetricSample, 1);
            samples[0] = .{ .value = @floatFromInt(entry.value_ptr.*.load(.monotonic)) };
            try families.append(.{
                .name = try allocator.dupe(u8, entry.key_ptr.*),
                .help = "",
                .type = .gauge,
                .metrics = samples,
            });
        }

        return families.toOwnedSlice();
    }

    // vtable：注册数据源
    fn vRegister(ptr: *anyopaque, name: []const u8, source: traits.MetricsSource) anyerror!void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = try self.allocator.dupe(u8, name);
        try self.sources.append(.{ .name = k, .source = source });
    }

    // vtable：采集所有注册数据源的指标并返回快照
    fn vCollectAll(ptr: *anyopaque, allocator: std.mem.Allocator) anyerror![]const traits.MetricFamily {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));

        // 先让所有 source 把数据写入 self（通过 Metrics 接口）
        var m = self.metrics();
        {
            self.mutex.lock();
            const sources_copy = self.sources.items;
            self.mutex.unlock();
            for (sources_copy) |entry| {
                entry.source.collect(&m);
            }
        }

        // 再收集快照（包含 source 刚写入的数据）
        return vGetSnapshot(ptr, allocator);
    }
};
