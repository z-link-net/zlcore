// 监控指标抽象接口 - 定义计数器、仪表盘、直方图等监控指标的采集和快照功能
const std = @import("std");

/// 监控指标收集器，支持计数器、仪表盘和直方图三种指标类型
pub const Metrics = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        counterInc: *const fn (*anyopaque, []const u8, u64) void,                  // 递增指定计数器的值
        gaugeSet: *const fn (*anyopaque, []const u8, i64) void,                    // 设置指定仪表盘的当前值
        histogramRecord: *const fn (*anyopaque, []const u8, f64) void,             // 记录直方图的一个采样值
        getSnapshot: *const fn (*anyopaque, std.mem.Allocator) anyerror![]const MetricFamily, // 获取当前所有指标的快照
    };

    /// 递增指定名称的计数器
    pub fn counterInc(self: Metrics, name: []const u8, value: u64) void {
        self.vtable.counterInc(self.ptr, name, value);
    }

    /// 设置指定名称的仪表盘值
    pub fn gaugeSet(self: Metrics, name: []const u8, value: i64) void {
        self.vtable.gaugeSet(self.ptr, name, value);
    }

    /// 记录直方图的一个观测值
    pub fn histogramRecord(self: Metrics, name: []const u8, value: f64) void {
        self.vtable.histogramRecord(self.ptr, name, value);
    }

    /// 获取所有指标的当前快照
    pub fn getSnapshot(self: Metrics, allocator: std.mem.Allocator) ![]const MetricFamily {
        return self.vtable.getSnapshot(self.ptr, allocator);
    }
};

/// 统计信息收集器，用于注册指标源并统一采集
pub const StatsCollector = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        register: *const fn (*anyopaque, []const u8, MetricsSource) anyerror!void,   // 注册一个指标源
        collectAll: *const fn (*anyopaque, std.mem.Allocator) anyerror![]const MetricFamily, // 采集所有已注册指标
    };

    /// 注册一个命名指标源
    pub fn register(self: StatsCollector, name: []const u8, source: MetricsSource) !void {
        return self.vtable.register(self.ptr, name, source);
    }

    /// 采集所有已注册指标源的指标数据
    pub fn collectAll(self: StatsCollector, allocator: std.mem.Allocator) ![]const MetricFamily {
        return self.vtable.collectAll(self.ptr, allocator);
    }
};

/// 指标数据源，提供 collect 方法将指标写入目标收集器
pub const MetricsSource = struct {
    ptr: *anyopaque,
    collectFn: *const fn (*anyopaque, *Metrics) void,  // 采集函数，将指标写入指定收集器

    /// 执行数据采集，将指标写入目标 Metrics
    pub fn collect(self: MetricsSource, target: *Metrics) void {
        self.collectFn(self.ptr, target);
    }
};

/// 指标族，包含一组同类型的指标样本
pub const MetricFamily = struct {
    name: []const u8,           // 指标名称
    help: []const u8,           // 指标说明
    type: MetricType,            // 指标类型
    metrics: []const MetricSample, // 指标样本列表
};

/// 指标类型：计数器、仪表盘、直方图
pub const MetricType = enum { counter, gauge, histogram };

/// 指标样本，包含一个采样值和对应的标签
pub const MetricSample = struct {
    value: f64,                // 采样值
    labels: []const Label = &.{}, // 标签列表
};

/// 标签键值对，用于对指标进行多维分类
pub const Label = struct {
    name: []const u8,   // 标签名
    value: []const u8,  // 标签值
};