const std = @import("std");

pub const Metrics = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        counterInc: *const fn (*anyopaque, []const u8, u64) void,
        gaugeSet: *const fn (*anyopaque, []const u8, i64) void,
        histogramRecord: *const fn (*anyopaque, []const u8, f64) void,
        getSnapshot: *const fn (*anyopaque, std.mem.Allocator) anyerror![]const MetricFamily,
    };

    pub fn counterInc(self: Metrics, name: []const u8, value: u64) void {
        self.vtable.counterInc(self.ptr, name, value);
    }

    pub fn gaugeSet(self: Metrics, name: []const u8, value: i64) void {
        self.vtable.gaugeSet(self.ptr, name, value);
    }

    pub fn histogramRecord(self: Metrics, name: []const u8, value: f64) void {
        self.vtable.histogramRecord(self.ptr, name, value);
    }

    pub fn getSnapshot(self: Metrics, allocator: std.mem.Allocator) ![]const MetricFamily {
        return self.vtable.getSnapshot(self.ptr, allocator);
    }
};

pub const StatsCollector = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        register: *const fn (*anyopaque, []const u8, MetricsSource) anyerror!void,
        collectAll: *const fn (*anyopaque, std.mem.Allocator) anyerror![]const MetricFamily,
    };

    pub fn register(self: StatsCollector, name: []const u8, source: MetricsSource) !void {
        return self.vtable.register(self.ptr, name, source);
    }

    pub fn collectAll(self: StatsCollector, allocator: std.mem.Allocator) ![]const MetricFamily {
        return self.vtable.collectAll(self.ptr, allocator);
    }
};

pub const MetricsSource = struct {
    ptr: *anyopaque,
    collectFn: *const fn (*anyopaque, *Metrics) void,

    pub fn collect(self: MetricsSource, target: *Metrics) void {
        self.collectFn(self.ptr, target);
    }
};

pub const MetricFamily = struct {
    name: []const u8,
    help: []const u8,
    type: MetricType,
    metrics: []const MetricSample,
};

pub const MetricType = enum { counter, gauge, histogram };

pub const MetricSample = struct {
    value: f64,
    labels: []const Label = &.{},
};

pub const Label = struct {
    name: []const u8,
    value: []const u8,
};
