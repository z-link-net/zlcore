const std = @import("std");
const traits = @import("../traits/metrics.zig");

pub const DefaultMetrics = struct {
    allocator: std.mem.Allocator,
    counters: std.StringHashMap(*std.atomic.Value(u64)),
    gauges: std.StringHashMap(*std.atomic.Value(i64)),
    sources: std.ArrayList(SourceEntry),
    mutex: std.Thread.Mutex = .{},

    const SourceEntry = struct {
        name: []const u8,
        source: traits.MetricsSource,
    };

    pub fn init(allocator: std.mem.Allocator) DefaultMetrics {
        return .{
            .allocator = allocator,
            .counters = std.StringHashMap(*std.atomic.Value(u64)).init(allocator),
            .gauges = std.StringHashMap(*std.atomic.Value(i64)).init(allocator),
            .sources = std.ArrayList(SourceEntry).init(allocator),
        };
    }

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

    pub fn statsCollector(self: *DefaultMetrics) traits.StatsCollector {
        return .{
            .ptr = self,
            .vtable = &.{
                .register = vRegister,
                .collectAll = vCollectAll,
            },
        };
    }

    fn vCounterInc(ptr: *anyopaque, name: []const u8, value: u64) void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.counterInc(name, value);
    }

    fn vGaugeSet(ptr: *anyopaque, name: []const u8, value: i64) void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.gaugeSet(name, value);
    }

    fn vHistogramRecord(ptr: *anyopaque, name: []const u8, value: f64) void {
        _ = ptr; _ = name; _ = value;
    }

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

    fn vRegister(ptr: *anyopaque, name: []const u8, source: traits.MetricsSource) anyerror!void {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = try self.allocator.dupe(u8, name);
        try self.sources.append(.{ .name = k, .source = source });
    }

    fn vCollectAll(ptr: *anyopaque, allocator: std.mem.Allocator) anyerror![]const traits.MetricFamily {
        const self = @as(*DefaultMetrics, @ptrCast(@alignCast(ptr)));
        
        // Combine snapshot with source collections
        var families = std.ArrayList(traits.MetricFamily).init(allocator);
        errdefer families.deinit();

        const snap = try self.vtable.getSnapshot(ptr, allocator);
        try families.appendSlice(snap);

        // Collect from other sources
        var m = self.metrics();
        for (self.sources.items) |entry| {
            entry.source.collect(&m);
        }
        
        // Refresh snapshot if sources modified m
        // For now, just return what's in m
        return families.toOwnedSlice();
    }
};
