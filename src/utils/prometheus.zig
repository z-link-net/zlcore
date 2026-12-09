//! Prometheus 文本格式导出器（v0.1.0）。
// Prometheus 文本格式导出器（v0.1.0）
//
// 职责：
//   - 将 traits.MetricFamily 列表序列化为 Prometheus 文本格式
//   - 提供 HTTP /metrics 端点所需的格式化函数
//
// 格式规范：https://prometheus.io/docs/instrumenting/exposition_formats/
//
// 使用：
//   var buf: std.ArrayList(u8) = .init(allocator);
//   try renderPrometheus(buf.writer(), families);
//   // buf.items 即为可被 prometheus 抓取的文本
const std = @import("std");
const traits = @import("../traits/metrics.zig");
const MetricFamily = traits.MetricFamily;
const MetricSample = traits.MetricSample;
const Label = traits.Label;

const BufferWriter = struct {
    list: std.ArrayList(u8),
    allocator: std.mem.Allocator,

    pub fn writeAll(self: *BufferWriter, bytes: []const u8) !void {
        try self.list.appendSlice(self.allocator, bytes);
    }

    pub fn print(self: *BufferWriter, comptime fmt: []const u8, args: anytype) !void {
        var buf: [512]u8 = undefined;
        if (std.fmt.bufPrint(&buf, fmt, args)) |formatted| {
            try self.list.appendSlice(self.allocator, formatted);
        } else |_| {
            const formatted = try std.fmt.allocPrint(self.allocator, fmt, args);
            defer self.allocator.free(formatted);
            try self.list.appendSlice(self.allocator, formatted);
        }
    }
};

/// 转义标签值并流式写入 writer（参照 Prometheus 规范）
/// 规则：
///   - 反斜杠 → \\
///   - 换行符 → \n
///   - 双引号 → \"
fn writeEscapedLabelValue(writer: anytype, value: []const u8) !void {
    var start: usize = 0;
    for (value, 0..) |c, i| {
        const rep: ?[]const u8 = switch (c) {
            '\\' => "\\\\",
            '"' => "\\\"",
            '\n' => "\\n",
            else => null,
        };
        if (rep) |escaped| {
            if (i > start) {
                try writer.writeAll(value[start..i]);
            }
            try writer.writeAll(escaped);
            start = i + 1;
        }
    }
    if (start < value.len) {
        try writer.writeAll(value[start..]);
    }
}

/// 渲染单个样本的标签 `{k1="v1",k2="v2"}` 或空字符串（无标签时）
fn renderLabels(allocator: std.mem.Allocator, writer: anytype, labels: []const Label) !void {
    _ = allocator;
    if (labels.len == 0) return;
    try writer.writeAll("{");
    for (labels, 0..) |label, i| {
        if (i > 0) try writer.writeAll(",");
        try writer.writeAll(label.name);
        try writer.writeAll("=\"");
        try writeEscapedLabelValue(writer, label.value);
        try writer.writeAll("\"");
    }
    try writer.writeAll("}");
}

/// 将指标族渲染为 Prometheus 文本格式
/// 输出格式：
///   # HELP <name> <help>
///   # TYPE <name> <type>
///   <name>{labels} <value>
///   ...
pub fn renderPrometheus(allocator: std.mem.Allocator, writer: anytype, families: []const MetricFamily) !void {
    for (families) |family| {
        // HELP 行（空 help 不输出 # HELP 注释，避免无意义噪声）
        if (family.help.len > 0) {
            try writer.print("# HELP {s} {s}\n", .{ family.name, family.help });
        }
        // TYPE 行
        const type_str = switch (family.type) {
            .counter => "counter",
            .gauge => "gauge",
            .histogram => "histogram",
        };
        try writer.print("# TYPE {s} {s}\n", .{ family.name, type_str });

        // 样本行
        for (family.metrics) |sample| {
            try writer.writeAll(family.name);
            try renderLabels(allocator, writer, sample.labels);
            // 浮点数格式：去除无意义的尾部零
            try writer.print(" {d}\n", .{sample.value});
        }
    }
}

/// 便捷函数：渲染到字节切片
pub fn renderToBuffer(allocator: std.mem.Allocator, families: []const MetricFamily) ![]u8 {
    var bw = BufferWriter{
        .list = .empty,
        .allocator = allocator,
    };
    errdefer bw.list.deinit(allocator);

    // 预估输出缓冲区大小：一次性申请满足全部输出，消除高频抓取下的反复动态扩容与碎片
    var estimated_bytes: usize = 0;
    for (families) |family| {
        estimated_bytes += family.name.len * 2 + family.help.len + 32;
        for (family.metrics) |sample| {
            estimated_bytes += family.name.len + 32;
            for (sample.labels) |lbl| {
                estimated_bytes += lbl.name.len + lbl.value.len + 8;
            }
        }
    }
    if (estimated_bytes > 0) {
        try bw.list.ensureTotalCapacity(allocator, estimated_bytes);
    }

    try renderPrometheus(allocator, &bw, families);
    return bw.list.toOwnedSlice(allocator);
}

// ============================================================================
// 测试
// ============================================================================

test "prometheus: empty families produces empty output" {
    const allocator = std.testing.allocator;
    const out = try renderToBuffer(allocator, &.{});
    defer allocator.free(out);
    try std.testing.expectEqual(@as(usize, 0), out.len);
}

test "prometheus: counter with no labels" {
    const allocator = std.testing.allocator;
    const families = [_]MetricFamily{
        .{
            .name = "zlstack_requests_total",
            .help = "Total requests served",
            .type = .counter,
            .metrics = &[_]MetricSample{
                .{ .value = 42.0, .labels = &.{} },
            },
        },
    };
    const out = try renderToBuffer(allocator, &families);
    defer allocator.free(out);
    const expected =
        \\# HELP zlstack_requests_total Total requests served
        \\# TYPE zlstack_requests_total counter
        \\zlstack_requests_total 42
        \\
    ;
    try std.testing.expectEqualStrings(expected, out);
}

test "prometheus: gauge with labels" {
    const allocator = std.testing.allocator;
    const families = [_]MetricFamily{
        .{
            .name = "zlstack_active_conns",
            .help = "Active connections per worker",
            .type = .gauge,
            .metrics = &[_]MetricSample{
                .{
                    .value = 7.0,
                    .labels = &[_]Label{
                        .{ .name = "worker", .value = "0" },
                        .{ .name = "shard", .value = "3" },
                    },
                },
            },
        },
    };
    const out = try renderToBuffer(allocator, &families);
    defer allocator.free(out);
    const expected =
        \\# HELP zlstack_active_conns Active connections per worker
        \\# TYPE zlstack_active_conns gauge
        \\zlstack_active_conns{worker="0",shard="3"} 7
        \\
    ;
    try std.testing.expectEqualStrings(expected, out);
}

test "prometheus: escapes special chars in label values" {
    const allocator = std.testing.allocator;
    const families = [_]MetricFamily{
        .{
            .name = "test_metric",
            .help = "",
            .type = .counter,
            .metrics = &[_]MetricSample{
                .{
                    .value = 1.0,
                    .labels = &[_]Label{
                        .{ .name = "path", .value = "C:\\foo\nbar" },
                    },
                },
            },
        },
    };
    const out = try renderToBuffer(allocator, &families);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "C:\\\\foo\\nbar") != null);
}

test "prometheus: empty help suppresses HELP line" {
    const allocator = std.testing.allocator;
    const families = [_]MetricFamily{
        .{
            .name = "no_help",
            .help = "",
            .type = .gauge,
            .metrics = &[_]MetricSample{
                .{ .value = 100.0, .labels = &.{} },
            },
        },
    };
    const out = try renderToBuffer(allocator, &families);
    defer allocator.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "# HELP") == null);
    try std.testing.expect(std.mem.indexOf(u8, out, "no_help 100") != null);
}
