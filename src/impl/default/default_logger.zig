//! 默认日志实现：按级别输出到 stderr，支持级别过滤。
const std = @import("std");
const traits = @import("../../traits/logger.zig");

// 默认日志记录器，支持 DEBUG/INFO/WARN/ERROR/FATAL 级别
pub const DefaultLogger = struct {
    level: traits.LogLevel = .info,

    // 输出日志：低于当前级别则跳过，否则打印带前缀的消息
    pub fn log(self: *DefaultLogger, level: traits.LogLevel, msg: []const u8) void {
        if (@intFromEnum(level) < @intFromEnum(self.level)) return;

        const prefix = switch (level) {
            .debug => "DEBUG",
            .info => "INFO",
            .warn => "WARN",
            .err => "ERROR",
            .fatal => "FATAL",
        };

        std.debug.print("[{s}] {s}\n", .{ prefix, msg });
    }

    // 返回 traits.Logger 接口（虚表模式）
    pub fn logger(self: *DefaultLogger) traits.Logger {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .log = vLog,
                .flush = vFlush,
                .setLevel = vSetLevel,
            },
        };
    }

    // vtable：初始化日志记录器
    fn vInit(ptr: *anyopaque) anyerror!void {
        _ = ptr;
    }
    // vtable：销毁日志记录器
    fn vDeinit(ptr: *anyopaque) void {
        _ = ptr;
    }
    // vtable：输出日志
    fn vLog(ptr: *anyopaque, level: traits.LogLevel, msg: []const u8) void {
        const self = @as(*DefaultLogger, @ptrCast(@alignCast(ptr)));
        self.log(level, msg);
    }
    // vtable：刷新日志
    fn vFlush(ptr: *anyopaque) void {
        _ = ptr;
    }
    // vtable：设置日志级别
    fn vSetLevel(ptr: *anyopaque, level: traits.LogLevel) void {
        const self = @as(*DefaultLogger, @ptrCast(@alignCast(ptr)));
        self.level = level;
    }
};
