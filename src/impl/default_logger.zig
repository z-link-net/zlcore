const std = @import("std");
const traits = @import("../traits/logger.zig");

pub const DefaultLogger = struct {
    level: traits.LogLevel = .info,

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

    fn vInit(ptr: *anyopaque) anyerror!void { _ = ptr; }
    fn vDeinit(ptr: *anyopaque) void { _ = ptr; }
    fn vLog(ptr: *anyopaque, level: traits.LogLevel, msg: []const u8) void {
        const self = @as(*DefaultLogger, @ptrCast(@alignCast(ptr)));
        self.log(level, msg);
    }
    fn vFlush(ptr: *anyopaque) void { _ = ptr; }
    fn vSetLevel(ptr: *anyopaque, level: traits.LogLevel) void {
        const self = @as(*DefaultLogger, @ptrCast(@alignCast(ptr)));
        self.level = level;
    }
};
