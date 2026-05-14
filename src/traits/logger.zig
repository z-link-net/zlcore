const std = @import("std");

pub const Logger = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        log: *const fn (*anyopaque, LogLevel, []const u8) void, // Simplified for now without variadic args in vtable
        flush: *const fn (*anyopaque) void,
        setLevel: *const fn (*anyopaque, LogLevel) void,
    };

    pub fn init(self: *Logger) !void {
        return self.vtable.init(self.ptr);
    }

    pub fn deinit(self: *Logger) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn log(self: *Logger, level: LogLevel, msg: []const u8) void {
        self.vtable.log(self.ptr, level, msg);
    }

    pub fn flush(self: *Logger) void {
        self.vtable.flush(self.ptr);
    }

    pub fn setLevel(self: *Logger, level: LogLevel) void {
        self.vtable.setLevel(self.ptr, level);
    }
};

pub const LogLevel = enum {
    debug,
    info,
    warn,
    err,
    fatal,
};
