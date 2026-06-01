// 日志抽象接口 - 定义日志记录、刷新和日志级别设置功能
const std = @import("std");

/// 日志记录器抽象对象，支持多级别日志输出和级别动态调整
pub const Logger = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque) anyerror!void,          // 初始化日志记录器
        deinit: *const fn (*anyopaque) void,                  // 销毁日志记录器
        log: *const fn (*anyopaque, LogLevel, []const u8) void, // 输出一条指定级别的日志
        flush: *const fn (*anyopaque) void,                  // 刷新日志缓冲区，确保日志被写入
        setLevel: *const fn (*anyopaque, LogLevel) void,     // 设置日志输出级别
    };

    /// 初始化日志记录器
    pub fn init(self: *Logger) !void {
        return self.vtable.init(self.ptr);
    }

    /// 销毁日志记录器
    pub fn deinit(self: *Logger) void {
        self.vtable.deinit(self.ptr);
    }

    /// 输出一条指定级别的日志消息
    pub fn log(self: *Logger, level: LogLevel, msg: []const u8) void {
        self.vtable.log(self.ptr, level, msg);
    }

    /// 刷新日志缓冲区，将缓存的日志写入输出目标
    pub fn flush(self: *Logger) void {
        self.vtable.flush(self.ptr);
    }

    /// 设置日志输出级别，低于该级别的日志将被过滤
    pub fn setLevel(self: *Logger, level: LogLevel) void {
        self.vtable.setLevel(self.ptr, level);
    }
};

/// 日志级别枚举，从低到高分别为 debug、info、warn、err、fatal
pub const LogLevel = enum {
    debug,
    info,
    warn,
    err,
    fatal,
};