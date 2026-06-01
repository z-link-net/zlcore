// 专用日志线程，基于无锁 SPSC 队列实现 Worker 到日志线程的异步日志写入
// 每个 Worker 拥有独立的日志队列，避免锁竞争；日志线程轮询所有队列并输出
const std = @import("std");
const ring = @import("ring_buffer.zig");

// 日志消息结构体，包含日志级别、CPU ID、消息内容和长度
pub const LogMessage = struct {
    level: std.log.Level,
    cpu_id: usize,
    msg: [128]u8,
    len: usize,
};

/// 每个 Worker 独立的无锁 SPSC 日志队列
pub const LogQueue = ring.SpscRing(LogMessage, 1024);

// 日志管理器，管理多个 Worker 的日志队列和日志线程的生命周期
pub const LoggerManager = struct {
    allocator: std.mem.Allocator,
    queues: []LogQueue,
    /// 优雅停止标志：日志线程读取此标志退出循环
    stop_flag: std.atomic.Value(bool),

    // 初始化日志管理器，为每个 Worker 创建独立的日志队列
    pub fn init(allocator: std.mem.Allocator, worker_count: usize) !*LoggerManager {
        const self = try allocator.create(LoggerManager);
        self.* = .{
            .allocator = allocator,
            .queues = try allocator.alloc(LogQueue, worker_count),
            .stop_flag = std.atomic.Value(bool).init(false),
        };
        for (0..worker_count) |i| {
            self.queues[i] = LogQueue.init();
        }
        return self;
    }

    // 释放日志管理器，回收队列和自身内存
    pub fn deinit(self: *LoggerManager) void {
        self.allocator.free(self.queues);
        self.allocator.destroy(self);
    }

    // 通知日志线程停止，应在 join 线程前调用
    pub fn stop(self: *LoggerManager) void {
        self.stop_flag.store(true, .release);
    }

    // 向指定 Worker 的队列推送日志消息（Worker 热路径调用，无阻塞）
    pub fn push(self: *LoggerManager, worker_id: usize, level: std.log.Level, msg: []const u8) void {
        if (worker_id >= self.queues.len) return;
        var log_msg: LogMessage = .{
            .level = level,
            .cpu_id = worker_id,
            .msg = undefined,
            .len = 0,
        };
        const copy_len = @min(msg.len, log_msg.msg.len);
        @memcpy(log_msg.msg[0..copy_len], msg[0..copy_len]);
        log_msg.len = copy_len;
        _ = self.queues[worker_id].push(log_msg);
    }

    // 日志线程的主循环，轮询所有 Worker 队列并输出日志，调用 stop() 后退出
    pub fn run(self: *LoggerManager) void {
        const stdout = std.io.getStdOut().writer();
        while (!self.stop_flag.load(.acquire)) {
            var had_work = false;
            for (self.queues) |*q| {
                while (q.pop()) |log| {
                    const valid_len = @min(log.len, log.msg.len);
                    stdout.print("[CPU {}] {s}: {s}\n", .{
                        log.cpu_id,
                        @tagName(log.level),
                        log.msg[0..valid_len],
                    }) catch {};
                    had_work = true;
                }
            }
            if (!had_work) std.time.sleep(1 * std.time.ns_per_ms);
        }
        // 退出前把剩余日志清空
        for (self.queues) |*q| {
            while (q.pop()) |log| {
                const valid_len = @min(log.len, log.msg.len);
                stdout.print("[CPU {}] {s}: {s}\n", .{
                    log.cpu_id,
                    @tagName(log.level),
                    log.msg[0..valid_len],
                }) catch {};
            }
        }
    }
};
