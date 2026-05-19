const std = @import("std");
const ring = @import("ring_buffer.zig");

pub const LogMessage = struct {
    level: std.log.Level,
    cpu_id: usize,
    msg: [128]u8,
    len: usize,
};

// 为每个 Worker 准备一个无锁队列 (SPSC)
pub const LogQueue = ring.SpscRing(LogMessage, 1024);

pub const LoggerManager = struct {
    queues: []LogQueue,
    
    pub fn init(allocator: std.mem.Allocator, worker_count: usize) !*LoggerManager {
        const self = try allocator.create(LoggerManager);
        self.queues = try allocator.alloc(LogQueue, worker_count);
        for (0..worker_count) |i| {
            self.queues[i] = LogQueue.init();
        }
        return self;
    }

    /// 日志线程的主循环
    pub fn run(self: *LoggerManager) void {
        const stdout = std.io.getStdOut().writer();
        while (true) {
            var had_work = false;
            for (self.queues, 0..) |*q, i| {
                while (q.pop()) |log| {
                    const valid_len = @min(log.len, log.msg.len);
                    stdout.print("[CPU {}] {s}: {s}\n", .{ log.cpu_id, @tagName(log.level), log.msg[0..valid_len] }) catch {};
                    _ = i;
                    had_work = true;
                }
            }
            if (!had_work) std.time.sleep(10 * std.time.ns_per_ms);
        }
    }
};
