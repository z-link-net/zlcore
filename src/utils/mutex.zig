// 自旋互斥锁，基于 std.atomic.Mutex 实现忙等待加锁
// 加锁失败时主动调用 Thread.yield 让出 CPU，避免忙等浪费处理周期
const std = @import("std");

// 自旋互斥锁，加锁失败时让出 CPU 后重试
pub const Mutex = struct {
    m: std.atomic.Mutex = .unlocked,

    // 尝试加锁，失败则让出 CPU 后重试
    pub fn lock(self: *Mutex) void {
        while (!self.m.tryLock()) {
            std.Thread.yield() catch {};
        }
    }

    // 解锁
    pub fn unlock(self: *Mutex) void {
        self.m.unlock();
    }
};