// 自旋互斥锁，基于 std.atomic.Mutex 实现忙等待加锁。
const std = @import("std");

// Short critical sections dominate the IPC path. sched_yield() causes an
// expensive context switch on every collision, so use the CPU pause hint while
// waiting for the owner to release the lock.
pub const Mutex = struct {
    m: std.atomic.Mutex = .unlocked,

    // 尝试加锁，失败则让出 CPU 后重试
    pub fn lock(self: *Mutex) void {
        while (!self.m.tryLock()) {
            std.atomic.spinLoopHint();
        }
    }

    pub fn tryLock(self: *Mutex) bool {
        return self.m.tryLock();
    }

    // 解锁
    pub fn unlock(self: *Mutex) void {
        self.m.unlock();
    }
};
