// 自旋互斥锁，基于 std.atomic.Mutex 实现忙等待加锁。
const std = @import("std");
const swallowed = @import("swallowed.zig");

// Short critical sections dominate the IPC path. sched_yield() causes an
// expensive context switch on every collision, so use the CPU pause hint while
// waiting for the owner to release the lock.
pub const Mutex = struct {
    m: std.atomic.Mutex = .unlocked,

    /// 纯自旋窗口。超过后必须让出调度器：临界区一旦包含 syscall/分配，
    /// 持锁线程被抢占时纯自旋会让等待核整核空转（NUMA 竞争下最坏表现为
    /// 优先级反转）。64 次 pause 覆盖绝大多数短临界区，又不至于空转。
    const SPIN_LIMIT: u32 = 64;

    // 尝试加锁，失败则短自旋 + 退避重试
    pub fn lock(self: *Mutex) void {
        var spins: u32 = 0;
        while (!self.m.tryLock()) {
            if (spins < SPIN_LIMIT) {
                spins += 1;
                std.atomic.spinLoopHint();
            } else {
                std.Thread.yield() catch {
                    swallowed.note(.thread_yield);
                };
                spins = 0;
            }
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
