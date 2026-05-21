const std = @import("std");

pub const Mutex = struct {
    m: std.atomic.Mutex = .unlocked,

    pub fn lock(self: *Mutex) void {
        while (!self.m.tryLock()) {
            std.Thread.yield() catch {};
        }
    }

    pub fn unlock(self: *Mutex) void {
        self.m.unlock();
    }
};
