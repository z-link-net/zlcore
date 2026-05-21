const std = @import("std");
const traits = @import("../traits/event_loop.zig");

/// DefaultEventLoop — Mock / Dummy 实现
///
/// 作为 zlcore 自带的最小化默认事件循环，不依赖任何外部运行时。
/// 适用于单元测试和基本运行时框架验证。
///
/// 如果需要接入 zlstack 用户态协议栈的事件循环，请使用
/// zlstack 自身提供的 EventLoop 实现。
pub const DefaultEventLoop = struct {
    cpu_id: usize,

    pub fn init(cpu_id: usize) !DefaultEventLoop {
        return DefaultEventLoop{ .cpu_id = cpu_id };
    }

    pub fn wait(self: *DefaultEventLoop, timeout: i32) !usize {
        _ = self;
        if (timeout > 0) {
            const ns: u64 = @intCast(@as(u64, @intCast(timeout)) * std.time.ns_per_ms);
            std.time.sleep(ns);
        }
        return 0;
    }

    pub fn reap(self: *DefaultEventLoop) ?traits.Event {
        _ = self;
        return null;
    }

    pub fn post(self: *DefaultEventLoop, event: traits.Event) void {
        _ = self;
        _ = event;
    }

    pub fn eventLoop(self: *DefaultEventLoop) traits.EventLoop {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .wait = vWait,
                .reap = vReap,
                .post = vPost,
            },
        };
    }

    fn vInit(ptr: *anyopaque, cpu_id: usize) anyerror!void {
        const self = @as(*DefaultEventLoop, @ptrCast(@alignCast(ptr)));
        self.cpu_id = cpu_id;
    }

    fn vDeinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn vWait(ptr: *anyopaque, timeout: i32) anyerror!usize {
        const self = @as(*DefaultEventLoop, @ptrCast(@alignCast(ptr)));
        return self.wait(timeout);
    }

    fn vReap(ptr: *anyopaque) ?traits.Event {
        const self = @as(*DefaultEventLoop, @ptrCast(@alignCast(ptr)));
        return self.reap();
    }

    fn vPost(ptr: *anyopaque, event: traits.Event) void {
        const self = @as(*DefaultEventLoop, @ptrCast(@alignCast(ptr)));
        self.post(event);
    }
};
