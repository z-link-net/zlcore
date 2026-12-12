//! 默认事件循环实现（Mock/Dummy）：不依赖外部运行时，适用于单元测试和基本框架验证。
const std = @import("std");
const traits = @import("../../traits/event_loop.zig");

// DefaultEventLoop — Mock/Dummy 实现
//
// 作为 zlcore 自带的最小化默认事件循环，不依赖任何外部运行时。
// 适用于单元测试和基本运行时框架验证。
//
// 如果需要接入 zlstack 用户态协议栈的事件循环，请使用
// zlstack 自身提供的 EventLoop 实现。
pub const DefaultEventLoop = struct {
    cpu_id: usize,

    // 初始化事件循环，绑定 CPU ID
    pub fn init(cpu_id: usize) !DefaultEventLoop {
        return DefaultEventLoop{ .cpu_id = cpu_id };
    }

    // 等待事件：若 timeout > 0 则睡眠指定毫秒数后返回
    pub fn wait(self: *DefaultEventLoop, timeout: i32) !usize {
        _ = self;
        if (timeout > 0) {
            const ts = std.os.linux.timespec{
                .sec = @intCast(@divTrunc(timeout, 1000)),
                .nsec = @intCast(@rem(timeout, 1000) * 1_000_000),
            };
            _ = std.os.linux.nanosleep(&ts, null);
        }
        return 0;
    }

    // 获取下一个待处理事件，无事件时返回 null
    pub fn reap(self: *DefaultEventLoop) ?traits.Event {
        _ = self;
        return null;
    }

    // 投递事件（Dummy 实现为空操作）
    pub fn post(self: *DefaultEventLoop, event: traits.Event) void {
        _ = self;
        _ = event;
    }

    // 返回 traits.EventLoop 接口（虚表模式）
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
