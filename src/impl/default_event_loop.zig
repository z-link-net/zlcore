const std = @import("std");
const traits = @import("../traits/event_loop.zig");
const zlstack = @import("zlstack");

pub const DefaultEventLoop = struct {
    cpu_id: usize,

    pub fn init(cpu_id: usize) !DefaultEventLoop {
        _ = zlstack.runtime.init.getOrInit();
        return DefaultEventLoop{ .cpu_id = cpu_id };
    }

    pub fn wait(self: *DefaultEventLoop, timeout: i32) !usize {
        return try zlstack.abi.zig_api.waitOn(@intCast(self.cpu_id), timeout);
    }

    pub fn reap(self: *DefaultEventLoop) ?traits.Event {
        if (zlstack.abi.zig_api.reapOn(@intCast(self.cpu_id))) |ev| {
            return traits.Event{
                .event_type = switch (ev.typ) {
                    .accept_ready => .accept_ready,
                    .connected => .connected,
                    .recv_ready => .recv_ready,
                    .send_ready => .send_ready,
                    .closed => .closed,
                    .err => .err,
                    else => .err,
                },
                .conn_id = ev.conn_id,
                .listener_id = ev.listener_id,
                .data = null,
            };
        }
        return null;
    }

    pub fn post(self: *DefaultEventLoop, event: traits.Event) void {
        // Implementation for posting events if supported by zlstack
        _ = self; _ = event;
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
        _ = zlstack.runtime.init.getOrInit();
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
