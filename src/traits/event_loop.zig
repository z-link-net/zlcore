const std = @import("std");

pub const EventLoop = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        wait: *const fn (*anyopaque, i32) anyerror!usize,
        reap: *const fn (*anyopaque) ?Event,
        post: *const fn (*anyopaque, Event) void,
    };

    pub fn init(self: *EventLoop, cpu_id: usize) !void {
        return self.vtable.init(self.ptr, cpu_id);
    }

    pub fn deinit(self: *EventLoop) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn wait(self: *EventLoop, timeout: i32) !usize {
        return self.vtable.wait(self.ptr, timeout);
    }

    pub fn reap(self: *EventLoop) ?Event {
        return self.vtable.reap(self.ptr);
    }

    pub fn post(self: *EventLoop, event: Event) void {
        self.vtable.post(self.ptr, event);
    }

    /// 编译期接口校验，确保实现类符合 EventLoop 规范
    pub fn isEventLoop(comptime T: type) bool {
        return @hasDecl(T, "wait") and 
               @hasDecl(T, "reap") and 
               @hasDecl(T, "post") and
               @hasDecl(T, "deinit");
    }
};

pub const Event = struct {
    event_type: EventType,
    /// 内核模式: epoll fd；用户态模式: 同 conn_id
    handle: u64,
    /// 用户态模式连接 ID（zlstack conn_id）
    conn_id: u64,
    /// 用户态模式监听器 ID（zlstack listener_id）
    listener_id: u32,
    data: ?[]const u8,
};

pub const EventType = enum {
    accept_ready,
    connected,
    recv_ready,
    send_ready,
    closed,
    err,
};
