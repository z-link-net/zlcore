// 事件循环抽象接口 - 定义事件循环的核心操作，包括等待事件、回收事件和投递事件
const std = @import("std");
const zabi = @import("zlstack_abi");

/// 事件循环抽象对象，通过虚表（VTable）支持多态实现
pub const EventLoop = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize) anyerror!void, // 初始化事件循环，cpu_id 指定绑定的 CPU 核心
        deinit: *const fn (*anyopaque) void, // 反初始化事件循环，释放资源
        wait: *const fn (*anyopaque, i32) anyerror!usize, // 等待事件就绪，timeout 为超时时间（毫秒）
        reap: *const fn (*anyopaque) ?Event, // 回收一个已就绪的事件
        post: *const fn (*anyopaque, Event) void, // 投递一个事件到事件循环
    };

    /// 初始化事件循环实例
    pub fn init(self: *EventLoop, cpu_id: usize) !void {
        return self.vtable.init(self.ptr, cpu_id);
    }

    /// 销毁事件循环实例，释放相关资源
    pub fn deinit(self: *EventLoop) void {
        self.vtable.deinit(self.ptr);
    }

    /// 等待事件就绪，返回就绪的事件数量
    pub fn wait(self: *EventLoop, timeout: i32) !usize {
        return self.vtable.wait(self.ptr, timeout);
    }

    /// 回收一个已就绪的事件，如果没有事件则返回 null
    pub fn reap(self: *EventLoop) ?Event {
        return self.vtable.reap(self.ptr);
    }

    /// 向事件循环投递一个事件
    pub fn post(self: *EventLoop, event: Event) void {
        self.vtable.post(self.ptr, event);
    }

    /// 编译时检查类型 T 是否符合事件循环接口
    pub fn isEventLoop(comptime T: type) bool {
        return @hasDecl(T, "wait") and
            @hasDecl(T, "reap") and
            @hasDecl(T, "post") and
            @hasDecl(T, "deinit");
    }

    /// 编译时检查类型 T 是否符合单态化高性能事件循环接口契约
    pub fn isEventLoopApi(comptime T: type) bool {
        return @hasDecl(T, "wait") and
            @hasDecl(T, "reap") and
            @hasDecl(T, "driveOnce") and
            @hasDecl(T, "driveAndPublish");
    }
};

/// 事件数据结构，包含事件类型、连接句柄和附加数据
pub const Event = struct {
    event_type: EventType,
    handle: u64,
    conn_id: u64,
    listener_id: u32,
    data: ?[]const u8,
};

/// 事件类型直接对齐 zabi.EventType（v1 ABI 唯一真相源）
pub const EventType = zabi.EventType;

test "event_loop: EventLoop.EventType aligns with zabi.EventType" {
    const testing = std.testing;
    try testing.expectEqual(zabi.EventType.accept_ready, EventType.accept_ready);
    try testing.expectEqual(zabi.EventType.recv_ready, EventType.recv_ready);
    try testing.expectEqual(zabi.EventType.send_ready, EventType.send_ready);
    try testing.expectEqual(zabi.EventType.closed, EventType.closed);
    try testing.expectEqual(zabi.EventType.err, EventType.err);
    try testing.expectEqual(zabi.EventType.connected, EventType.connected);
    try testing.expectEqual(zabi.EventType.udp_recv_ready, EventType.udp_recv_ready);
    try testing.expectEqual(zabi.EventType.reset, EventType.reset);
}
