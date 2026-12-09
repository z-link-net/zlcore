//! @deprecated P3-22: 早期内核 epoll 虚表实验实现。
// 归档状态：默认不编入编译图（需 -Denable_deprecated_direct=true 才编入）。
// 生产环境不使用此虚表封装，统一使用 zlcore.impl.socket。
// 保留此文件仅供历史参考，禁止在生产代码中新增引用。
// 未来版本考虑移动到 archive/ 目录或删除。
const std = @import("std");
const traits = @import("../../traits/event_loop.zig");

const errno = std.posix.errno;
const unexpectedErrno = std.posix.unexpectedErrno;

// 封装 epoll_create1 系统调用，返回 epoll 文件描述符
fn sys_epoll_create1(flags: u32) !std.posix.fd_t {
    const rc = std.os.linux.epoll_create1(flags);
    const err = errno(rc);
    if (err == .SUCCESS) return @intCast(rc);
    return switch (err) {
        .INVAL => error.InvalidValue,
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        .NOMEM => error.SystemResources,
        else => |e| unexpectedErrno(e),
    };
}

// 封装 epoll_wait 系统调用，等待 I/O 事件就绪
fn sys_epoll_wait(epfd: std.posix.fd_t, events: [*]std.os.linux.epoll_event, maxevents: u32, timeout: i32) !usize {
    const rc = std.os.linux.epoll_wait(epfd, events, maxevents, timeout);
    const err = errno(rc);
    if (err == .SUCCESS) return rc;
    return switch (err) {
        .BADF => error.BadFd,
        .FAULT => error.Fault,
        .INTR => error.Interrupted,
        .INVAL => error.InvalidValue,
        else => |e| unexpectedErrno(e),
    };
}

// 内核事件循环结构体，封装 epoll 实例
pub const KernelEventLoop = struct {
    epfd: i32,
    /// epoll_wait 填充的事件缓冲区
    events: [128]std.os.linux.epoll_event = undefined,
    /// 当前批次有效事件数量
    ev_count: usize = 0,
    /// 下一个待 reap 的事件索引
    ev_idx: usize = 0,

    // 初始化事件循环，创建 epoll 实例
    pub fn init(cpu_id: usize) !KernelEventLoop {
        _ = cpu_id;
        const fd = try sys_epoll_create1(0);
        return KernelEventLoop{ .epfd = fd };
    }

    // 销毁事件循环，关闭 epoll 文件描述符
    pub fn deinit(self: *KernelEventLoop) void {
        _ = std.posix.system.close(self.epfd);
    }

    // 等待 I/O 事件，将结果缓存在 events 数组中，供 reap() 逐一取出
    pub fn wait(self: *KernelEventLoop, timeout: i32) !usize {
        self.ev_idx = 0;
        self.ev_count = try sys_epoll_wait(self.epfd, &self.events, self.events.len, timeout);
        return self.ev_count;
    }

    // 逐个返回上次 wait() 得到的事件；无更多事件时返回 null
    pub fn reap(self: *KernelEventLoop) ?traits.Event {
        if (self.ev_idx >= self.ev_count) return null;
        const ev = self.events[self.ev_idx];
        self.ev_idx += 1;

        const fd: u64 = @intCast(ev.data.fd);
        const event_type: traits.EventType = blk: {
            if (ev.events & std.os.linux.EPOLL.ERR != 0 or ev.events & std.os.linux.EPOLL.HUP != 0)
                break :blk .err;
            if (ev.events & std.os.linux.EPOLL.IN != 0)
                break :blk .recv_ready;
            if (ev.events & std.os.linux.EPOLL.OUT != 0)
                break :blk .send_ready;
            break :blk .err;
        };

        return traits.Event{
            .event_type = event_type,
            .handle = fd,
            .conn_id = fd,
            .listener_id = 0,
            .data = null,
        };
    }

    // 返回 traits.EventLoop 接口（虚表模式）
    pub fn eventLoop(self: *KernelEventLoop) traits.EventLoop {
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

    // vtable：初始化事件循环
    fn vInit(ptr: *anyopaque, cpu_id: usize) anyerror!void {
        _ = ptr;
        _ = cpu_id;
    }

    // vtable：销毁事件循环
    fn vDeinit(ptr: *anyopaque) void {
        const self = @as(*KernelEventLoop, @ptrCast(@alignCast(ptr)));
        self.deinit();
    }

    fn vWait(ptr: *anyopaque, timeout: i32) anyerror!usize {
        const self = @as(*KernelEventLoop, @ptrCast(@alignCast(ptr)));
        return self.wait(timeout);
    }

    fn vReap(ptr: *anyopaque) ?traits.Event {
        const self = @as(*KernelEventLoop, @ptrCast(@alignCast(ptr)));
        return self.reap();
    }

    // vtable：投递事件（当前为空操作）
    fn vPost(ptr: *anyopaque, event: traits.Event) void {
        _ = ptr;
        _ = event;
    }
};
