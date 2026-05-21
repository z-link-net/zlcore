const std = @import("std");
const traits = @import("../traits/event_loop.zig");

const errno = std.posix.errno;
const unexpectedErrno = std.posix.unexpectedErrno;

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

pub const KernelEventLoop = struct {
    epfd: i32,
    /// epoll_wait 填充的事件缓冲区
    events: [128]std.os.linux.epoll_event = undefined,
    /// 当前批次有效事件数量
    ev_count: usize = 0,
    /// 下一个待 reap 的事件索引
    ev_idx: usize = 0,

    pub fn init(cpu_id: usize) !KernelEventLoop {
        _ = cpu_id;
        const fd = try sys_epoll_create1(0);
        return KernelEventLoop{ .epfd = fd };
    }

    pub fn deinit(self: *KernelEventLoop) void {
        _ = std.posix.system.close(self.epfd);
    }

    /// 等待 I/O 事件，将结果缓存在 events 数组中，供 reap() 逐一取出
    pub fn wait(self: *KernelEventLoop, timeout: i32) !usize {
        self.ev_idx = 0;
        self.ev_count = try sys_epoll_wait(self.epfd, &self.events, self.events.len, timeout);
        return self.ev_count;
    }

    /// 逐个返回上次 wait() 得到的事件；无更多事件时返回 null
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

    fn vInit(ptr: *anyopaque, cpu_id: usize) anyerror!void {
        _ = ptr; _ = cpu_id;
    }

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

    fn vPost(ptr: *anyopaque, event: traits.Event) void {
        _ = ptr; _ = event;
    }
};
