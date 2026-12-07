// POSIX syscall wrappers used by socket.zig.
const std = @import("std");

// sys_* wrappers (thin wrappers over linux syscalls)
pub fn sys_epoll_create1(flags: u32) !i32 {
    const rc = std.os.linux.epoll_create1(flags);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.SystemResources;
    return @intCast(rc);
}

pub fn sys_socket(family: u32, socket_type: u32, protocol: u32) !i32 {
    const rc = std.os.linux.socket(family, socket_type, protocol);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.SystemResources;
    return @intCast(rc);
}

pub fn sys_bind(fd: i32, addr: *const anyopaque, len: u32) !void {
    const rc = std.os.linux.bind(fd, @ptrCast(@alignCast(addr)), len);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.AddressInUse;
}

pub fn sys_listen(fd: i32, backlog: u32) !void {
    const rc = std.os.linux.listen(fd, backlog);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.SystemResources;
}

pub fn sys_accept(l_fd: i32, addr: ?*anyopaque, addr_len: ?*u32, flags: u32) !i32 {
    const rc = std.os.linux.accept4(l_fd, @ptrCast(@alignCast(addr)), addr_len, flags);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return switch (err) {
        .AGAIN => error.WouldBlock,
        else => error.SystemResources,
    };
    return @intCast(rc);
}

pub fn sys_close(fd: i32) void {
    _ = std.os.linux.close(fd);
}

pub fn sys_send(fd: i32, buf: []const u8, flags: u32) !usize {
    const rc = std.os.linux.sendto(fd, buf.ptr, buf.len, flags, null, 0);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return switch (err) {
        .AGAIN => error.WouldBlock,
        else => error.SystemResources,
    };
    return rc;
}

pub fn sys_recv(fd: i32, out: []u8, flags: u32) !usize {
    const rc = std.os.linux.recvfrom(fd, out.ptr, out.len, flags, null, null);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return switch (err) {
        .AGAIN => error.WouldBlock,
        else => error.SystemResources,
    };
    return rc;
}

pub fn sys_connect(fd: i32, addr: *const anyopaque, addr_len: u32) !void {
    const rc = std.os.linux.connect(fd, @ptrCast(@alignCast(addr)), addr_len);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return switch (err) {
        .INPROGRESS => error.WouldBlock,
        .AGAIN => error.WouldBlock,
        .CONNREFUSED => error.ConnectionRefused,
        else => error.SystemResources,
    };
}

pub fn sys_epoll_ctl(epfd: i32, op: u32, fd: i32, ev: *const std.os.linux.epoll_event) !void {
    const rc = std.os.linux.epoll_ctl(epfd, op, fd, @as(?*std.os.linux.epoll_event, @constCast(ev)));
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.SystemResources;
}

pub fn sys_epoll_wait(epfd: i32, events: []std.os.linux.epoll_event, timeout: i32) !usize {
    const rc = std.os.linux.epoll_wait(epfd, events.ptr, @intCast(events.len), timeout);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.SystemResources;
    return rc;
}

pub fn sys_getsockopt(fd: i32, level: i32, optname: u32, optval: []u8, optlen: *u32) !void {
    const rc = std.os.linux.getsockopt(fd, level, optname, optval.ptr, optlen);
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) return error.SystemResources;
}

