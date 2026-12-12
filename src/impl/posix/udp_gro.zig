//! POSIX UDP GRO（UDP_GRO）接收辅助。
const std = @import("std");

const IPPROTO_UDP: i32 = 17;
const UDP_GRO: i32 = 104;

pub const RecvResult = struct {
    n: usize,
    gso_size: u16 = 0,
};

/// 开启 UDP_GRO；不支持时静默忽略（回退到逐包语义）。
pub fn enable(fd: anytype) void {
    _ = std.posix.setsockopt(fd, @intCast(IPPROTO_UDP), @intCast(UDP_GRO), &std.mem.toBytes(@as(c_int, 1))) catch return;
}

/// recvmsg + 解析 UDP_GRO cmsg，返回数据报长度与段长。
pub fn recvmsg(fd: i32, out: []u8, from_storage: *std.posix.sockaddr.storage) !RecvResult {
    var iov = [1]std.posix.iovec{.{ .base = out.ptr, .len = out.len }};
    var control: [64]u8 align(8) = undefined;
    var msg = std.os.linux.msghdr{
        .name = @ptrCast(from_storage),
        .namelen = @sizeOf(std.posix.sockaddr.storage),
        .iov = @ptrCast(&iov),
        .iovlen = 1,
        .control = @ptrCast(&control),
        .controllen = control.len,
        .flags = 0,
    };
    const rc = std.os.linux.recvmsg(fd, &msg, 0);
    switch (std.os.linux.errno(rc)) {
        .SUCCESS => {},
        .AGAIN => return error.WouldBlock,
        else => return error.SystemResources,
    }
    var gso_size: u16 = 0;
    if (msg.controllen >= @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16)) {
        const c: *const std.os.linux.cmsghdr = @ptrCast(@alignCast(&control));
        if (c.level == IPPROTO_UDP and c.type == UDP_GRO and c.len >= @sizeOf(std.os.linux.cmsghdr) + @sizeOf(u16)) {
            const seg: *const u16 = @ptrCast(@alignCast(@as([*]const u8, @ptrCast(c)) + @sizeOf(std.os.linux.cmsghdr)));
            gso_size = seg.*;
        }
    }
    return .{ .n = rc, .gso_size = gso_size };
}
