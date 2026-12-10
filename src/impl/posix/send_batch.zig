//! POSIX TCP 跨连接批量发送：io_uring 合并多 fd 的 SEND，失败回退逐 fd send。
//!
//! `sendmmsg(2)` 只能对同一个 fd 发多条报文，h1 的批量刷新是“每连接一条请求”，
//! 因此需要 io_uring 才能把多个连接合并到一次 enter。io_uring 不可用（容器
//! 禁用、SQ 满、批量太小）时保持原逐 fd 路径，语义与调用方的前缀计数契约一致。
const std = @import("std");
const linux = std.os.linux;
const traits = @import("../../traits/socket.zig");
const sysmod = @import("socket_sys.zig");
const HandleCodec = traits.HandleCodec;
const SendRequest = traits.SendRequest;

const RING_ENTRIES: u16 = 256;
const URING_MIN_BATCH: usize = 16;
const MAX_TRACKED_BATCH: usize = 1024;

const RingState = struct {
    ring: ?linux.IoUring = null,
    disabled: bool = false,
};

threadlocal var ring_state: RingState = .{};

fn getRing() ?*linux.IoUring {
    if (ring_state.disabled) return null;
    if (ring_state.ring == null) {
        if (std.c.getenv("ZL_POSIX_URING")) |v| {
            if (std.mem.eql(u8, std.mem.span(v), "0")) {
                ring_state.disabled = true;
                return null;
            }
        }
        ring_state.ring = linux.IoUring.init(RING_ENTRIES, 0) catch {
            ring_state.disabled = true;
            return null;
        };
    }
    return &ring_state.ring.?;
}

/// 原逐 fd 路径：前缀计数，遇错/阻塞时返回已成功条数。
fn sendSequential(reqs: []const SendRequest) !usize {
    var sent: usize = 0;
    for (reqs) |req| {
        const fd: std.posix.socket_t = HandleCodec.decodePosixFd(req.conn_id) orelse {
            if (sent > 0) return sent;
            return error.BadFd;
        };
        _ = sysmod.sys_send(fd, req.buf, 0) catch |err| {
            if (sent > 0) return sent;
            return err;
        };
        sent += 1;
    }
    return sent;
}

fn cqeError(cqe: linux.io_uring_cqe) anyerror {
    return switch (cqe.err()) {
        .AGAIN, .NOBUFS => error.WouldBlock,
        .BADF => error.BadFd,
        else => error.SystemResources,
    };
}

fn sendOnRing(reqs: []const SendRequest) !?usize {
    const ring = getRing() orelse return null;
    var submitted: usize = 0;
    for (reqs, 0..) |req, index| {
        const fd: std.posix.socket_t = HandleCodec.decodePosixFd(req.conn_id) orelse {
            if (submitted == 0) return error.BadFd;
            break;
        };
        _ = ring.send(@intCast(index), @intCast(fd), req.buf, linux.MSG.NOSIGNAL) catch break;
        submitted += 1;
    }
    if (submitted == 0) return 0;
    _ = ring.submit_and_wait(@intCast(submitted)) catch return error.SystemResources;

    var results = [_]i8{0} ** MAX_TRACKED_BATCH;
    var first_err: ?anyerror = null;
    var seen: usize = 0;
    while (seen < submitted) : (seen += 1) {
        const cqe = ring.copy_cqe() catch break;
        const index: usize = @intCast(cqe.user_data);
        if (index >= submitted) continue;
        if (cqe.res >= 0) {
            results[index] = 1;
        } else {
            results[index] = -1;
            if (index == 0) first_err = cqeError(cqe);
        }
    }

    var sent: usize = 0;
    while (sent < submitted and results[sent] == 1) : (sent += 1) {}
    if (sent == 0 and results[0] == -1) {
        // 仅首条失败：按逐 fd 路径的语义抛错，让调用方区分 WouldBlock/致命错误。
        return first_err orelse error.SystemResources;
    }
    return sent;
}

pub fn sendBatchMulti(reqs: []const SendRequest) !usize {
    if (reqs.len >= URING_MIN_BATCH and reqs.len <= MAX_TRACKED_BATCH) {
        if (try sendOnRing(reqs)) |sent| return sent;
    }
    return sendSequential(reqs);
}

test "send_batch: io_uring batch path sends multiple fds worth of requests" {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &fds)) != .SUCCESS) return;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    var reqs: [URING_MIN_BATCH]SendRequest = undefined;
    for (&reqs) |*req| req.* = .{ .conn_id = HandleCodec.encodePosixFd(fds[1]), .buf = "a" };
    const sent = (try sendOnRing(&reqs)) orelse return;
    try std.testing.expectEqual(@as(usize, URING_MIN_BATCH), sent);
    var out: [URING_MIN_BATCH]u8 = undefined;
    try std.testing.expectEqual(@as(usize, URING_MIN_BATCH), try std.posix.read(fds[0], &out));
}

test "send_batch: sequential fallback preserves prefix semantics" {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &fds)) != .SUCCESS) return;
    defer _ = linux.close(fds[0]);
    defer _ = linux.close(fds[1]);
    const reqs = [_]SendRequest{
        .{ .conn_id = HandleCodec.encodePosixFd(fds[1]), .buf = "ab" },
        .{ .conn_id = HandleCodec.encodePosixFd(fds[1]), .buf = "cd" },
    };
    try std.testing.expectEqual(@as(usize, 2), try sendSequential(&reqs));
    var out: [4]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4), try std.posix.read(fds[0], &out));
    try std.testing.expectEqualSlices(u8, "abcd", out[0..4]);
}
