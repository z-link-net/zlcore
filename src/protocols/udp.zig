//! UDP 协议抽象（zlcore 平台层）。
// UDP 协议抽象（zlcore 平台层）
//
// P3-21: 模块职责文档
// 职责：
//   - 定义 zlcore 自有的 UDP 协议接口（脱离 zlstack/zlink 具体实现）
//   - 让 zlquic 等上层模块通过 zlcore.protocols.udp 访问 UDP 能力
//   - 编译期零开销单态化：根据 build_options.enable_zlstack 选择对应后端实现
//
// 边界约束：
//   - 本模块只做类型 re-export 和接口转发，不含业务逻辑
//   - 后端实现由 backend_socket (posix/zlstack) 提供
//   - 上层（zlquic）通过 traits.socket.BufferView 获取零拷贝缓冲区视图
//   - 禁止 @import("zlink")（模块边界审计: scripts/ci_gate.sh Step 2）

const std = @import("std");
const build_options = @import("build_options");
const socket_traits = @import("../traits/socket.zig");

const backend_socket = if (build_options.enable_zlstack)
    @import("../backends/zlstack/socket.zig")
else
    @import("../impl/posix/socket.zig");

/// UDP 句柄（u64 opaque，0 是 sentinel 表示无效）
pub const Handle = backend_socket.UdpHandle;

/// UDP 接收结果（n = 字节数，conn_id = 发送方标识）
pub const RecvResult = backend_socket.UdpRecv;

/// 零拷贝 BufferView / ZcBuffer 类型
pub const BufferView = socket_traits.BufferView;
pub const ZcBuffer = backend_socket.ZcBuffer;
pub const PacketBuf = if (@hasDecl(backend_socket, "PacketBuf")) backend_socket.PacketBuf else ZcBuffer;

/// 打开 UDP socket 绑定本地端口
/// v1 contract: 0 表示失败（u64 句柄空间，0 = sentinel）
pub inline fn open(local_port: u16) !Handle {
    return try backend_socket.udpOpen(local_port);
}

/// 关闭 UDP socket
pub inline fn close(handle: Handle) !void {
    return try backend_socket.udpClose(handle);
}

/// 发送数据到远端
/// v1 contract: 返回实际发送字节数；> 0 = 成功
pub inline fn sendTo(handle: Handle, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
    return try backend_socket.udpSendTo(handle, dst_ip, dst_port, data);
}

/// 接收 UDP 数据
/// v1 contract: RecvResult.n = 接收字节数；conn_id = 发送方句柄
pub inline fn recv(handle: Handle, out: []u8) !RecvResult {
    return try backend_socket.udpRecv(handle, out);
}

/// 零拷贝接收（直接拿到底层 buffer 引用，无需 memcpy）
/// v1 contract: 调用方必须调用 releaseZcBuffer 释放，否则内存泄漏
pub inline fn recvZc(handle: Handle) !ZcBuffer {
    return try backend_socket.recvZc(handle);
}

/// 释放零拷贝 buffer
pub inline fn releaseZcBuffer(zc_handle: *anyopaque) void {
    backend_socket.releaseZcBuffer(zc_handle);
}

pub const UdpDatagramView = socket_traits.UdpDatagramView;

/// 结构化零拷贝数据报接收（直接拿到包含对端 IP、端口与租约的视图）（P1）
pub inline fn recvDatagramZc(handle: Handle) !UdpDatagramView {
    return try backend_socket.recvUdpZc(handle);
}

/// 批量接收 UDP 结构化零拷贝数据报
pub inline fn recvBatchZc(handle: Handle, out: []UdpDatagramView) usize {
    if (comptime @hasDecl(backend_socket, "recvUdpBatchZc")) {
        return backend_socket.recvUdpBatchZc(handle, out);
    }
    var count: usize = 0;
    while (count < out.len) {
        const dgram = recvDatagramZc(handle) catch break;
        out[count] = dgram;
        count += 1;
    }
    return count;
}

/// 设置当前线程的 Worker ID（用于 SHM UDP 接收分片 1:1 亲和性）
pub inline fn setThreadWorkerId(wid: u16) void {
    if (comptime @hasDecl(backend_socket, "setThreadWorkerId")) {
        backend_socket.setThreadWorkerId(wid);
    }
}

/// 设置当前线程的 Worker ID 及总 Worker 数量（用于分片步长映射）
pub inline fn setThreadWorkerInfo(wid: u16, count: u16) void {
    if (comptime @hasDecl(backend_socket, "setThreadWorkerInfo")) {
        backend_socket.setThreadWorkerInfo(wid, count);
    }
}

/// 立即刷出当前线程挂起的 UDP TX eventfd 通知
pub inline fn flushPendingTxNotify() void {
    if (comptime @hasDecl(backend_socket, "flushPendingTxNotify")) {
        backend_socket.flushPendingTxNotify();
    }
}

/// 批量发送多个 UDP 数据报
pub inline fn sendBatch(handle: Handle, msgs: anytype) usize {
    if (comptime @hasDecl(backend_socket, "sendBatch")) {
        return backend_socket.sendBatch(handle, msgs);
    }
    var sent: usize = 0;
    for (msgs) |m| {
        _ = sendTo(handle, m.dst.ip, m.dst.port, m.data) catch break;
        sent += 1;
    }
    return sent;
}

/// 批量发送多个 TransmitDatagram 数据报（零中转结构）
pub inline fn sendTransmitBatch(handle: Handle, dgrams: anytype) usize {
    if (comptime @hasDecl(backend_socket, "sendTransmitBatch")) {
        return backend_socket.sendTransmitBatch(handle, dgrams);
    } else if (comptime @hasDecl(backend_socket, "sendBatch")) {
        return backend_socket.sendBatch(handle, dgrams);
    }
    var sent: usize = 0;
    for (dgrams) |dgram| {
        if (dgram.dst_addr.family != .ipv4 or dgram.len > dgram.data.len) break;
        const dst_ip = std.mem.nativeToBig(u32, dgram.dst_addr.ip);
        const n = sendTo(handle, dst_ip, dgram.dst_addr.port, dgram.data[0..dgram.len]) catch break;
        if (n != dgram.len) break;
        sent += 1;
    }
    return sent;
}

test "udp: posix transmit batch sends the successful prefix" {
    if (comptime build_options.enable_zlstack) return error.SkipZigTest;
    const testing = std.testing;
    const receiver = try open(0);
    defer close(receiver) catch unreachable; // unreachable-proof: receiver is a live test socket
    const sender = try open(0);
    defer close(sender) catch unreachable; // unreachable-proof: sender is a live test socket
    const fd = socket_traits.HandleCodec.decodePosixFd(receiver).?;
    var addr: std.posix.sockaddr.in = undefined;
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    const rc = std.os.linux.getsockname(fd, @ptrCast(&addr), &addr_len);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
    const Datagram = struct { data: []const u8, len: usize, dst_addr: Destination };
    const dst = Destination{ .family = .ipv4, .ip = 0x7f000001, .port = std.mem.bigToNative(u16, addr.port) };
    const datagrams = [_]Datagram{
        .{ .data = "one", .len = 3, .dst_addr = dst },
        .{ .data = "two", .len = 4, .dst_addr = dst },
    };
    try testing.expectEqual(@as(usize, 1), sendTransmitBatch(sender, &datagrams));
    var buffer: [32]u8 = undefined;
    const received = try recv(receiver, &buffer);
    try testing.expectEqualStrings("one", buffer[0..received.n]);

    // 该旧版目的地类型没有 IPv6 地址。在该描述符处
    // 停止，不提交有效后缀。
    const ipv6_then_ipv4 = [_]Datagram{
        .{ .data = "v6", .len = 2, .dst_addr = .{ .family = .ipv6, .ip = 0, .port = dst.port } },
        .{ .data = "after-v6", .len = 8, .dst_addr = dst },
    };
    try testing.expectEqual(@as(usize, 0), sendTransmitBatch(sender, &ipv6_then_ipv4));
    try testing.expectError(error.WouldBlock, recv(receiver, &buffer));

    const oversized = try testing.allocator.alloc(u8, 65536);
    defer testing.allocator.free(oversized);
    @memset(oversized, 0);
    const kernel_prefix = [_]Datagram{
        .{ .data = "first", .len = 5, .dst_addr = dst },
        .{ .data = oversized, .len = oversized.len, .dst_addr = dst },
        .{ .data = "last", .len = 4, .dst_addr = dst },
    };
    try testing.expectEqual(@as(usize, 1), sendTransmitBatch(sender, &kernel_prefix));
    const first = try recv(receiver, &buffer);
    try testing.expectEqualStrings("first", buffer[0..first.n]);
    try testing.expectError(error.WouldBlock, recv(receiver, &buffer));
    try testing.expectEqual(@as(usize, 1), sendTransmitBatch(sender, kernel_prefix[2..]));
    const last = try recv(receiver, &buffer);
    try testing.expectEqualStrings("last", buffer[0..last.n]);
}

test "udp: posix GSO sends equal-size datagrams to same destination" {
    if (comptime build_options.enable_zlstack) return error.SkipZigTest;
    const testing = std.testing;
    const receiver = try open(0);
    const fd = socket_traits.HandleCodec.decodePosixFd(receiver).?;
    defer _ = std.os.linux.close(fd);
    const sender = try open(0);
    const sfd = socket_traits.HandleCodec.decodePosixFd(sender).?;
    defer _ = std.os.linux.close(sfd);
    var addr: std.posix.sockaddr.in = undefined;
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in);
    const rc = std.os.linux.getsockname(fd, @ptrCast(&addr), &addr_len);
    try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32, port: u16 };
    const Datagram = struct { data: []const u8, len: usize, dst_addr: Destination };
    const dst = Destination{ .family = .ipv4, .ip = 0x7f000001, .port = std.mem.bigToNative(u16, addr.port) };
    var a = [_]u8{ 'a', 'b', 'c' };
    var b = [_]u8{ 'd', 'e', 'f' };
    const batch = [_]Datagram{
        .{ .data = &a, .len = a.len, .dst_addr = dst },
        .{ .data = &b, .len = b.len, .dst_addr = dst },
    };
    try testing.expectEqual(@as(usize, 2), sendTransmitBatch(sender, &batch));
    var buf: [8]u8 = undefined;
    const r1 = try recv(receiver, &buf);
    if (r1.n == 6) {
        // 接收端开启 UDP_GRO 后可能把两段合并为一次 recv。
        try testing.expectEqualStrings("abcdef", buf[0..r1.n]);
    } else {
        try testing.expectEqualStrings("abc", buf[0..r1.n]);
        const r2 = try recv(receiver, &buf);
        try testing.expectEqualStrings("def", buf[0..r2.n]);
    }
}

test "udp: posix batch submits IPv6 and IPv4 together on a dual stack socket" {
    if (comptime build_options.enable_zlstack) return error.SkipZigTest;
    const testing = std.testing;
    const linux = std.os.linux;
    const receiver = try open(0);
    defer close(receiver) catch unreachable; // unreachable-proof: receiver is a live test socket
    const sender = try open(0);
    defer close(sender) catch unreachable; // unreachable-proof: sender is a live test socket
    const fd = socket_traits.HandleCodec.decodePosixFd(receiver).?;
    var addr: std.posix.sockaddr.in6 = undefined;
    var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.in6);
    const rc = linux.getsockname(fd, @ptrCast(&addr), &addr_len);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    if (addr.family != std.posix.AF.INET6) return error.SkipZigTest;
    const Destination = struct { family: enum { ipv4, ipv6 }, ip: u32 = 0, ip6: [16]u8 = @splat(0), port: u16 };
    const Datagram = struct { data: []const u8, len: usize, dst_addr: Destination };
    const port = std.mem.bigToNative(u16, addr.port);
    var loopback: [16]u8 = @splat(0);
    loopback[15] = 1;
    const batch = [_]Datagram{
        .{ .data = "v6", .len = 2, .dst_addr = .{ .family = .ipv6, .ip6 = loopback, .port = port } },
        .{ .data = "v4", .len = 2, .dst_addr = .{ .family = .ipv4, .ip = 0x7f000001, .port = port } },
    };
    try testing.expectEqual(@as(usize, 2), sendTransmitBatch(sender, &batch));
    for (batch) |dgram| {
        var buffer: [8]u8 = undefined;
        const received = try recv(receiver, &buffer);
        try testing.expectEqualStrings(dgram.data, buffer[0..received.n]);
    }
}

pub inline fn allocTxBuffer() ?[]u8 {
    if (comptime @hasDecl(backend_socket, "allocTxBuffer")) {
        return backend_socket.allocTxBuffer();
    }
    return null;
}

pub inline fn releaseTxBuffer(slice: []u8) void {
    if (comptime @hasDecl(backend_socket, "releaseTxBuffer")) {
        backend_socket.releaseTxBuffer(slice);
    }
}
