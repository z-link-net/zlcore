// udp.zig
// UDP 协议抽象（zlcore 平台层）
//
// 职责：
//   - 定义 zlcore 自有的 UDP 协议接口（脱离 zlstack/zlink 具体实现）
//   - 让 zlquic 等上层模块通过 zlcore.protocols.udp 访问 UDP 能力
//   - 当前默认实现走 zlstack_socket，未来可替换为 posix/内核 UDP

const std = @import("std");
const zlstack_socket = @import("../backends/zlstack/socket.zig");

/// UDP 句柄（u64 opaque，0 是 sentinel 表示无效）
pub const Handle = zlstack_socket.UdpHandle;

/// UDP 接收结果（n = 字节数，conn_id = 发送方标识）
pub const RecvResult = zlstack_socket.UdpRecv;

/// 零拷贝 PacketBuf 类型（用于高性能接收路径）
pub const PacketBuf = zlstack_socket.PacketBuf;

/// 零拷贝 ZcBuffer 类型
pub const ZcBuffer = zlstack_socket.ZcBuffer;

/// 打开 UDP socket 绑定本地端口
/// v1 contract: 0 表示失败（u64 句柄空间，0 = sentinel）
pub fn open(local_port: u16) !Handle {
    return try zlstack_socket.udpOpen(local_port);
}

/// 关闭 UDP socket
pub fn close(handle: Handle) !void {
    return try zlstack_socket.udpClose(handle);
}

/// 发送数据到远端
/// v1 contract: 返回实际发送字节数；> 0 = 成功
pub fn sendTo(handle: Handle, dst_ip: u32, dst_port: u16, data: []const u8) !usize {
    return try zlstack_socket.udpSendTo(handle, dst_ip, dst_port, data);
}

/// 接收 UDP 数据
/// v1 contract: RecvResult.n = 接收字节数；conn_id = 发送方句柄
pub fn recv(handle: Handle, out: []u8) !RecvResult {
    return try zlstack_socket.udpRecv(handle, out);
}

/// 零拷贝接收（直接拿到底层 buffer 引用，无需 memcpy）
/// v1 contract: 调用方必须调用 releaseZcBuffer 释放，否则内存泄漏
pub fn recvZc(handle: Handle) !ZcBuffer {
    return try zlstack_socket.recvZc(handle);
}

/// 释放零拷贝 buffer
pub fn releaseZcBuffer(zc_handle: *anyopaque) void {
    zlstack_socket.releaseZcBuffer(zc_handle);
}
