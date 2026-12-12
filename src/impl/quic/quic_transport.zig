//! QUIC 传输适配层，实现 zlquic 的 TransportProvider 接口。
// QUIC 传输适配层 — 实现 zlquic 的 TransportProvider 接口
//
// 职责边界：
//   - 本文件属于 zlcore，将 zlcore 的 UDP 抽象适配为 zlquic 的 TransportProvider
//   - zlquic 通过此 provider 获取 UDP 收发能力，不直接依赖 zlcore.protocols.udp
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（定义 TransportProvider 接口）
//   zlcore 实现 TransportProvider，在初始化 zlquic 引擎时注入

const std = @import("std");
const udp_api = @import("../../protocols/udp.zig");

// 导入 zlquic 的 TransportProvider 接口定义
const zlquic = @import("zlquic");
const tp = zlquic.transport_provider;

/// QUIC 传输提供者 — 基于 zlcore 的 UDP 抽象实现
pub const QuicTransportProvider = struct {
    allocator: std.mem.Allocator,

    pub fn create(allocator: std.mem.Allocator) !*QuicTransportProvider {
        const self = try allocator.create(QuicTransportProvider);
        self.* = .{ .allocator = allocator };
        return self;
    }

    pub fn destroy(self: *QuicTransportProvider) void {
        self.allocator.destroy(self);
    }

    pub fn provider(self: *QuicTransportProvider) tp.TransportProvider {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = tp.TransportProvider.VTable{
        .open = open,
        .close = close,
        .sendTo = sendTo,
        .recv = recv,
        .release = release,
        .recvDatagram = recvDatagram,
        .recvBatch = recvBatch,
        .sendToAddr = sendToAddr,
        .sendBatch = sendBatch,
        .sendTransmitBatch = sendTransmitBatch,
        .flushTx = flushTx,
        .acquireTxBuffer = acquireTxBuffer,
        .releaseTxBuffer = releaseTxBuffer,
    };

    fn acquireTxBuffer(ptr: *anyopaque, handle: tp.UdpHandle) ?[]u8 {
        _ = ptr;
        _ = handle;
        return udp_api.allocTxBuffer();
    }

    fn releaseTxBuffer(ptr: *anyopaque, handle: tp.UdpHandle, buf: []u8) void {
        _ = ptr;
        _ = handle;
        udp_api.releaseTxBuffer(buf);
    }

    fn open(ptr: *anyopaque, local_port: u16) anyerror!tp.UdpHandle {
        _ = ptr;
        return try udp_api.open(local_port);
    }

    fn close(ptr: *anyopaque, handle: tp.UdpHandle) void {
        _ = ptr;
        udp_api.close(handle) catch |err| {
            std.log.warn("QuicTransportProvider close: {any}", .{err});
        };
    }

    fn sendTo(ptr: *anyopaque, handle: tp.UdpHandle, dst_ip: u32, dst_port: u16, data: []const u8) anyerror!usize {
        _ = ptr;
        return udp_api.sendTo(handle, dst_ip, dst_port, data);
    }

    /// 契约：当前 UDP 抽象面（zlstack daemon 控制命令与 posix sendTo）只携带
    /// IPv4 u32 目的地址，非 IPv4 一律显式报 AddressFamilyNotSupported（绝不回落
    /// 到其他通路）。完整 IPv6 支持需联动扩展 daemon IPC 命令布局，属跨仓工作。
    fn sendToAddr(ptr: *anyopaque, handle: tp.UdpHandle, addr: tp.RemoteAddr, data: []const u8) anyerror!usize {
        _ = ptr;
        if (addr.family != .ipv4) return error.AddressFamilyNotSupported;
        return udp_api.sendTo(handle, addr.ip, addr.port, data);
    }

    fn sendBatch(ptr: *anyopaque, handle: tp.UdpHandle, msgs: []const tp.BatchMsg) usize {
        _ = ptr;
        return udp_api.sendBatch(handle, msgs);
    }

    fn sendTransmitBatch(ptr: *anyopaque, handle: tp.UdpHandle, dgrams: []const tp.TransmitDatagram) usize {
        _ = ptr;
        return udp_api.sendTransmitBatch(handle, dgrams);
    }

    fn flushTx(ptr: *anyopaque, handle: tp.UdpHandle) void {
        _ = ptr;
        _ = handle;
        udp_api.flushPendingTxNotify();
    }

    fn recv(ptr: *anyopaque, handle: tp.UdpHandle, out: []u8) anyerror!tp.UdpDatagram {
        _ = ptr;
        const result = try udp_api.recv(handle, out);
        // P3-13: 能把源地址透传就透传。zlstack 后端的 UdpRecv 不携带地址
        // （数据面在 daemon 侧解析），posix 后端携带；用 comptime 分流，
        // 避免把 0.0.0.0:0 当成真实对端上报给 QUIC 引擎。
        const remote_ip: u32 = if (comptime @hasField(udp_api.RecvResult, "remote_ip")) result.remote_ip else 0;
        const remote_port: u16 = if (comptime @hasField(udp_api.RecvResult, "remote_port")) result.remote_port else 0;
        return .{
            .data = out[0..result.n],
            .remote_ip = remote_ip,
            .remote_port = remote_port,
        };
    }

    fn releaseBufferHandle(handle: ?*anyopaque) void {
        if (handle) |h| {
            udp_api.releaseZcBuffer(h);
        }
    }

    fn recvDatagram(ptr: *anyopaque, handle: tp.UdpHandle) anyerror!tp.UdpDatagram {
        _ = ptr;
        const dgram = try udp_api.recvDatagramZc(handle);
        return .{
            .data = dgram.data,
            .remote_ip = dgram.remote_ip,
            .remote_port = dgram.remote_port,
            .local_port = dgram.local_port,
            .lease_handle = dgram.lease_handle,
            .release_fn = releaseBufferHandle,
        };
    }

    fn recvBatch(ptr: *anyopaque, handle: tp.UdpHandle, out: []tp.UdpDatagram) anyerror!usize {
        _ = ptr;
        if (out.len == 0) return 0;
        var views: [64]udp_api.UdpDatagramView = undefined;
        const max_count = @min(out.len, 64);
        const got = udp_api.recvBatchZc(handle, views[0..max_count]);
        for (0..got) |i| {
            const v = &views[i];
            out[i] = .{
                .data = v.data,
                .remote_ip = v.remote_ip,
                .remote_port = v.remote_port,
                .local_port = v.local_port,
                .lease_handle = v.lease_handle,
                .gso_size = v.gso_size,
                .release_fn = releaseBufferHandle,
                .remote_family = .ipv4,
            };
        }
        return got;
    }

    fn release(ptr: *anyopaque, dgram: *tp.UdpDatagram) void {
        _ = ptr;
        if (dgram.lease_handle) |h| {
            udp_api.releaseZcBuffer(h);
            dgram.lease_handle = null;
        }
    }
};
