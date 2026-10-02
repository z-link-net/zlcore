// impl/quic/quic_transport.zig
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

    // UDP 句柄包装（将 zlcore 的 UdpHandle 封装为 zlquic 期望的不透明句柄）
    pub const UdpHandleWrapper = struct {
        handle: udp_api.Handle,
        local_port: u16,
    };

    // 接收到的数据报包装
    pub const DatagramWrapper = struct {
        data: []const u8,
        src_ip: u32,
        src_port: u16,
        buf: []u8,
    };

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
    };

    fn open(ptr: *anyopaque, local_port: u16) anyerror!tp.UdpHandle {
        const self: *QuicTransportProvider = @ptrCast(@alignCast(ptr));
        const handle = try udp_api.open(local_port);
        const wrapper = try self.allocator.create(UdpHandleWrapper);
        wrapper.* = .{
            .handle = handle,
            .local_port = local_port,
        };
        return @ptrCast(wrapper);
    }

    fn close(ptr: *anyopaque, handle: tp.UdpHandle) void {
        const self: *QuicTransportProvider = @ptrCast(@alignCast(ptr));
        const wrapper: *UdpHandleWrapper = @ptrCast(@alignCast(handle));
        udp_api.close(wrapper.handle) catch |err| {
            std.debug.print("QuicTransportProvider close: {any}\n", .{err});
        };
        self.allocator.destroy(wrapper);
    }

    fn sendTo(ptr: *anyopaque, handle: tp.UdpHandle, dst_ip: u32, dst_port: u16, data: []const u8) anyerror!usize {
        _ = ptr;
        const wrapper: *UdpHandleWrapper = @ptrCast(@alignCast(handle));
        return udp_api.sendTo(wrapper.handle, dst_ip, dst_port, data);
    }

    fn recv(ptr: *anyopaque, handle: tp.UdpHandle, out: []u8) anyerror!tp.UdpDatagram {
        _ = ptr;
        const wrapper: *UdpHandleWrapper = @ptrCast(@alignCast(handle));
        const result = try udp_api.recv(wrapper.handle, out);
        return .{
            .data = out[0..result.n],
            .src_ip = 0, // zlcore 的 UdpRecv 不直接返回 IP，需要通过 conn_id 映射
            .src_port = 0,
            ._opaque = null,
        };
    }

    fn release(ptr: *anyopaque, dgram: *tp.UdpDatagram) void {
        _ = ptr;
        _ = dgram;
        // zlcore 的 UDP recv 使用调用方提供的缓冲，无需额外释放
    }
};
