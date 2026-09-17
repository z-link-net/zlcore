const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const runtime = @import("runtime.zig");
const ipc = @import("ipc.zig");
const ipc_client = @import("ipc_client.zig");
const transfer = @import("transfer.zig");

const ShmDescriptor = zabi.ipc.ShmDescriptor;
const BindPortReq = zabi.ipc.BindPortReq;
const BindPortResp = zabi.ipc.BindPortResp;

pub const UdpHandle = u64;
pub const UdpRecv = struct {
    n: usize,
    conn_id: UdpHandle,
};

const UdpSocket = struct {
    handle: UdpHandle,
    local_port: u16,
    state: conn.ConnState,
    rx_eventfd: i32,
    mutex: Mutex,

    pub fn create(handle: UdpHandle, port: u16) *UdpSocket {
        const sock = std.heap.c_allocator.create(UdpSocket) catch unreachable;
        sock.* = .{
            .handle = handle,
            .local_port = port,
            .state = .bound,
            .rx_eventfd = -1,
            .mutex = .{},
        };
        return sock;
    }
};

var udp_sockets = std.AutoHashMap(UdpHandle, *UdpSocket).init(std.heap.c_allocator);
var udp_mutex = Mutex{};

pub fn udpOpen(local_port: u16) !UdpHandle {
    ipc_client.initRuntime();

    runtime.lockControlMutex("udpOpen");
    defer runtime.control_mutex.unlock();
    const req = BindPortReq{ .port = local_port };
    const resp = try ipc_client.issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_udp_port, req, null, null);

    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);

    const sock = UdpSocket.create(resp.listener_id, local_port);
    {
        udp_mutex.lock();
        defer udp_mutex.unlock();
        try udp_sockets.put(resp.listener_id, sock);
    }

    const c = std.heap.c_allocator.create(conn.Connection) catch unreachable;
    c.* = .{
        .conn_id = resp.listener_id,
        .state = .bound,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    try conn.putConn(resp.listener_id, c);

    return resp.listener_id;
}

pub fn udpClose(handle: UdpHandle) !void {
    udp_mutex.lock();
    const kv = udp_sockets.fetchRemove(handle) orelse {
        udp_mutex.unlock();
        return;
    };
    udp_mutex.unlock();

    const sock = kv.value;
    sock.mutex.lock();
    defer sock.mutex.unlock();

    if (sock.rx_eventfd >= 0) {
        _ = std.os.linux.close(sock.rx_eventfd);
    }

    try transfer.close(handle);

    _ = conn.removeConn(handle);

    std.heap.c_allocator.destroy(sock);
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    if (sock.state != .bound) return error.ConnectionClosed;

    const encoded_conn_id: u64 = @as(u64, dst_ip) << 32 | @as(u64, dst_port) << 16 | (handle & 0xFFFF);

    const buf_ptr_idx = shm.shmAllocBufferWithWatermark(false) orelse return error.WouldBlock;
    const slice = if (shm.g_buffers) |buffers| buffers[buf_ptr_idx * shm.g_buffer_size .. buf_ptr_idx * shm.g_buffer_size + shm.g_buffer_size] else return error.WouldBlock;
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = encoded_conn_id,
        .buf_index = buf_ptr_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = ShmDescriptor.FLAG_UDP,
    };

    if (!shm.txPush(desc)) {
        shm.shmReleaseBuffer(buf_ptr_idx);
        return error.WouldBlock;
    }

    return write_len;
}

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    if (shm.poolUdpRxPop(&udp_desc)) {
        const read_len = @min(out.len, udp_desc.data_len);
        const base_idx = udp_desc.slot_id * shm.g_buffer_size + udp_desc.data_offset;
        const slice = if (shm.g_buffers) |buffers| buffers[base_idx .. base_idx + udp_desc.data_len] else return error.WouldBlock;
        @memcpy(out[0..read_len], slice[0..read_len]);
        shm.shmReleaseBuffer(udp_desc.slot_id);
        return .{ .n = read_len, .conn_id = handle };
    }

    var desc: ShmDescriptor = undefined;
    if (shm.poolRxPop(&desc)) {
        const read_len = @min(out.len, desc.len);
        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + desc.len] else return error.WouldBlock;
        @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);
        shm.shmReleaseBuffer(desc.buf_index);
        return .{ .n = read_len, .conn_id = handle };
    }

    return error.WouldBlock;
}

pub fn recvZc(handle: UdpHandle) !conn.ZcBuffer {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    if (shm.poolUdpRxPop(&udp_desc)) {
        const base_idx = udp_desc.slot_id * shm.g_buffer_size + udp_desc.data_offset;
        const slice = if (shm.g_buffers) |buffers| buffers[base_idx .. base_idx + udp_desc.data_len] else return error.WouldBlock;
        return conn.ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, udp_desc.slot_id) + 2),
        };
    }

    var desc: ShmDescriptor = undefined;
    if (shm.poolRxPop(&desc)) {
        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + desc.len] else return error.WouldBlock;
        return conn.ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }

    return error.WouldBlock;
}

pub fn recvUdpZc(handle: UdpHandle) !@import("../../traits/socket.zig").UdpDatagramView {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var udp_desc: zabi.shm_pool.ShmUdpDesc = undefined;
    if (shm.poolUdpRxPop(&udp_desc)) {
        const base_idx = udp_desc.slot_id * shm.g_buffer_size + udp_desc.data_offset;
        const slice = if (shm.g_buffers) |buffers| buffers[base_idx .. base_idx + udp_desc.data_len] else return error.WouldBlock;
        return .{
            .data = slice,
            .remote_ip = udp_desc.src_ip,
            .remote_port = udp_desc.src_port,
            .local_port = udp_desc.dst_port,
            .lease_handle = @ptrFromInt(@as(usize, udp_desc.slot_id) + 2),
            .gso_size = udp_desc.gso_size,
        };
    }

    var desc: ShmDescriptor = undefined;
    if (shm.poolRxPop(&desc)) {
        const slice = if (shm.g_buffers) |buffers| buffers[desc.buf_index * shm.g_buffer_size .. desc.buf_index * shm.g_buffer_size + desc.len] else return error.WouldBlock;
        return .{
            .data = slice,
            .remote_ip = 0,
            .remote_port = 0,
            .local_port = sock.local_port,
            .lease_handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
            .gso_size = 0,
        };
    }

    return error.WouldBlock;
}
