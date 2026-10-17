const std = @import("std");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
const shm = @import("shm.zig");
const conn = @import("conn.zig");
const runtime = @import("runtime.zig");
const ipc = @import("ipc.zig");
const ipc_client = @import("ipc_client.zig");
const transfer = @import("transfer.zig");
const stats = @import("stats.zig");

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
    tx_eventfd: i32,
    mutex: Mutex,

    pub fn create(handle: UdpHandle, port: u16) *UdpSocket {
        const sock = std.heap.c_allocator.create(UdpSocket) catch unreachable;
        sock.* = .{
            .handle = handle,
            .local_port = port,
            .state = .bound,
            .rx_eventfd = -1,
            .tx_eventfd = -1,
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

    {
        udp_mutex.lock();
        defer udp_mutex.unlock();
        var it = udp_sockets.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.*.local_port == local_port) {
                return entry.key_ptr.*;
            }
        }
    }

    const req = BindPortReq{ .port = local_port };
    const resp = try ipc_client.issueIpcCommand(ipc.uds_fd, BindPortResp, .bind_udp_port, req, null, null);

    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);

    const sock = UdpSocket.create(resp.listener_id, local_port);
    {
        udp_mutex.lock();
        defer udp_mutex.unlock();
        try udp_sockets.put(resp.listener_id, sock);
    }

    const c = try conn.allocConn();
    c.conn_id = resp.listener_id;
    c.state = .bound;
    c.rx_eventfd = -1;
    c.tx_eventfd = -1;
    c.partial_desc = null;
    c.mutex = .{};
    c.ipc_owned = true;
    try conn.putConnCached(resp.listener_id, c);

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
    defer std.heap.c_allocator.destroy(sock);

    sock.mutex.lock();
    sock.state = .closed;
    const rx_fd = sock.rx_eventfd;
    const tx_fd = sock.tx_eventfd;
    sock.rx_eventfd = -1;
    sock.tx_eventfd = -1;
    sock.mutex.unlock();

    if (rx_fd >= 0) {
        _ = std.os.linux.close(rx_fd);
    }
    if (tx_fd >= 0 and tx_fd != ipc.app_tx_eventfd) {
        _ = std.os.linux.close(tx_fd);
    }

    transfer.close(handle) catch {};
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const sock = udp_sockets.get(handle) orelse {
        std.log.err("[UDP_SENDTO_ERR] handle=0x{x} not found in udp_sockets! map_count={}", .{ handle, udp_sockets.count() });
        return error.BadFd;
    };

    if (sock.state != .bound) {
        std.log.err("[UDP_SENDTO_ERR] handle=0x{x} state not bound: {any}", .{ handle, sock.state });
        return error.ConnectionClosed;
    }

    const encoded_conn_id: u64 = @as(u64, dst_ip) << 32 | @as(u64, dst_port) << 16 | (@as(u64, sock.local_port) & 0xFFFF);

    const buf_ptr_idx = shm.shmAllocBufferWithWatermark(false) orelse {
        std.log.err("[UDP_SENDTO_ERR] shmAllocBufferWithWatermark failed (WouldBlock)", .{});
        return error.WouldBlock;
    };
    const slice = if (shm.g_buffers) |buffers| buffers[buf_ptr_idx * shm.g_buffer_size .. buf_ptr_idx * shm.g_buffer_size + shm.g_buffer_size] else {
        std.log.err("[UDP_SENDTO_ERR] g_buffers is null!", .{});
        return error.WouldBlock;
    };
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
        std.log.err("[UDP_SENDTO_ERR] txPush returned false!", .{});
        shm.shmReleaseBuffer(buf_ptr_idx);
        return error.WouldBlock;
    }

    const tx_fd = if (sock.tx_eventfd >= 0) sock.tx_eventfd else ipc.app_tx_eventfd;
    if (tx_fd >= 0) {
        const val: u64 = 1;
        const w_rc = std.os.linux.write(tx_fd, @ptrCast(&val), 8);
        const w_err = std.os.linux.errno(w_rc);
        if (w_err != .SUCCESS) {
            std.log.err("[UDP_SENDTO_ERR] write to tx_fd={} failed: {any}", .{ tx_fd, w_err });
        }
        _ = stats.ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
    } else {
        std.log.err("[UDP_SENDTO_ERR] no valid tx_fd! sock.tx_eventfd={} ipc.app_tx_eventfd={}", .{ sock.tx_eventfd, ipc.app_tx_eventfd });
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

    return error.WouldBlock;
}

pub fn recvUdpZc(handle: UdpHandle) !@import("../../traits/socket.zig").UdpDatagramView {
    _ = udp_sockets.get(handle) orelse return error.BadFd;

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

    return error.WouldBlock;
}
