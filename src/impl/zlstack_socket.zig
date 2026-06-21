// zlstack_socket.zig
// 基于 UDS 控制面与共享 HugePage 内存池的 Socket API 实现 (免编译依赖 zlstack)
const std = @import("std");
const socket_traits = @import("../traits/socket.zig");
const zabi = @import("zlstack_abi");
const shm_pool = zabi.shm_pool;
const ShmPool = shm_pool.ShmPool;
const ShmDescriptor = zabi.ipc.ShmDescriptor;
const Mutex = @import("../utils/mutex.zig").Mutex;

pub const SocketEvent = socket_traits.SocketEvent;
pub const WorkerConfig = socket_traits.WorkerConfig;
pub const SendRequest = socket_traits.SendRequest;

pub const SHARD_SHIFT = 48;

// Connection tracker
pub const ConnState = enum {
    init,
    bound,
    listening,
    connecting,
    connected,
    closing,
    closed,
    fallback,
};

pub const ZcBuffer = struct {
    data: []const u8,
    handle: *anyopaque,
};

pub const UdpHandle = u64;
pub const UdpRecv = struct {
    n: usize,
    conn_id: UdpHandle,
};

pub const PacketBuf = extern struct {
    buf_addr: [*]u8,
    ol_flags: u64,
    data_off: u16,
    data_len: u16,
    buf_len: u16,
    refcnt: u16,
    owner_core: u16,
    l2_len: u8,
    l3_len: u8,
    l4_len: u8,
    _padding: [35]u8 = [_]u8{0} ** 35,

    next: ?*PacketBuf = null,
    seq: u32 = 0,
    tx_time_ns: u64 = 0,
    free_cb: ?*const fn (*PacketBuf) void = null,
    free_ctx: ?*anyopaque = null,
};

pub const StageStats = struct {
    poll_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    poll_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    ingest_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    ingest_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    backend_rx_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    backend_rx_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    zlink_ingest_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    zlink_ingest_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    drain_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    drain_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    advance_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    advance_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    flush_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    flush_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_recv_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_recv_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_parse_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_parse_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_handler_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_handler_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_pipeline_steps: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_send_attempts: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_send_wouldblock: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    completion_send_ready_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_send_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    app_send_ns: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    zig_api_send_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
    zig_api_recv_calls: std.atomic.Value(u64) = std.atomic.Value(u64).init(0),
};

pub const DebugAfXdpInfo = extern struct {
    stage_name: [32]u8 = std.mem.zeroes([32]u8),
    ifindex: u32 = 0,
    queue_id: u32 = 0,
    bind_ok: bool = false,
    umem_allocated: bool = false,
    wakeup_count: u64 = 0,
    poll_fd_calls: u64 = 0,
    rx_seen_packets: u64 = 0,
    rx_dropped_sys: u64 = 0,
    poll_calls: u64 = 0,
    poll_sys_calls: u64 = 0,
    poll_sys_time_total_ns: u64 = 0,
    poll_sys_time_max_ns: u64 = 0,
};

var is_initialized = std.atomic.Value(bool).init(false);
var uds_fd: i32 = -1;
var control_mutex = Mutex{};
var pool: ShmPool = undefined;
var g_worker_count: usize = 1;

// Global StageStats
pub var g_stage_stats = StageStats{};
pub fn globalStageStats() *StageStats {
    return &g_stage_stats;
}

// Global Connection Map
const Connection = struct {
    conn_id: u64,
    state: ConnState,
    rx_eventfd: i32,
    tx_eventfd: i32,
    partial_desc: ?ShmDescriptor = null,
    // Buffer for descriptors retrieved from the shared rx_ring
    rx_descs: std.Deque(ShmDescriptor),
    mutex: Mutex,
};

var conns_mutex = Mutex{};
var conns = std.AutoHashMap(u64, *Connection).init(std.heap.c_allocator);

// Worker thread events
const WorkerState = struct {
    event_queue: std.Deque(SocketEvent),
    mutex: Mutex,
};
var g_worker_states: [128]WorkerState = undefined;

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    if (std.c.getenv("ZLSTACK_WORKERS")) |w_str| {
        return std.fmt.parseInt(usize, std.mem.span(w_str), 10) catch 1;
    }
    return 1;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    if (std.c.getenv("ZLSTACK_QUEUES")) |q_str| {
        return std.fmt.parseInt(usize, std.mem.span(q_str), 10) catch 1;
    }
    return 1;
}

/// 初始化运行时
pub fn initRuntime() void {
    if (is_initialized.swap(true, .seq_cst)) return;

    // Load worker count
    g_worker_count = getWorkersCount(std.heap.c_allocator);

    // Initialize worker states
    for (0..128) |i| {
        g_worker_states[i] = .{
            .event_queue = std.Deque(SocketEvent).empty,
            .mutex = .{},
        };
    }

    // Connect to UDS Socket
    const fd_raw = std.os.linux.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM, 0);
    const signed_fd = @as(isize, @bitCast(fd_raw));
    if (signed_fd < 0) {
        std.log.err("initRuntime: socket create failed", .{});
        std.process.exit(1);
    }
    uds_fd = @intCast(signed_fd);

    var addr = std.os.linux.sockaddr.un{
        .path = undefined,
    };
    const path = "/var/run/zlstack.sock";
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;

    const connect_rc = std.os.linux.connect(uds_fd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un));
    if (std.os.linux.errno(connect_rc) != .SUCCESS) {
        std.log.err("initRuntime: connect to zlstackd failed, path: {s}", .{path});
        std.process.exit(1);
    }

    // Register application
    const header = zabi.ipc.IpcHeader{
        .msg_type = .register_app,
        .len = @sizeOf(zabi.ipc.RegisterAppReq),
    };
    const req = zabi.ipc.RegisterAppReq{
        .pid = std.os.linux.getpid(),
        .worker_count = @intCast(g_worker_count),
    };

    control_mutex.lock();
    defer control_mutex.unlock();

    _ = std.os.linux.write(uds_fd, @ptrCast(&header), @sizeOf(zabi.ipc.IpcHeader));
    _ = std.os.linux.write(uds_fd, @ptrCast(&req), @sizeOf(zabi.ipc.RegisterAppReq));

    var resp_header: zabi.ipc.IpcHeader = undefined;
    readExact(uds_fd, @ptrCast(&resp_header)) catch |err| {
        std.log.err("initRuntime: read register response header failed: {any}", .{err});
        std.process.exit(1);
    };

    if (resp_header.msg_type != .register_app) {
        std.log.err("initRuntime: register response has invalid msg_type: {any}", .{resp_header.msg_type});
        std.process.exit(1);
    }

    var resp: zabi.ipc.RegisterAppResp = undefined;
    readExact(uds_fd, @ptrCast(&resp)) catch |err| {
        std.log.err("initRuntime: read register response body failed: {any}", .{err});
        std.process.exit(1);
    };

    if (resp.status != 0) {
        std.log.err("initRuntime: register app failed, status: {d}", .{resp.status});
        std.process.exit(1);
    }

    // mmap the HugePage pool file
    const hugepage_path_len = std.mem.indexOfScalar(u8, &resp.hugepage_path, 0) orelse resp.hugepage_path.len;
    const path_slice = resp.hugepage_path[0..hugepage_path_len];

    // Open file
    var path_buf: [256:0]u8 = undefined;
    const path_z = std.fmt.bufPrintZ(&path_buf, "{s}", .{path_slice}) catch unreachable;

    const fd_raw2 = std.os.linux.open(path_z.ptr, @bitCast(@as(u32, 2)), 0o666); // O_RDWR = 2
    const errno = std.os.linux.errno(fd_raw2);
    if (errno != .SUCCESS) {
        std.log.err("initRuntime: open pool file failed, path: {s}, errno: {any}", .{path_slice, errno});
        std.process.exit(1);
    }
    const pool_fd: i32 = @intCast(fd_raw2);

    // Map memory
    const mmap_ptr = std.posix.mmap(
        null,
        resp.pool_size,
        .{ .READ = true, .WRITE = true },
        .{ .TYPE = .SHARED },
        pool_fd,
        0,
    ) catch |err| {
        _ = std.os.linux.close(pool_fd);
        std.log.err("initRuntime: mmap pool file failed: {any}", .{err});
        std.process.exit(1);
    };
    _ = std.os.linux.close(pool_fd);

    const header_ptr: *shm_pool.ShmPoolHeader = @ptrCast(@alignCast(mmap_ptr.ptr));
    const base_addr = @intFromPtr(mmap_ptr.ptr);

    const rx_ring_offset = resp.rx_ring_offset;
    const tx_ring_offset = resp.tx_ring_offset;
    const ring_capacity = header_ptr.ring_capacity;
    const buffer_count = header_ptr.buffer_count;

    const ref_counts_offset = tx_ring_offset + ring_capacity * @sizeOf(shm_pool.ShmSlot);
    const free_stack_offset = ref_counts_offset + buffer_count * @sizeOf(std.atomic.Value(u32));
    const buffers_offset = free_stack_offset + buffer_count * @sizeOf(u32);

    pool = ShmPool{
        .fd = -1,
        .hugepage_path = std.heap.c_allocator.dupe(u8, path_slice) catch unreachable,
        .mapped_size = resp.pool_size,
        .header = header_ptr,
        .rx_ring = @as([*]shm_pool.ShmSlot, @ptrFromInt(base_addr + rx_ring_offset))[0..ring_capacity],
        .tx_ring = @as([*]shm_pool.ShmSlot, @ptrFromInt(base_addr + tx_ring_offset))[0..ring_capacity],
        .ref_counts = @as([*]std.atomic.Value(u32), @ptrFromInt(base_addr + ref_counts_offset))[0..buffer_count],
        .free_stack = @as([*]u32, @ptrFromInt(base_addr + free_stack_offset))[0..buffer_count],
        .buffers = @as([*]u8, @ptrFromInt(base_addr + buffers_offset))[0..@as(usize, buffer_count) * header_ptr.buffer_size],
    };

    std.log.info("SDK client initialized successfully with pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), header_ptr.buffer_count });
}

pub fn getXdpDebugInfo() ?DebugAfXdpInfo {
    return null;
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    return config.worker_id;
}

pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
}

pub fn listen(port: u16) !u64 {
    initRuntime();

    const header = zabi.ipc.IpcHeader{
        .msg_type = .bind_port,
        .len = @sizeOf(zabi.ipc.BindPortReq),
    };
    const req = zabi.ipc.BindPortReq{
        .port = port,
    };

    control_mutex.lock();
    defer control_mutex.unlock();

    _ = std.os.linux.write(uds_fd, @ptrCast(&header), @sizeOf(zabi.ipc.IpcHeader));
    _ = std.os.linux.write(uds_fd, @ptrCast(&req), @sizeOf(zabi.ipc.BindPortReq));

    var resp: zabi.ipc.BindPortResp = undefined;
    try read_response_or_event(.bind_port, @ptrCast(&resp));

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.listener_id,
        .state = .listening,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .rx_descs = std.Deque(ShmDescriptor).empty,
        .mutex = .{},
    };
    try conns.put(resp.listener_id, conn);

    return resp.listener_id;
}

pub fn listenOnAllShards(port: u16) !void {
    _ = try listen(port);
}

pub fn accept(listener_id: u64) !u64 {
    const header = zabi.ipc.IpcHeader{
        .msg_type = .accept_conn,
        .len = @sizeOf(zabi.ipc.AcceptConnReq),
    };
    const req = zabi.ipc.AcceptConnReq{
        .listener_id = listener_id,
    };

    control_mutex.lock();
    defer control_mutex.unlock();

    _ = std.os.linux.write(uds_fd, @ptrCast(&header), @sizeOf(zabi.ipc.IpcHeader));
    _ = std.os.linux.write(uds_fd, @ptrCast(&req), @sizeOf(zabi.ipc.AcceptConnReq));

    var resp: zabi.ipc.AcceptConnResp = undefined;
    var fds = [2]i32{ -1, -1 };
    try read_response_or_event_with_fds(.accept_conn, @ptrCast(&resp), &fds);

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connected,
        .rx_eventfd = fds[0],
        .tx_eventfd = fds[1],
        .rx_descs = std.Deque(ShmDescriptor).empty,
        .mutex = .{},
    };
    try conns.put(resp.conn_id, conn);

    return resp.conn_id;
}

pub fn connect(host: []const u8, port: u16) !u64 {
    initRuntime();

    const ip = try resolveHost(host);

    const header = zabi.ipc.IpcHeader{
        .msg_type = .connect_req,
        .len = @sizeOf(zabi.ipc.ConnectReq),
    };
    const req = zabi.ipc.ConnectReq{
        .remote_ip = ip,
        .remote_port = port,
    };

    control_mutex.lock();
    defer control_mutex.unlock();

    _ = std.os.linux.write(uds_fd, @ptrCast(&header), @sizeOf(zabi.ipc.IpcHeader));
    _ = std.os.linux.write(uds_fd, @ptrCast(&req), @sizeOf(zabi.ipc.ConnectReq));

    var resp: zabi.ipc.ConnectResp = undefined;
    var fds = [2]i32{ -1, -1 };
    try read_response_or_event_with_fds(.connect_req, @ptrCast(&resp), &fds);

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connecting,
        .rx_eventfd = fds[0],
        .tx_eventfd = fds[1],
        .rx_descs = std.Deque(ShmDescriptor).empty,
        .mutex = .{},
    };
    try conns.put(resp.conn_id, conn);

    return resp.conn_id;
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    conns_mutex.lock();
    const conn = conns.get(conn_id) orelse {
        conns_mutex.unlock();
        return error.BadFd;
    };
    conns_mutex.unlock();

    conn.mutex.lock();
    defer conn.mutex.unlock();

    if (conn.state == .closed) return error.ConnectionResetByPeer;

    const buf_idx = pool.allocBuffer() orelse {
        return error.WouldBlock;
    };

    const slice = pool.getBufferSlice(buf_idx);
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = conn_id,
        .buf_index = buf_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    if (!pool.txPush(desc)) {
        pool.releaseBuffer(buf_idx);
        return error.WouldBlock;
    }

    const val: u64 = 1;
    _ = std.os.linux.write(conn.tx_eventfd, @ptrCast(&val), 8);

    return write_len;
}

pub fn recv(conn_id: u64, out: []u8) !usize {
    conns_mutex.lock();
    const conn = conns.get(conn_id) orelse {
        conns_mutex.unlock();
        return error.BadFd;
    };
    conns_mutex.unlock();

    conn.mutex.lock();
    defer conn.mutex.unlock();

    var desc: ShmDescriptor = undefined;
    if (conn.partial_desc) |pd| {
        desc = pd;
        conn.partial_desc = null;
    } else {
        desc = conn.rx_descs.popFront() orelse {
            if (conn.state == .closed or conn.state == .closing) return 0;
            return error.WouldBlock;
        };
    }

    if (desc.len == 0) {
        if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
            conn.state = .closed;
            return 0;
        }
        if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
            conn.state = .closed;
            return error.ConnectionResetByPeer;
        }
        return 0;
    }

    const slice = pool.getBufferSlice(desc.buf_index);
    const read_len = @min(desc.len, out.len);
    @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);

    if (read_len < desc.len) {
        var remaining_desc = desc;
        remaining_desc.offset += @intCast(read_len);
        remaining_desc.len -= @intCast(read_len);
        conn.partial_desc = remaining_desc;
    } else {
        pool.releaseBuffer(desc.buf_index);
    }

    return read_len;
}

pub fn recvZc(conn_id: u64) !ZcBuffer {
    conns_mutex.lock();
    const conn = conns.get(conn_id) orelse {
        conns_mutex.unlock();
        return error.BadFd;
    };
    conns_mutex.unlock();

    conn.mutex.lock();
    defer conn.mutex.unlock();

    const desc = conn.rx_descs.popFront() orelse {
        if (conn.state == .closed or conn.state == .closing) {
            return ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
        }
        return error.WouldBlock;
    };

    if (desc.len == 0) {
        if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
            conn.state = .closed;
        } else if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
            conn.state = .closed;
            return error.ConnectionResetByPeer;
        }
        return ZcBuffer{ .data = &.{}, .handle = @ptrFromInt(1) };
    }

    const slice = pool.getBufferSlice(desc.buf_index);
    const data = slice[desc.offset .. desc.offset + desc.len];

    return ZcBuffer{
        .data = data,
        .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
    };
}

pub fn releaseZcBuffer(handle: *anyopaque) void {
    const val = @intFromPtr(handle);
    if (val > 1) {
        pool.releaseBuffer(@intCast(val - 2));
    }
}

pub fn close(conn_id: u64) !void {
    conns_mutex.lock();
    const conn = conns.get(conn_id) orelse {
        conns_mutex.unlock();
        return error.BadFd;
    };
    conns_mutex.unlock();

    conn.mutex.lock();
    if (conn.state == .closed) {
        conn.mutex.unlock();
        return;
    }
    conn.state = .closed;
    conn.mutex.unlock();

    const header = zabi.ipc.IpcHeader{
        .msg_type = .close_conn,
        .len = @sizeOf(zabi.ipc.CloseConnReq),
    };
    const req = zabi.ipc.CloseConnReq{
        .conn_id = conn_id,
    };

    control_mutex.lock();
    _ = std.os.linux.write(uds_fd, @ptrCast(&header), @sizeOf(zabi.ipc.IpcHeader));
    _ = std.os.linux.write(uds_fd, @ptrCast(&req), @sizeOf(zabi.ipc.CloseConnReq));

    var resp: zabi.ipc.CloseConnResp = undefined;
    read_response_or_event(.close_conn, @ptrCast(&resp)) catch {};
    control_mutex.unlock();

    conns_mutex.lock();
    _ = conns.remove(conn_id);
    conns_mutex.unlock();

    if (conn.rx_eventfd != -1) _ = std.os.linux.close(conn.rx_eventfd);
    if (conn.tx_eventfd != -1) _ = std.os.linux.close(conn.tx_eventfd);

    while (conn.rx_descs.popFront()) |desc| {
        pool.releaseBuffer(desc.buf_index);
    }
    conn.rx_descs.deinit(std.heap.c_allocator);

    std.heap.c_allocator.destroy(conn);
}

pub fn getStateById(conn_id: u64) ConnState {
    conns_mutex.lock();
    defer conns_mutex.unlock();
    if (conns.get(conn_id)) |conn| {
        return conn.state;
    }
    return .closed;
}

pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    initRuntime();

    _ = drainRxRing();

    const ws = &g_worker_states[worker_id];
    ws.mutex.lock();
    const current_len = ws.event_queue.len;
    ws.mutex.unlock();

    if (current_len > 0 or timeout_ms == 0) {
        return current_len;
    }

    var poll_fds = std.ArrayList(std.os.linux.pollfd).empty;
    defer poll_fds.deinit(std.heap.c_allocator);

    poll_fds.append(std.heap.c_allocator, .{
        .fd = uds_fd,
        .events = std.os.linux.POLL.IN,
        .revents = 0,
    }) catch unreachable;

    conns_mutex.lock();
    var it = conns.iterator();
    while (it.next()) |entry| {
        const conn = entry.value_ptr.*;
        if (conn.rx_eventfd != -1) {
            const target_worker = decodeShard(conn.conn_id) % g_worker_count;
            if (target_worker == worker_id) {
                poll_fds.append(std.heap.c_allocator, .{
                    .fd = conn.rx_eventfd,
                    .events = std.os.linux.POLL.IN,
                    .revents = 0,
                }) catch unreachable;
            }
        }
    }
    conns_mutex.unlock();

    const rc = std.posix.poll(poll_fds.items, timeout_ms) catch |err| {
        std.log.err("waitOn: poll failed: {any}", .{err});
        return err;
    };

    if (rc > 0) {
        for (poll_fds.items) |pfd| {
            if (pfd.revents & std.os.linux.POLL.IN != 0) {
                if (pfd.fd == uds_fd) {
                    control_mutex.lock();
                    var ev_header: zabi.ipc.IpcHeader = undefined;
                    const read_rc = std.os.linux.read(uds_fd, @ptrCast(&ev_header), @sizeOf(zabi.ipc.IpcHeader));
                    const signed_read = @as(isize, @bitCast(read_rc));
                    if (signed_read == @sizeOf(zabi.ipc.IpcHeader) and ev_header.magic == 0x5A4C5354) {
                        if (ev_header.msg_type == .async_event) {
                            var ev: zabi.ipc.AsyncEvent = undefined;
                            readExact(uds_fd, @ptrCast(&ev)) catch {};
                            routeAsyncEvent(ev) catch {};
                        }
                    }
                    control_mutex.unlock();
                } else {
                    var val: u64 = 0;
                    _ = std.os.linux.read(pfd.fd, @ptrCast(&val), 8);
                }
            }
        }
        _ = drainRxRing();
    }

    ws.mutex.lock();
    defer ws.mutex.unlock();
    return ws.event_queue.len;
}

pub fn driveOnce() !usize {
    return drainRxRing();
}

pub fn driveAndPublish() !usize {
    return drainRxRing();
}

pub fn driveAndPublishOn(worker_id: u16) !usize {
    _ = worker_id;
    return drainRxRing();
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    _ = drainRxRing();

    const ws = &g_worker_states[worker_id];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    return ws.event_queue.popFront();
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    _ = drainRxRing();

    const ws = &g_worker_states[worker_id];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    var count: usize = 0;
    while (count < out.len) {
        if (ws.event_queue.popFront()) |ev| {
            out[count] = ev;
            count += 1;
        } else {
            break;
        }
    }
    return count;
}

pub fn sendBatchMulti(reqs: []const SendRequest) !usize {
    var count: usize = 0;
    for (reqs) |req| {
        _ = send(req.conn_id, req.buf) catch |err| {
            if (count > 0) return count;
            return err;
        };
        count += 1;
    }
    return count;
}

// UDP Stubs
pub fn udpOpen(local_port: u16) !UdpHandle {
    _ = local_port;
    return 1;
}

pub fn udpClose(conn_id: UdpHandle) !void {
    _ = conn_id;
}

pub fn udpSendTo(conn_id: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    _ = conn_id;
    _ = dst_ip;
    _ = dst_port;
    _ = buf;
    return error.NotSupported;
}

pub fn udpRecv(conn_id: UdpHandle, out: []u8) !UdpRecv {
    _ = conn_id;
    _ = out;
    return error.NotSupported;
}

// Internal Helpers
fn decodeShard(handle: u64) u16 {
    return @intCast((handle >> 48) & 0xFFFF);
}

fn resolveHost(host: []const u8) !u32 {
    const addr = try std.Io.net.Ip4Address.parse(host, 0);
    return std.mem.readInt(u32, &addr.bytes, .big);
}

fn readExact(fd: i32, buf: []u8) !void {
    var total: usize = 0;
    while (total < buf.len) {
        const rc = std.os.linux.read(fd, buf[total..].ptr, buf.len - total);
        const signed_rc = @as(isize, @bitCast(rc));
        if (signed_rc < 0) {
            const err = std.os.linux.errno(rc);
            if (err == .INTR) continue;
            return error.ReadError;
        }
        if (signed_rc == 0) return error.Eof;
        total += @intCast(signed_rc);
    }
}

fn recvmsg_with_fds(socket_fd: i32, data_buf: []u8, out_fds: []i32) !usize {
    var iov = [1]std.posix.iovec{.{
        .base = data_buf.ptr,
        .len = data_buf.len,
    }};

    const cmsg_len = @sizeOf(std.os.linux.cmsghdr) + out_fds.len * @sizeOf(i32);
    const cmsg_space = std.mem.alignForward(usize, cmsg_len, @alignOf(std.os.linux.cmsghdr));

    var control_buf: [128]u8 align(@alignOf(std.os.linux.cmsghdr)) = undefined;
    @memset(control_buf[0..cmsg_space], 0);

    var msg = std.os.linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &control_buf[0],
        .controllen = @intCast(cmsg_space),
        .flags = 0,
    };

    const rc = std.os.linux.syscall3(
        std.os.linux.SYS.recvmsg,
        @intCast(socket_fd),
        @intFromPtr(&msg),
        0,
    );
    const err = std.os.linux.errno(rc);
    if (err != .SUCCESS) {
        std.log.err("recvmsg failed, errno: {any}", .{err});
        return error.RecvMsgFailed;
    }
    const bytes_received = rc;

    if (msg.controllen >= @sizeOf(std.os.linux.cmsghdr)) {
        const cmsg: *std.os.linux.cmsghdr = @ptrCast(@alignCast(&control_buf[0]));
        if (cmsg.level == std.os.linux.SOL.SOCKET and cmsg.type == 1) { // SCM_RIGHTS
            const fd_ptr: [*]const i32 = @ptrCast(@alignCast(&control_buf[@sizeOf(std.os.linux.cmsghdr)]));
            for (out_fds, 0..) |*fd, idx| {
                fd.* = fd_ptr[idx];
            }
        }
    }

    return bytes_received;
}

fn read_response_or_event(expected_msg_type: zabi.ipc.IpcMsgType, out_buf: []u8) !void {
    while (true) {
        var header: zabi.ipc.IpcHeader = undefined;
        try readExact(uds_fd, @ptrCast(&header));
        if (header.magic != 0x5A4C5354) return error.InvalidMagic;
        if (header.msg_type == expected_msg_type) {
            try readExact(uds_fd, out_buf);
            return;
        } else if (header.msg_type == .async_event) {
            var ev: zabi.ipc.AsyncEvent = undefined;
            try readExact(uds_fd, @ptrCast(&ev));
            try routeAsyncEvent(ev);
        } else {
            return error.UnexpectedIpcMsgType;
        }
    }
}

fn read_response_or_event_with_fds(expected_msg_type: zabi.ipc.IpcMsgType, out_buf: []u8, out_fds: []i32) !void {
    while (true) {
        var header: zabi.ipc.IpcHeader = undefined;
        try readExact(uds_fd, @ptrCast(&header));
        if (header.magic != 0x5A4C5354) return error.InvalidMagic;
        if (header.msg_type == expected_msg_type) {
            _ = try recvmsg_with_fds(uds_fd, out_buf, out_fds);
            return;
        } else if (header.msg_type == .async_event) {
            var ev: zabi.ipc.AsyncEvent = undefined;
            try readExact(uds_fd, @ptrCast(&ev));
            try routeAsyncEvent(ev);
        } else {
            return error.UnexpectedIpcMsgType;
        }
    }
}

fn routeAsyncEvent(ev: zabi.ipc.AsyncEvent) !void {
    const target_worker = decodeShard(ev.handle) % g_worker_count;
    const typ: zabi.EventType = switch (ev.event_type) {
        .accept_ready => .accept_ready,
        .connected => .connected,
        .closed => .closed,
        .err => .err,
    };
    const socket_ev = SocketEvent{
        .typ = typ,
        .conn_id = if (typ == .accept_ready) null else ev.handle,
        .listener_id = if (typ == .accept_ready) ev.handle else null,
        .data = null,
        .data_len = 0,
    };

    const ws = &g_worker_states[target_worker];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    try ws.event_queue.pushBack(std.heap.c_allocator, socket_ev);
}

fn drainRxRing() usize {
    if (!is_initialized.load(.acquire)) return 0;

    var count: usize = 0;
    var desc: ShmDescriptor = undefined;
    while (pool.rxPop(&desc)) {
        count += 1;

        conns_mutex.lock();
        const conn_opt = conns.get(desc.conn_id);
        conns_mutex.unlock();

        if (conn_opt) |conn| {
            conn.mutex.lock();
            conn.rx_descs.pushBack(std.heap.c_allocator, desc) catch {};

            var event_type: zabi.EventType = .recv_ready;
            if (desc.len == 0) {
                if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                    event_type = .closed;
                    conn.state = .closing;
                } else if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                    event_type = .err;
                    conn.state = .closed;
                }
            }
            conn.mutex.unlock();

            const target_worker = decodeShard(desc.conn_id) % g_worker_count;
            const ws = &g_worker_states[target_worker];
            ws.mutex.lock();
            ws.event_queue.pushBack(std.heap.c_allocator, .{
                .typ = event_type,
                .conn_id = desc.conn_id,
                .listener_id = null,
                .data = null,
                .data_len = 0,
            }) catch {};
            ws.mutex.unlock();
        } else {
            pool.releaseBuffer(desc.buf_index);
        }
    }
    return count;
}

fn mapIpcError(status: i32) anyerror {
    const err: zabi.Error = @enumFromInt(status);
    return switch (err) {
        .SUCCESS => unreachable,
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .NO_MEMORY => error.OutOfMemory,
        .INVALID => error.InvalidArgument,
        .NOT_SUPPORTED => error.NotSupported,
        .BACKEND_UNAVAILABLE => error.BackendUnavailable,
        .UNKNOWN => error.Unknown,
    };
}
