// backends/zlstack/socket.zig
// ============================================================================
// zlstack 后端 Socket 实现
//
// 项目边界：
//   - 只依赖 zlstack_abi 的 v1 ABI 类型（Handle/Error/Event/Config）
//   - 通过 extern 函数声明调用 zlstack 运行时（链接时提供实现）
//   - 不直接 import zlstack 内部模块（ shm_pool / ipc / zlink 等）
//
// 实现方式：
//   - UDS IPC 通信直接调用 Linux syscall（无需 zlstack 依赖）
//   - 共享内存池操作通过 extern 函数间接调用
//   - 事件驱动通过 epoll/poll 实现
// ============================================================================

const std = @import("std");
const socket_traits = @import("../../traits/socket.zig");
const zabi = @import("zlstack_abi");
const Mutex = @import("../../utils/mutex.zig").Mutex;
// v1 ABI 类型（来自 zlstack-abi 契约层）
const SocketEvent = socket_traits.SocketEvent;
const WorkerConfig = socket_traits.WorkerConfig;
const SendRequest = socket_traits.SendRequest;
pub const Error = zabi.Error;
pub const EventType = zabi.EventType;

// ============================================================================
// Extern 函数声明（链接时由 zlstack 提供实现）
// ============================================================================
// 这些函数声明了 zlstack 运行时提供的能力，但实现由 zlstack 在链接时提供。
// zlcore 编译时不需要 zlstack 模块，只需要知道函数签名。

// 共享内存池操作（通过 extern 函数间接调用，避免直接依赖 shm_pool 模块）
extern fn zlstack_buf_alloc() ?*anyopaque;
extern fn zlstack_buf_release(buf: *anyopaque) void;
extern fn zlstack_buf_capacity() u32;
extern fn zlstack_buf_pool_size() u64;
extern fn zlstack_buf_pool_available() u64;

// C ABI 兼容的 SocketEvent 类型（用于 extern 函数声明，与 zlcore_hooks.zig 布局一致）
const C_SocketEvent = extern struct {
    typ: zabi.EventType,
    conn_id: u64,
    listener_id: u64,
    data_ptr: ?*const u8,
    data_len: u64,
};

// 事件循环操作
extern fn zlstack_wait_on(worker_id: u16, timeout_ms: i32) usize;
extern fn zlstack_reap_on(worker_id: u16) C_SocketEvent;
extern fn zlstack_reap_on_batch(worker_id: u16, out: [*]C_SocketEvent, out_len: usize) usize;
extern fn zlstack_drive_once() usize;
extern fn __zlstack_runtime_ready() bool;

// 控制面 IPC（通过 extern 函数间接调用，避免直接依赖 ipc 模块）
extern fn zlstack_ipc_register_app(pid: i32, worker_count: u32) RegisterAppResp;
extern fn zlstack_ipc_bind_port(port: u16) BindPortResp;
extern fn zlstack_ipc_bind_port_all(port: u16) BindPortResp;
extern fn zlstack_ipc_accept_conn(listener_id: u64) AcceptConnResp;
extern fn zlstack_ipc_connect_req(remote_ip: u32, remote_port: u16) ConnectResp;
extern fn zlstack_ipc_close_conn(conn_id: u64) void;

// IPC wire types are defined by zlstack-abi.  Keep no local mirror: a mirror
// can silently drift while the daemon and this client are upgraded separately.
const ShmDescriptor = zabi.ipc.ShmDescriptor;

// 阶段统计结构（用于 decouple.zig 全局状态）
pub const StageStats = struct {
    // 基础网络统计
    rx_pkts: u64 = 0,
    tx_pkts: u64 = 0,
    rx_bytes: u64 = 0,
    tx_bytes: u64 = 0,
    rx_drops: u64 = 0,
    tx_drops: u64 = 0,
    // 应用层统计
    app_pipeline_steps: std.atomic.Value(u64) = .init(0),
    app_recv_calls: std.atomic.Value(u64) = .init(0),
    app_recv_ns: std.atomic.Value(u64) = .init(0),
    app_parse_calls: std.atomic.Value(u64) = .init(0),
    app_parse_ns: std.atomic.Value(u64) = .init(0),
    app_handler_calls: std.atomic.Value(u64) = .init(0),
    app_handler_ns: std.atomic.Value(u64) = .init(0),
    app_send_attempts: std.atomic.Value(u64) = .init(0),
    app_send_wouldblock: std.atomic.Value(u64) = .init(0),
    app_send_calls: std.atomic.Value(u64) = .init(0),
    app_send_ns: std.atomic.Value(u64) = .init(0),
    completion_send_ready_calls: std.atomic.Value(u64) = .init(0),
};

// 全局阶段统计（用于 decouple.zig 全局状态）
var global_stage_stats = StageStats{};

pub fn globalStageStats() *StageStats {
    return &global_stage_stats;
}

const IpcMsgType = zabi.ipc.IpcMsgType;
const IpcHeader = zabi.ipc.IpcHeader;
const RegisterAppReq = zabi.ipc.RegisterAppReq;
const RegisterAppResp = zabi.ipc.RegisterAppResp;
const BindPortReq = zabi.ipc.BindPortReq;
const BindPortResp = zabi.ipc.BindPortResp;
const ConnectReq = zabi.ipc.ConnectReq;
const ConnectResp = zabi.ipc.ConnectResp;
const AcceptConnReq = zabi.ipc.AcceptConnReq;
const AcceptConnResp = zabi.ipc.AcceptConnResp;
const CloseConnReq = zabi.ipc.CloseConnReq;
const CloseConnResp = zabi.ipc.CloseConnResp;

// 注意：必须使用 AsyncEventType (u8)，不是 EventType (c_int=4B)。
// zlstackd 写入的 AsyncEvent 体布局是 1B type + 7B reserved + 8B handle = 16B
// 该结构仅用于 accept_ready 的旧 UDS async 路径（兼容保留）。
const AsyncEventType = zabi.ipc.AsyncEventType;
const AsyncEvent = zabi.ipc.AsyncEvent;

// ============================================================================
// 共享内存池描述符类型（内部使用）
// ============================================================================
// 注意：此类型仅用于后端实现内部，不应出现在 v1 ABI 头文件中
const ShmPoolHeader = extern struct {
    magic: u32 = 0x5A4C5350, // "ZLSP"
    version: u32 = 1,
    pool_size: u64, // 内存池总大小 (字节)
    buffer_count: u32, // 总 Buffer 数量
    buffer_size: u32, // 单个 Buffer 字节大小 (如 2048)

    // SPMC RX 环形队列控制指针 (Daemon -> App)
    rx_write_index: std.atomic.Value(u64) align(64),
    rx_read_index: std.atomic.Value(u64) align(64),

    // MPSC TX 环形队列控制指针 (App -> Daemon)
    tx_write_index: std.atomic.Value(u64) align(64),
    tx_read_index: std.atomic.Value(u64) align(64),

    ring_capacity: u32 align(64),
    ring_mask: u32,

    // 分配锁
    alloc_lock: std.atomic.Value(bool) align(64),
    free_stack_top: u32,
};

const ShmSlot = extern struct {
    sequence: std.atomic.Value(u64) align(64),
    desc: ShmDescriptor,
};

// ============================================================================
// 全局状态
// ============================================================================

const InitState = enum(u8) { uninit = 0, initing = 1, ready = 2, failed = 3 };
var init_state = std.atomic.Value(u8).init(@intFromEnum(InitState.uninit));
var uds_fd: i32 = -1;
var control_mutex = Mutex{};
var ipc_connected = false;

const max_record_fds = 2;
const ipc_header_len = @sizeOf(IpcHeader);
const max_ipc_payload_len = zabi.ipc.MAX_IPC_RECORD_BYTES - ipc_header_len;
const ipc_control_len = std.mem.alignForward(
    usize,
    @sizeOf(std.os.linux.cmsghdr) + max_record_fds * @sizeOf(i32),
    @alignOf(std.os.linux.cmsghdr),
);

const IpcRecord = struct {
    header: IpcHeader,
    payload: [max_ipc_payload_len]u8 = undefined,
    payload_len: usize,
    fds: [max_record_fds]i32 = .{ -1, -1 },
    fd_count: u8 = 0,

    fn payloadSlice(self: *const IpcRecord) []const u8 {
        return self.payload[0..self.payload_len];
    }

    fn closeFds(self: *IpcRecord) void {
        for (self.fds[0..self.fd_count]) |fd| {
            if (fd >= 0) _ = std.os.linux.close(fd);
        }
        self.fds = .{ -1, -1 };
        self.fd_count = 0;
    }
};

const PendingCommand = struct {
    expected_type: IpcMsgType,
    response: ?IpcRecord = null,
};

var in_flight_command: ?*PendingCommand = null;
var test_pending_command: PendingCommand = undefined;
var backend_epoll_fd: i32 = -1;
var queue_eventfd: i32 = -1;
var rx_drain_mutex = Mutex{};

// 共享内存池映射（通过 extern 函数间接访问）
var g_pool_header: ?*ShmPoolHeader = null;
var g_rx_ring: ?[*]ShmSlot = null;
var g_tx_ring: ?[*]ShmSlot = null;
var g_ref_counts: ?[*]std.atomic.Value(u32) = null;
var g_free_stack: ?[*]u32 = null;
var g_buffers: ?[*]u8 = null;
var g_buffer_count: u32 = 0;
var g_buffer_size: u32 = 0;

var g_worker_count: usize = 1;
var g_is_many_to_many: bool = false;
var g_queue_count: usize = 1;

// Global Connection Map
const Connection = struct {
    conn_id: u64,
    state: ConnState,
    rx_eventfd: i32,
    tx_eventfd: i32,
    partial_desc: ?ShmDescriptor = null,
    rx_descs: std.ArrayList(ShmDescriptor),
    mutex: Mutex,
    ipc_owned: bool = false,
    direct_mode: bool = false,
};

var conns_mutex = Mutex{};
var conns = std.AutoHashMap(u64, *Connection).init(std.heap.c_allocator);
var pending_rx_mutex = Mutex{};
var pending_rx = std.AutoHashMap(u64, std.ArrayList(ShmDescriptor)).init(std.heap.c_allocator);

// Worker thread events
const WorkerState = struct {
    event_queue: std.ArrayList(SocketEvent),
    mutex: Mutex,
    wait_mutex: Mutex,
};
var g_worker_states: [128]WorkerState = undefined;

// Connection tracker
pub const SHARD_SHIFT = zabi.Handle.SHARD_SHIFT;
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

fn readCountFromConfig(allocator: std.mem.Allocator, section_name: []const u8, key_name: []const u8) ?usize {
    const raw_path = std.c.getenv("ZLSTACK_CONFIG_FILE") orelse return null;
    const path = std.mem.span(raw_path);
    const io = std.Io.Threaded.global_single_threaded.io();
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return null;
    defer allocator.free(data);

    var in_section = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            const section = std.mem.trim(u8, trimmed, "[] ");
            in_section = std.mem.eql(u8, section, section_name);
            continue;
        }

        if (!in_section) continue;
        const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
        if (!std.mem.eql(u8, key, key_name)) continue;

        const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \"");
        return std.fmt.parseInt(usize, raw_val, 10) catch null;
    }

    return null;
}

fn isManyToManyFromFile(allocator: std.mem.Allocator) bool {
    const raw_path = std.c.getenv("ZLSTACK_CONFIG_FILE") orelse return false;
    const path = std.mem.span(raw_path);
    const io = std.Io.Threaded.global_single_threaded.io();
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(64 * 1024)) catch return false;
    defer allocator.free(data);

    var in_section = false;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \t\r");
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            const section = std.mem.trim(u8, trimmed, "[] ");
            in_section = std.mem.eql(u8, section, "global");
            continue;
        }

        if (!in_section) continue;
        const eq_idx = std.mem.indexOf(u8, trimmed, "=") orelse continue;
        const key = std.mem.trim(u8, trimmed[0..eq_idx], " ");
        if (!std.mem.eql(u8, key, "worker_mode")) continue;

        const raw_val = std.mem.trim(u8, trimmed[eq_idx + 1 ..], " \"");
        return std.mem.eql(u8, raw_val, "many_to_many") or std.mem.eql(u8, raw_val, "adaptive");
    }

    return false;
}

fn isManyToMany(allocator: std.mem.Allocator) bool {
    _ = allocator;
    return g_is_many_to_many;
}

fn getActualWorkerId(worker_id: u16) u16 {
    if (isManyToMany(std.heap.c_allocator)) {
        const q_count = getQueueCount(std.heap.c_allocator);
        return @intCast(q_count + worker_id);
    }
    return worker_id;
}

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_WORKERS")) |w_str| {
        return std.fmt.parseInt(usize, std.mem.span(w_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "global", "workers")) |count| {
        return count;
    }
    return 1;
}

fn getQueueCountFromFile(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_AF_XDP_QUEUE_COUNT")) |count_str| {
        return std.fmt.parseInt(usize, std.mem.span(count_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "af_xdp", "queue_count")) |count| {
        return count;
    }
    return 1;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    _ = allocator;
    return g_queue_count;
}

fn connectUnixSeqpacket(path: []const u8) !i32 {
    const fd_raw = std.os.linux.socket(
        std.os.linux.AF.UNIX,
        std.os.linux.SOCK.SEQPACKET | std.os.linux.SOCK.NONBLOCK,
        0,
    );
    const signed_fd = @as(isize, @bitCast(fd_raw));
    if (signed_fd < 0) return error.SocketCreateFailed;
    const fd: i32 = @intCast(signed_fd);

    var addr = std.os.linux.sockaddr.un{
        .path = undefined,
    };
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;

    const connect_rc = std.os.linux.connect(fd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un));
    if (std.os.linux.errno(connect_rc) != .SUCCESS) {
        _ = std.os.linux.close(fd);
        return error.SocketConnectFailed;
    }

    return fd;
}

fn registerAppOnFd(fd: i32, msg_type: IpcMsgType, pid: i32, worker_count: u32) !RegisterAppResp {
    const req = RegisterAppReq{
        .pid = pid,
        .worker_count = worker_count,
    };
    return issueIpcCommand(fd, RegisterAppResp, msg_type, req, null, null);
}

fn epollAdd(fd: i32, events: u32) !void {
    if (backend_epoll_fd < 0) return error.EpollUnavailable;
    var event = std.os.linux.epoll_event{ .events = events, .data = .{ .fd = fd } };
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(backend_epoll_fd),
        std.os.linux.EPOLL.CTL_ADD,
        @intCast(fd),
        @intFromPtr(&event),
    );
    if (std.os.linux.errno(rc) != .SUCCESS) return error.EpollAddFailed;
}

fn epollDel(fd: i32) void {
    if (backend_epoll_fd < 0 or fd < 0) return;
    _ = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_ctl,
        @intCast(backend_epoll_fd),
        std.os.linux.EPOLL.CTL_DEL,
        @intCast(fd),
        0,
    );
}

fn createBackendPoller() !void {
    if (backend_epoll_fd >= 0) return;
    const epoll_raw = std.os.linux.syscall1(std.os.linux.SYS.epoll_create1, 0);
    if (std.os.linux.errno(epoll_raw) != .SUCCESS) return error.EpollCreateFailed;
    backend_epoll_fd = @intCast(epoll_raw);
    errdefer {
        _ = std.os.linux.close(backend_epoll_fd);
        backend_epoll_fd = -1;
    }

    const efd_raw = std.os.linux.eventfd(0, std.os.linux.EFD.NONBLOCK | std.os.linux.EFD.CLOEXEC);
    if (std.os.linux.errno(efd_raw) != .SUCCESS) return error.EventFdCreateFailed;
    queue_eventfd = @intCast(efd_raw);
    errdefer {
        _ = std.os.linux.close(queue_eventfd);
        queue_eventfd = -1;
    }
    try epollAdd(queue_eventfd, std.os.linux.EPOLL.IN);
    try epollAdd(uds_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
}

/// 初始化运行时
pub fn initRuntime() void {
    const state = @as(InitState, @enumFromInt(init_state.load(.acquire)));
    if (state == .ready) return;
    if (state == .failed) std.process.exit(1);
    if (init_state.cmpxchgStrong(@intFromEnum(InitState.uninit), @intFromEnum(InitState.initing), .acq_rel, .acquire)) |observed| {
        switch (@as(InitState, @enumFromInt(observed))) {
            .ready => return,
            .failed => std.process.exit(1),
            .initing => while (@as(InitState, @enumFromInt(init_state.load(.acquire))) == .initing) std.Thread.yield() catch {},
            .uninit => {},
        }
        return;
    }

    // Load worker count and configurations
    g_worker_count = getWorkersCount(std.heap.c_allocator);
    g_is_many_to_many = isManyToManyFromFile(std.heap.c_allocator);
    g_queue_count = getQueueCountFromFile(std.heap.c_allocator);

    // Initialize worker states
    for (0..128) |i| {
        g_worker_states[i] = .{
            .event_queue = std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 0) catch unreachable,
            .mutex = .{},
            .wait_mutex = .{},
        };
    }

    // The daemon only accepts strict nonblocking SOCK_SEQPACKET records.
    uds_fd = connectUnixSeqpacket("/var/run/zlstack.sock") catch |err| {
        std.log.err("initRuntime: connect to zlstackd failed: {any}", .{err});
        std.process.exit(1);
    };
    createBackendPoller() catch |err| {
        std.log.err("initRuntime: backend epoll setup failed: {any}", .{err});
        std.process.exit(1);
    };
    ipc_connected = true;

    // Register application via UDS IPC
    control_mutex.lock();
    defer control_mutex.unlock();

    const resp = registerAppOnFd(uds_fd, .register_app, std.os.linux.getpid(), @intCast(g_worker_count)) catch |err| {
        std.log.err("initRuntime: register app failed: {any}", .{err});
        std.process.exit(1);
    };

    if (resp.status != 0) {
        std.log.err("initRuntime: register app failed, status: {d}", .{resp.status});
        std.process.exit(1);
    }

    std.log.info("initRuntime SUCCESS: uds_fd={} worker_count={}", .{ uds_fd, g_worker_count });

    // mmap the HugePage pool file
    const hugepage_path_len = std.mem.indexOfScalar(u8, &resp.hugepage_path, 0) orelse resp.hugepage_path.len;
    const path_slice = resp.hugepage_path[0..hugepage_path_len];

    // Open file
    var path_buf: [256:0]u8 = undefined;
    const path_z = std.fmt.bufPrintZ(&path_buf, "{s}", .{path_slice}) catch unreachable;

    const fd_raw2 = std.os.linux.open(path_z.ptr, @bitCast(@as(u32, 2)), 0o666); // O_RDWR = 2
    const errno = std.os.linux.errno(fd_raw2);
    if (errno != .SUCCESS) {
        std.log.err("initRuntime: open pool file failed, path: {s}, errno: {any}", .{ path_slice, errno });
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

    const header_ptr: *ShmPoolHeader = @ptrCast(@alignCast(mmap_ptr.ptr));
    const base_addr = @intFromPtr(mmap_ptr.ptr);

    const rx_ring_offset = resp.rx_ring_offset;
    const tx_ring_offset = resp.tx_ring_offset;
    const ring_capacity = header_ptr.ring_capacity;
    const buffer_count = header_ptr.buffer_count;

    const ref_counts_offset = tx_ring_offset + ring_capacity * @sizeOf(ShmSlot);
    const free_stack_offset = ref_counts_offset + buffer_count * @sizeOf(std.atomic.Value(u32));
    const buffers_offset = free_stack_offset + buffer_count * @sizeOf(u32);

    g_pool_header = header_ptr;
    g_rx_ring = @as([*]ShmSlot, @ptrFromInt(base_addr + rx_ring_offset));
    g_tx_ring = @as([*]ShmSlot, @ptrFromInt(base_addr + tx_ring_offset));
    g_ref_counts = @as([*]std.atomic.Value(u32), @ptrFromInt(base_addr + ref_counts_offset));
    g_free_stack = @as([*]u32, @ptrFromInt(base_addr + free_stack_offset));
    g_buffers = @as([*]u8, @ptrFromInt(base_addr + buffers_offset));
    g_buffer_count = buffer_count;
    g_buffer_size = header_ptr.buffer_size;

    init_state.store(@intFromEnum(InitState.ready), .release);
    std.log.info("SDK client initialized successfully with pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), buffer_count });
}

fn closeIpcConnection() void {
    if (uds_fd >= 0) {
        epollDel(uds_fd);
        _ = std.os.linux.close(uds_fd);
    }
    uds_fd = -1;
    ipc_connected = false;
    if (in_flight_command) |pending| pending.response = null;
}

fn sendIpcRecord(fd: i32, msg_type: IpcMsgType, payload: []const u8) !void {
    if (payload.len + ipc_header_len > zabi.ipc.MAX_IPC_RECORD_BYTES) return error.RecordTooLarge;
    const header = IpcHeader{ .msg_type = msg_type, .reserved = 0, .len = @intCast(payload.len) };
    var iov = [2]std.posix.iovec{
        .{ .base = @ptrCast(@constCast(&header)), .len = ipc_header_len },
        .{ .base = @constCast(payload.ptr), .len = payload.len },
    };
    var msg = std.os.linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iov.len,
        .control = null,
        .controllen = 0,
        .flags = 0,
    };
    const rc = std.os.linux.syscall3(std.os.linux.SYS.sendmsg, @intCast(fd), @intFromPtr(&msg), std.os.linux.MSG.DONTWAIT);
    const errno = std.os.linux.errno(rc);
    if (errno != .SUCCESS) return if (errno == .AGAIN) error.WouldBlock else error.SendFailed;
    if (rc != ipc_header_len + payload.len) return error.PartialRecord;
}

fn decodeIpcMsgType(raw: u8) ?IpcMsgType {
    return switch (raw) {
        @intFromEnum(IpcMsgType.register_app) => .register_app,
        @intFromEnum(IpcMsgType.bind_port) => .bind_port,
        @intFromEnum(IpcMsgType.connect_req) => .connect_req,
        @intFromEnum(IpcMsgType.accept_conn) => .accept_conn,
        @intFromEnum(IpcMsgType.close_conn) => .close_conn,
        @intFromEnum(IpcMsgType.async_event) => .async_event,
        @intFromEnum(IpcMsgType.bind_port_all) => .bind_port_all,
        @intFromEnum(IpcMsgType.register_worker) => .register_worker,
        else => null,
    };
}

fn expectedResponseLen(msg_type: IpcMsgType) ?usize {
    return switch (msg_type) {
        .register_app => @sizeOf(RegisterAppResp),
        .bind_port, .bind_port_all => @sizeOf(BindPortResp),
        .connect_req => @sizeOf(ConnectResp),
        .accept_conn => @sizeOf(AcceptConnResp),
        .close_conn => @sizeOf(CloseConnResp),
        .register_worker => @sizeOf(zabi.ipc.RegisterWorkerResp),
        .async_event => @sizeOf(AsyncEvent),
        .register_async => null,
    };
}

fn responseRequiresFds(record: *const IpcRecord) bool {
    return switch (record.header.msg_type) {
        .accept_conn, .connect_req => std.mem.readInt(i32, record.payload[0..@sizeOf(i32)], .little) == @intFromEnum(Error.SUCCESS),
        else => false,
    };
}

fn validateReceivedFd(fd: i32) bool {
    if (fd < 0) return false;
    const rc = std.os.linux.fcntl(fd, std.os.linux.F.GETFD, 0);
    return std.os.linux.errno(rc) == .SUCCESS;
}

fn recvIpcRecordNonBlocking(fd: i32) !?IpcRecord {
    var raw: [zabi.ipc.MAX_IPC_RECORD_BYTES]u8 = undefined;
    var control: [ipc_control_len]u8 align(@alignOf(std.os.linux.cmsghdr)) = undefined;
    var iov = [1]std.posix.iovec{.{ .base = &raw, .len = raw.len }};
    var msg = std.os.linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = iov.len,
        .control = &control[0],
        .controllen = control.len,
        .flags = 0,
    };
    const rc = std.os.linux.syscall3(std.os.linux.SYS.recvmsg, @intCast(fd), @intFromPtr(&msg), std.os.linux.MSG.DONTWAIT | std.os.linux.MSG.CMSG_CLOEXEC);
    const errno = std.os.linux.errno(rc);
    if (errno != .SUCCESS) return if (errno == .AGAIN) null else error.ReceiveFailed;
    if (rc == 0) return error.Eof;

    const total_len: usize = @intCast(rc);
    var record = IpcRecord{ .header = undefined, .payload_len = 0 };
    errdefer record.closeFds();
    if ((msg.flags & (std.os.linux.MSG.TRUNC | std.os.linux.MSG.CTRUNC)) != 0) return error.TruncatedRecord;
    if (total_len < ipc_header_len) return error.InvalidHeader;
    const msg_type = decodeIpcMsgType(raw[4]) orelse return error.InvalidHeader;
    record.header = .{
        .magic = std.mem.readInt(u32, raw[0..4], .little),
        .msg_type = msg_type,
        .reserved = raw[5],
        .len = std.mem.readInt(u16, raw[6..8], .little),
    };
    if (record.header.magic != 0x5A4C5354 or record.header.reserved != 0) return error.InvalidHeader;
    record.payload_len = total_len - ipc_header_len;
    if (record.header.len != record.payload_len or total_len != ipc_header_len + record.header.len) return error.InvalidHeader;
    @memcpy(record.payload[0..record.payload_len], raw[ipc_header_len..total_len]);

    if (msg.controllen != 0) {
        if (msg.controllen < @sizeOf(std.os.linux.cmsghdr)) return error.InvalidControlMessage;
        const cmsg: *align(1) const std.os.linux.cmsghdr = @ptrCast(&control[0]);
        const cmsg_len = cmsg.len;
        if (cmsg.level != std.os.linux.SOL.SOCKET or cmsg.type != std.os.linux.SCM.RIGHTS or
            cmsg_len < @sizeOf(std.os.linux.cmsghdr) or cmsg_len > msg.controllen)
            return error.InvalidControlMessage;
        const fd_bytes = cmsg_len - @sizeOf(std.os.linux.cmsghdr);
        if (fd_bytes % @sizeOf(i32) != 0 or fd_bytes / @sizeOf(i32) > max_record_fds) return error.InvalidControlMessage;
        const received: [*]align(1) const i32 = @ptrCast(&control[@sizeOf(std.os.linux.cmsghdr)]);
        record.fd_count = @intCast(fd_bytes / @sizeOf(i32));
        for (record.fds[0..record.fd_count], 0..) |*out, idx| out.* = received[idx];
        for (record.fds[0..record.fd_count]) |received_fd| {
            if (!validateReceivedFd(received_fd)) return error.InvalidReceivedFd;
        }
    }

    const expected_len = expectedResponseLen(record.header.msg_type) orelse return error.InvalidHeader;
    if (record.payload_len != expected_len) return error.InvalidHeader;
    const expected_fds: u8 = if (responseRequiresFds(&record)) max_record_fds else 0;
    if (record.fd_count != expected_fds) return error.UnexpectedFdCount;
    return record;
}

fn enqueueLocalEvent(worker_id: u16, event: SocketEvent) !void {
    const q_count = getQueueCount(std.heap.c_allocator);
    const queue_idx = worker_id % q_count;
    const actual_id = getActualWorkerId(@intCast(queue_idx));
    const ws = &g_worker_states[actual_id % g_worker_states.len];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    try ws.event_queue.append(std.heap.c_allocator, event);
    if (queue_eventfd >= 0) {
        const one: u64 = 1;
        _ = std.os.linux.write(queue_eventfd, @ptrCast(&one), @sizeOf(u64));
    }
}

fn dequeueLocalEvent(worker_id: u16) ?SocketEvent {
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    if (ws.event_queue.items.len == 0) return null;
    return ws.event_queue.orderedRemove(0);
}

/// Test-only hooks keep transport regression coverage local to zlcore.  They
/// do not reach into the daemon or bypass the record parser.
fn initTestWorkers() void {
    for (0..g_worker_states.len) |i| {
        g_worker_states[i] = .{
            .event_queue = std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 0) catch unreachable,
            .mutex = .{},
            .wait_mutex = .{},
        };
    }
}

pub fn testPrepareIpcPump(fd: i32, expected_type: IpcMsgType) void {
    initTestWorkers();
    uds_fd = fd;
    ipc_connected = true;
    queue_eventfd = -1;
    test_pending_command = .{ .expected_type = expected_type };
    in_flight_command = &test_pending_command;
}

pub fn testPumpIpc() !void {
    _ = try pumpIpc();
}

pub fn testTakeResponse(comptime Resp: type) !Resp {
    var record = test_pending_command.response orelse return error.MissingResponse;
    test_pending_command.response = null;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    return response.*;
}

pub fn testQueueShmEvent(worker_id: u16, event: SocketEvent) !void {
    initTestWorkers();
    try enqueueLocalEvent(worker_id, event);
}

pub fn testFinishIpcPump() void {
    if (test_pending_command.response) |*record| record.closeFds();
    test_pending_command.response = null;
    in_flight_command = null;
    uds_fd = -1;
    ipc_connected = false;
}

fn queueAsyncEvent(record: *const IpcRecord) !void {
    if (record.payload_len != @sizeOf(AsyncEvent) or record.fd_count != 0) return error.InvalidAsyncEvent;
    const event: *align(1) const AsyncEvent = @ptrCast(record.payload[0..@sizeOf(AsyncEvent)].ptr);
    if (!std.mem.allEqual(u8, &event.reserved, 0) or event.event_type != .accept_ready or event.handle == 0) return error.InvalidAsyncEvent;
    try enqueueLocalEvent(zabi.Handle.decodeShard(event.handle), .{
        .typ = .accept_ready,
        .listener_id = event.handle,
    });
}

/// Drains every queued seqpacket record.  The caller owns control_mutex.
fn pumpIpc() !bool {
    if (!ipc_connected or uds_fd < 0) return error.NotConnected;
    var read_any = false;
    while (try recvIpcRecordNonBlocking(uds_fd)) |record_value| {
        var record = record_value;
        read_any = true;
        if (record.header.msg_type == .async_event) {
            queueAsyncEvent(&record) catch |err| {
                record.closeFds();
                return err;
            };
            continue;
        }
        const pending = in_flight_command orelse {
            record.closeFds();
            return error.UnexpectedResponse;
        };
        if (record.header.msg_type != pending.expected_type or pending.response != null) {
            record.closeFds();
            return error.UnexpectedResponse;
        }
        pending.response = record;
    }
    return read_any;
}

fn waitForIpcResponse(pending: *PendingCommand) !void {
    var events: [4]std.os.linux.epoll_event = undefined;
    while (pending.response == null) {
        const rc = std.os.linux.syscall4(std.os.linux.SYS.epoll_wait, @intCast(backend_epoll_fd), @intFromPtr(&events), events.len, 5000);
        if (std.os.linux.errno(rc) != .SUCCESS) return error.IpcWaitFailed;
        if (rc == 0) return error.IpcTimeout;
        _ = try pumpIpc();
    }
}

fn issueIpcCommand(fd: i32, comptime Resp: type, msg_type: IpcMsgType, req: anytype, rx_fd_out: ?*i32, tx_fd_out: ?*i32) !Resp {
    if (!ipc_connected or fd != uds_fd or in_flight_command != null) return error.NotConnected;
    var pending = PendingCommand{ .expected_type = msg_type };
    in_flight_command = &pending;
    defer {
        if (pending.response) |*record| record.closeFds();
        in_flight_command = null;
    }
    sendIpcRecord(fd, msg_type, std.mem.asBytes(&req)) catch |err| {
        closeIpcConnection();
        return err;
    };
    waitForIpcResponse(&pending) catch |err| {
        closeIpcConnection();
        return err;
    };
    var record = pending.response orelse return error.MissingResponse;
    pending.response = null;
    defer record.closeFds();
    if (record.payload_len != @sizeOf(Resp)) return error.InvalidResponse;
    if (rx_fd_out) |out| out.* = if (record.fd_count == 2) record.fds[0] else -1;
    if (tx_fd_out) |out| out.* = if (record.fd_count == 2) record.fds[1] else -1;
    if (record.fd_count == 2) record.fd_count = 0; // caller owns validated eventfds.
    const response: *align(1) const Resp = @ptrCast(record.payload[0..@sizeOf(Resp)].ptr);
    return response.*;
}

fn appendPendingRx(conn_id: u64, desc: ShmDescriptor) void {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();

    const gop = pending_rx.getOrPut(conn_id) catch {
        std.log.warn("ZLCORE appendPendingRx: getOrPut failed conn_id={}", .{conn_id});
        // buf_index==0 是 FIN/RST 哨兵值，不是真实 buffer，不能释放
        if (desc.len > 0) shmReleaseBuffer(desc.buf_index);
        return;
    };
    if (!gop.found_existing) {
        gop.value_ptr.* = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch {
            std.log.warn("ZLCORE appendPendingRx: init list failed conn_id={}", .{conn_id});
            if (desc.len > 0) shmReleaseBuffer(desc.buf_index);
            return;
        };
    }
    gop.value_ptr.append(std.heap.c_allocator, desc) catch {
        std.log.warn("ZLCORE appendPendingRx: append failed conn_id={}", .{conn_id});
        if (desc.len > 0) shmReleaseBuffer(desc.buf_index);
    };
}

fn hasPendingRx(conn_id: u64) bool {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();
    return pending_rx.contains(conn_id);
}

fn replayPendingRxForConn(conn_id: u64) void {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();

    var entry = pending_rx.fetchRemove(conn_id) orelse return;
    defer entry.value.deinit(std.heap.c_allocator);

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = conns.get(conn_id) orelse {
        for (entry.value.items) |desc| {
            // buf_index==0 是 FIN/RST 哨兵值，不是真实 buffer
            if (desc.len > 0) shmReleaseBuffer(desc.buf_index);
        }
        return;
    };

    conn.mutex.lock();
    defer conn.mutex.unlock();

    conn.rx_descs.ensureTotalCapacity(std.heap.c_allocator, conn.rx_descs.items.len + entry.value.items.len) catch {
        for (entry.value.items) |desc| {
            if (desc.len > 0) shmReleaseBuffer(desc.buf_index);
        }
        return;
    };

    var has_data = false;
    var close_evt: ?EventType = null;
    for (entry.value.items) |desc| {
        conn.rx_descs.appendAssumeCapacity(desc);
        if (desc.len > 0) {
            has_data = true;
        } else {
            if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                close_evt = .closed;
                conn.state = .closing;
            } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                close_evt = .reset;
                conn.state = .closed;
            } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                close_evt = .err;
                conn.state = .closed;
            }
        }
    }

    const shard_idx = decodeShard(conn_id);
    if (has_data) {
        enqueueLocalEvent(shard_idx, .{
            .typ = .recv_ready,
            .conn_id = conn_id,
            .listener_id = null,
            .data = null,
            .data_len = 0,
        }) catch {};
    }
    if (close_evt) |evt| {
        enqueueLocalEvent(shard_idx, .{
            .typ = evt,
            .conn_id = conn_id,
            .listener_id = null,
            .data = null,
            .data_len = 0,
        }) catch {};
    }
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    control_mutex.lock();
    defer control_mutex.unlock();

    const req = zabi.ipc.RegisterWorkerReq{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    };

    const resp = try issueIpcCommand(uds_fd, zabi.ipc.RegisterWorkerResp, .register_worker, req, null, null);

    if (resp.status != 0) {
        std.log.err("registerWorker: IPC failed, status={d}", .{resp.status});
        return 0;
    }

    return resp.queue_id;
}

pub fn unregisterWorker(queue_id: u32) void {
    _ = queue_id;
}

pub fn listen(port: u16) !u64 {
    initRuntime();

    control_mutex.lock();
    defer control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(uds_fd, BindPortResp, .bind_port, req, null, null);

    if (resp.status != 0) {
        std.log.err("ZLCORE listen: bind_port resp.status={d} listener_id={}", .{ resp.status, resp.listener_id });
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
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    try conns.put(resp.listener_id, conn);

    return resp.listener_id;
}

pub fn listenOnAllShards(port: u16) !void {
    std.log.debug("listenOnAllShards ENTRY: port={} uds_fd={}", .{ port, uds_fd });
    initRuntime();

    control_mutex.lock();
    defer control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    const resp = try issueIpcCommand(uds_fd, BindPortResp, .bind_port_all, req, null, null);

    std.log.debug("listenOnAllShards RESP: port={} status={} listener_id={}", .{ port, resp.status, resp.listener_id });

    if (resp.status != 0) {
        std.log.err("ZLCORE listenOnAllShards: bind_port_all resp.status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    std.log.info("listenOnAllShards SUCCESS: port={} listener_id={}", .{ port, resp.listener_id });

    // Broadcast listen does not produce a single stable listener handle.
    // The app receives listener_id from accept_ready events.
}

pub fn accept(listener_id: u64) !u64 {
    // 关键：必须走 UDS IPC 路径，不能调 extern zlstack_ipc_accept_conn。
    // zlwebserver 进程没初始化 zlstack runtime（runtime.get() 会触发 unreachable
    // 直接 abort）。实际 accept 由 zlstackd 进程执行。
    control_mutex.lock();
    defer control_mutex.unlock();
    if (uds_fd == -1) return error.NotConnected;

    const req = AcceptConnReq{ .listener_id = listener_id };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try issueIpcCommand(uds_fd, AcceptConnResp, .accept_conn, req, &rx_fd, &tx_fd);
    errdefer {
        epollDel(rx_fd);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
    }
    if (resp.status != 0) return mapIpcError(resp.status);

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    var conn_installed = false;
    errdefer if (!conn_installed) {
        conn.rx_descs.deinit(std.heap.c_allocator);
        std.heap.c_allocator.destroy(conn);
    };
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connected,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    if (rx_fd < 0 or tx_fd < 0) {
        std.log.warn("ZLCORE accept: missing eventfds for conn_id={} rx_fd={} tx_fd={}", .{ resp.conn_id, rx_fd, tx_fd });
    } else {
        epollAdd(rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP) catch |err| {
            _ = std.os.linux.close(rx_fd);
            _ = std.os.linux.close(tx_fd);
            rx_fd = -1;
            tx_fd = -1;
            return err;
        };
    }
    try conns.put(resp.conn_id, conn);
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;
    if (hasPendingRx(resp.conn_id)) {
        replayPendingRxForConn(resp.conn_id);
    }

    return resp.conn_id;
}

pub fn connect(host: []const u8, port: u16) !u64 {
    initRuntime();

    const ip = try resolveHost(host);

    control_mutex.lock();
    defer control_mutex.unlock();
    const req = ConnectReq{ .remote_ip = ip, .remote_port = port };
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp = try issueIpcCommand(uds_fd, ConnectResp, .connect_req, req, &rx_fd, &tx_fd);
    errdefer {
        epollDel(rx_fd);
        if (rx_fd >= 0) _ = std.os.linux.close(rx_fd);
        if (tx_fd >= 0) _ = std.os.linux.close(tx_fd);
    }

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    var conn_installed = false;
    errdefer if (!conn_installed) {
        conn.rx_descs.deinit(std.heap.c_allocator);
        std.heap.c_allocator.destroy(conn);
    };
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connecting,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
        .ipc_owned = true,
    };
    if (rx_fd >= 0) try epollAdd(rx_fd, std.os.linux.EPOLL.IN | std.os.linux.EPOLL.RDHUP | std.os.linux.EPOLL.HUP);
    try conns.put(resp.conn_id, conn);
    conn_installed = true;
    rx_fd = -1;
    tx_fd = -1;

    return resp.conn_id;
}

// P0-IPC诊断: 发送链路各级计数器
pub var ipc_send_calls: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_send_badfd: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_push_ok: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_push_fail: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_tx_eventfd_write: std.atomic.Value(u64) = .{ .raw = 0 };
pub var ipc_rx_pop_count: std.atomic.Value(u64) = .{ .raw = 0 };

pub fn ipcDiagStats() struct { calls: u64, badfd: u64, tx_push_ok: u64, tx_push_fail: u64, tx_eventfd: u64, rx_pop: u64 } {
    return .{
        .calls = ipc_send_calls.load(.monotonic),
        .badfd = ipc_send_badfd.load(.monotonic),
        .tx_push_ok = ipc_tx_push_ok.load(.monotonic),
        .tx_push_fail = ipc_tx_push_fail.load(.monotonic),
        .tx_eventfd = ipc_tx_eventfd_write.load(.monotonic),
        .rx_pop = ipc_rx_pop_count.load(.monotonic),
    };
}

pub fn send(conn_id: u64, buf: []const u8) !usize {
    _ = ipc_send_calls.fetchAdd(1, .monotonic);
    conns_mutex.lock();
    const conn = conns.get(conn_id) orelse {
        conns_mutex.unlock();
        _ = ipc_send_badfd.fetchAdd(1, .monotonic);
        return error.BadFd;
    };
    conns_mutex.unlock();

    conn.mutex.lock();
    defer conn.mutex.unlock();

    if (conn.state == .closed) return error.ConnectionResetByPeer;

    // The daemon releases this ownership after consuming the TX descriptor.
    const buffers = g_buffers orelse return error.WouldBlock;
    const buf_idx = shmAllocBuffer() orelse return error.WouldBlock;

    // Copy data into the SHM buffer
    const buf_offset = @as(usize, buf_idx) * @as(usize, g_buffer_size);
    const slice = buffers[buf_offset .. buf_offset + g_buffer_size];
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = conn_id,
        .buf_index = buf_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    // Push to TX ring
    if (!txPush(desc)) {
        shmReleaseBuffer(buf_idx);
        _ = ipc_tx_push_fail.fetchAdd(1, .monotonic);
        return error.WouldBlock;
    }
    _ = ipc_tx_push_ok.fetchAdd(1, .monotonic);

    std.log.info("socket.send: conn_id={} buf_idx={} len={} pushed to TX ring", .{ conn_id, buf_idx, write_len });

    const val: u64 = 1;
    if (conn.tx_eventfd >= 0) {
        _ = std.os.linux.write(conn.tx_eventfd, @ptrCast(&val), 8);
        _ = ipc_tx_eventfd_write.fetchAdd(1, .monotonic);
    }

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
        desc = if (conn.rx_descs.items.len > 0) conn.rx_descs.orderedRemove(0) else {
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

    const slice = if (g_buffers) |buffers| buffers[desc.buf_index * g_buffer_size .. desc.buf_index * g_buffer_size + g_buffer_size] else return error.WouldBlock;
    const read_len = @min(desc.len, out.len, slice.len);
    @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);

    if (read_len < desc.len) {
        var remaining_desc = desc;
        remaining_desc.offset += @intCast(read_len);
        remaining_desc.len -= @intCast(read_len);
        conn.partial_desc = remaining_desc;
    } else {
        shmReleaseBuffer(desc.buf_index);
    }

    return read_len;
}

pub fn recvZcTcp(conn_id: u64) !ZcBuffer {
    conns_mutex.lock();
    const conn = conns.get(conn_id) orelse {
        conns_mutex.unlock();
        return error.BadFd;
    };
    conns_mutex.unlock();

    conn.mutex.lock();
    defer conn.mutex.unlock();

    const desc = if (conn.rx_descs.items.len > 0) conn.rx_descs.orderedRemove(0) else {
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

    const slice = if (g_buffers) |buffers| buffers[desc.buf_index * g_buffer_size .. desc.buf_index * g_buffer_size + desc.len] else return error.WouldBlock;

    return ZcBuffer{
        .data = slice,
        .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
    };
}

pub fn releaseZcBuffer(handle: *anyopaque) void {
    const val = @intFromPtr(handle);
    if (val > 1) {
        shmReleaseBuffer(@intCast(val - 2));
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

    if (conn.ipc_owned) {
        control_mutex.lock();
        defer control_mutex.unlock();
        const req = CloseConnReq{ .conn_id = conn_id };
        _ = issueIpcCommand(uds_fd, CloseConnResp, .close_conn, req, null, null) catch {};
    } else {
        zlstack_ipc_close_conn(conn_id);
    }

    conns_mutex.lock();
    _ = conns.remove(conn_id);
    conns_mutex.unlock();

    epollDel(conn.rx_eventfd);
    if (conn.rx_eventfd != -1) _ = std.os.linux.close(conn.rx_eventfd);
    if (conn.tx_eventfd != -1) _ = std.os.linux.close(conn.tx_eventfd);

    while (conn.rx_descs.items.len > 0) {
        const desc = conn.rx_descs.orderedRemove(0);
        // 防御：buf_index=0 表示未初始化的描述符，跳过避免空指针 panic
        if (desc.buf_index == 0) {
            std.log.warn("ZLCORE close: skipping uninitialized rx_desc (conn_id={} buf_index=0 len={})", .{ conn_id, desc.len });
            continue;
        }
        shmReleaseBuffer(desc.buf_index);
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
    const actual_id = getActualWorkerId(worker_id);
    const ws = &g_worker_states[actual_id % g_worker_states.len];
    ws.wait_mutex.lock();
    defer ws.wait_mutex.unlock();

    var events: [32]std.os.linux.epoll_event = undefined;
    const rc = std.os.linux.syscall4(
        std.os.linux.SYS.epoll_wait,
        @intCast(backend_epoll_fd),
        @intFromPtr(&events),
        events.len,
        @intCast(@max(timeout_ms, 0)),
    );
    if (std.os.linux.errno(rc) != .SUCCESS) return error.EpollWaitFailed;
    var count: usize = 0;
    for (events[0..@intCast(rc)]) |event| {
        const fd = event.data.fd;
        if (fd == queue_eventfd) {
            drainEventfd(fd);
        } else if (fd == uds_fd) {
            control_mutex.lock();
            defer control_mutex.unlock();
            if (in_flight_command == null) {
                _ = pumpIpc() catch |err| {
                    closeIpcConnection();
                    return err;
                };
            }
        } else {
            drainEventfd(fd);
            count += drainRxRing();
        }
    }

    // A ready eventfd can be coalesced, so always make one nonblocking drain.
    count += drainRxRing();
    ws.mutex.lock();
    const local_len = ws.event_queue.items.len;
    ws.mutex.unlock();

    if (local_len > 0) {
        _ = global_stage_stats.completion_send_ready_calls.fetchAdd(@intCast(local_len), .monotonic);
    }

    // P0-IPC诊断: 每 4096 次输出各级计数器
    {
        const tick = ipc_rx_pop_count.load(.monotonic);
        if (tick % 4096 == 0 and tick > 0) {
            const d = ipcDiagStats();
            std.log.warn("IPC_DIAG worker={} | send_calls={} badfd={} tx_push_ok={} tx_push_fail={} tx_eventfd={} rx_pop={}", .{
                worker_id, d.calls, d.badfd, d.tx_push_ok, d.tx_push_fail, d.tx_eventfd, d.rx_pop,
            });
        }
    }

    return count + local_len;
}

pub fn driveOnce() !usize {
    return zlstack_drive_once();
}

pub fn driveAndPublish() !usize {
    return zlstack_drive_once();
}

pub fn driveAndPublishOn(worker_id: u16) !usize {
    _ = worker_id;
    return zlstack_drive_once();
}

pub fn reapOn(worker_id: u16) ?SocketEvent {
    if (dequeueLocalEvent(worker_id)) |event| return event;
    if (!__zlstack_runtime_ready()) return null;
    const c_ev = zlstack_reap_on(worker_id);
    if (c_ev.conn_id == 0 and c_ev.listener_id == 0) return null;
    const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
    if (isIpcOwned(handle)) return null;
    return SocketEvent{
        .typ = c_ev.typ,
        .conn_id = c_ev.conn_id,
        .listener_id = c_ev.listener_id,
        .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
        .data_len = @intCast(c_ev.data_len),
    };
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    var count: usize = 0;
    while (count < out.len) {
        out[count] = dequeueLocalEvent(worker_id) orelse break;
        count += 1;
    }
    if (count == out.len or !__zlstack_runtime_ready()) return count;
    var c_scratch: [64]C_SocketEvent = undefined;
    const c_count = zlstack_reap_on_batch(worker_id, &c_scratch, @min(out.len, c_scratch.len));
    for (c_scratch[0..c_count]) |c_ev| {
        if (count == out.len) break;
        const handle = if (c_ev.conn_id != 0) c_ev.conn_id else c_ev.listener_id;
        if (isIpcOwned(handle)) continue;
        out[count] = .{
            .typ = c_ev.typ,
            .conn_id = c_ev.conn_id,
            .listener_id = c_ev.listener_id,
            .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
            .data_len = @intCast(c_ev.data_len),
        };
        count += 1;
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

// ============================================================================
// UDP Implementation via zlstack IPC
// ============================================================================

const UdpSocket = struct {
    handle: UdpHandle,
    local_port: u16,
    state: ConnState,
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

pub fn udpOpen(local_port: u16) !UdpHandle {
    initRuntime();

    const resp = zlstack_ipc_bind_port(local_port);

    if (resp.status != 0) return mapIpcError(resp.status);

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const sock = UdpSocket.create(resp.listener_id, local_port);
    try udp_sockets.put(resp.listener_id, sock);

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.listener_id,
        .state = .bound,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
    };
    try conns.put(resp.listener_id, conn);

    return resp.listener_id;
}

pub fn udpClose(handle: UdpHandle) !void {
    conns_mutex.lock();
    const sock = udp_sockets.fetchRemove(handle) orelse return;
    conns_mutex.unlock();

    sock.mutex.lock();
    defer sock.mutex.unlock();

    if (sock.rx_eventfd >= 0) {
        _ = std.os.linux.close(sock.rx_eventfd);
    }

    zlstack_ipc_close_conn(handle);

    conns_mutex.lock();
    _ = conns.fetchRemove(handle);
    conns_mutex.unlock();

    std.heap.c_allocator.destroy(sock);
}

pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    if (sock.state != .bound) return error.ConnectionClosed;

    // Encode destination address into conn_id
    const encoded_conn_id: u64 = @as(u64, dst_ip) << 32 | @as(u64, dst_port) << 16 | (handle & 0xFFFF);

    const buf_ptr_idx = shmAllocBuffer() orelse return error.WouldBlock;
    const slice = if (g_buffers) |buffers| buffers[buf_ptr_idx * g_buffer_size .. buf_ptr_idx * g_buffer_size + g_buffer_size] else return error.WouldBlock;
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = encoded_conn_id,
        .buf_index = buf_ptr_idx,
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    if (!txPush(desc)) {
        shmReleaseBuffer(buf_ptr_idx);
        return error.WouldBlock;
    }

    return write_len;
}

pub fn udpRecv(handle: UdpHandle, out: []u8) !UdpRecv {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var desc: ShmDescriptor = undefined;
    if (poolRxPop(&desc)) {
        const read_len = @min(out.len, desc.len);
        const slice = if (g_buffers) |buffers| buffers[desc.buf_index * g_buffer_size .. desc.buf_index * g_buffer_size + desc.len] else return error.WouldBlock;
        @memcpy(out[0..read_len], slice[desc.offset .. desc.offset + read_len]);
        shmReleaseBuffer(desc.buf_index);
        return .{ .n = read_len, .conn_id = handle };
    }

    return error.WouldBlock;
}

pub fn recvZc(handle: UdpHandle) !ZcBuffer {
    const sock = udp_sockets.get(handle) orelse return error.BadFd;

    sock.mutex.lock();
    defer sock.mutex.unlock();

    var desc: ShmDescriptor = undefined;
    if (poolRxPop(&desc)) {
        const slice = if (g_buffers) |buffers| buffers[desc.buf_index * g_buffer_size .. desc.buf_index * g_buffer_size + desc.len] else return error.WouldBlock;
        return ZcBuffer{
            .data = slice,
            .handle = @ptrFromInt(@as(usize, desc.buf_index) + 2),
        };
    }

    return error.WouldBlock;
}

// ============================================================================
// Internal Helpers
// ============================================================================

fn decodeShard(handle: u64) u16 {
    return zabi.Handle.decodeShard(handle);
}

fn isIpcOwned(handle: u64) bool {
    conns_mutex.lock();
    defer conns_mutex.unlock();
    return if (conns.get(handle)) |conn| conn.ipc_owned else false;
}

fn drainEventfd(fd: i32) void {
    var counter: u64 = undefined;
    while (true) {
        const rc = std.os.linux.read(fd, @ptrCast(&counter), @sizeOf(u64));
        const errno = std.os.linux.errno(rc);
        if (errno == .SUCCESS) continue;
        if (errno == .AGAIN) return;
        return;
    }
}

fn resolveHost(host: []const u8) !u32 {
    const addr = try std.Io.net.Ip4Address.parse(host, 0);
    return std.mem.readInt(u32, &addr.bytes, .big);
}

fn shmAllocBuffer() ?u32 {
    const header = g_pool_header orelse return null;
    const free_stack = g_free_stack orelse return null;
    const ref_counts = g_ref_counts orelse return null;

    while (header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    defer header.alloc_lock.store(false, .release);
    if (header.free_stack_top == 0) return null;
    header.free_stack_top -= 1;
    const buf_idx = free_stack[header.free_stack_top];
    if (buf_idx == 0 or buf_idx >= header.buffer_count) return null;
    ref_counts[buf_idx].store(1, .release);
    return buf_idx;
}

fn shmReleaseBuffer(buf_idx: u32) void {
    const header = g_pool_header orelse return;
    const free_stack = g_free_stack orelse return;
    const ref_counts = g_ref_counts orelse return;
    if (buf_idx == 0 or buf_idx >= header.buffer_count) return;

    while (true) {
        const current = ref_counts[buf_idx].load(.acquire);
        if (current == 0) return;
        if (ref_counts[buf_idx].cmpxchgWeak(current, current - 1, .acq_rel, .acquire) == null) {
            if (current != 1) return;
            while (header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
                std.atomic.spinLoopHint();
            }
            if (header.free_stack_top < header.buffer_count - 1) {
                free_stack[header.free_stack_top] = buf_idx;
                header.free_stack_top += 1;
            }
            header.alloc_lock.store(false, .release);
            return;
        }
    }
}

// TX ring push follows the ABI MPSC sequence protocol.
fn txPush(desc: ShmDescriptor) bool {
    if (g_tx_ring == null or g_pool_header == null) return false;

    const ring = g_tx_ring.?;
    const header = g_pool_header.?;
    const mask = header.ring_mask;

    while (true) {
        const w = header.tx_write_index.load(.monotonic);
        const slot = &ring[w & mask];
        const seq = slot.sequence.load(.acquire);
        if (seq == w) {
            if (header.tx_write_index.cmpxchgWeak(w, w + 1, .acq_rel, .acquire) == null) {
                slot.desc = desc;
                slot.sequence.store(w + 1, .release);
                return true;
            }
            continue;
        }
        const r = header.tx_read_index.load(.monotonic);
        if (w -% r >= header.ring_capacity) return false;
        std.atomic.spinLoopHint();
    }
}

// RX ring pop (using extern function)
fn poolRxPop(out_desc: *ShmDescriptor) bool {
    if (g_rx_ring == null or g_pool_header == null) return false;

    const ring = g_rx_ring.?;
    const header = g_pool_header.?;
    const mask = header.ring_mask;

    const r = header.rx_read_index.load(.monotonic);
    const slot = &ring[r & mask];
    const seq = slot.sequence.load(.acquire);

    if (seq == r + 1) {
        if (header.rx_read_index.cmpxchgWeak(r, r + 1, .acq_rel, .acquire) == null) {
            out_desc.* = slot.desc;
            slot.sequence.store(r + header.ring_capacity, .release);
            return true;
        }
    }
    return false;
}

fn drainRxRing() usize {
    if (@as(InitState, @enumFromInt(init_state.load(.acquire))) != .ready) return 0;
    rx_drain_mutex.lock();
    defer rx_drain_mutex.unlock();

    // FLAG_CONNECTED / FLAG_SEND_READY \u5b9a\u4e49\u5fc5\u987b\u4e0e zlstack-abi/src/ipc.zig \u4e2d\u4fdd\u6301\u4e00\u81f4
    const FLAG_CONNECTED = ShmDescriptor.FLAG_CONNECTED;
    const FLAG_SEND_READY = ShmDescriptor.FLAG_SEND_READY;

    var count: usize = 0;
    var desc: ShmDescriptor = undefined;

    while (poolRxPop(&desc)) {
        _ = ipc_rx_pop_count.fetchAdd(1, .monotonic);
        count += 1;

        // Phase 1: \u63a7\u5236\u9762\u901a\u77e5\u5e27\uff08connected / send_ready\uff09\u3002
        // len==0 \u4e14 flags \u5339\u914d\u63a7\u5236\u6807\u5fd7\u65f6\uff0c\u4e0d\u5411 conn.rx_descs \u8ffd\u52a0\uff08\u6ca1\u6709\u6570\u636e payload\uff09\uff0c
        // \u76f4\u63a5\u628a\u5bf9\u5e94\u7684 SocketEvent \u63a8\u5165 ws.event_queue\u3002
        if (desc.len == 0 and (desc.flags & FLAG_CONNECTED != 0 or desc.flags & FLAG_SEND_READY != 0)) {
            const event_type: EventType = if (desc.flags & FLAG_CONNECTED != 0) .connected else .send_ready;
            enqueueLocalEvent(decodeShard(desc.conn_id), .{
                .typ = event_type,
                .conn_id = desc.conn_id,
                .listener_id = null,
                .data = null,
                .data_len = 0,
            }) catch {};
            std.log.debug("drainRxRing: control event typ={any} conn_id={}", .{ event_type, desc.conn_id });
            continue;
        }

        conns_mutex.lock();
        const conn_opt = conns.get(desc.conn_id);
        conns_mutex.unlock();

        if (conn_opt) |conn| {
            conn.mutex.lock();

            var event_type: EventType = .recv_ready;
            var is_close_event = false;
            if (desc.len == 0) {
                if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                    event_type = .closed;
                    conn.state = .closing;
                    is_close_event = true;
                } else if (desc.flags & ShmDescriptor.FLAG_RST != 0) {
                    event_type = .reset;
                    conn.state = .closed;
                    is_close_event = true;
                } else if (desc.flags & ShmDescriptor.FLAG_ERR != 0) {
                    event_type = .err;
                    conn.state = .closed;
                    is_close_event = true;
                }
            }

            // 关闭事件 (FIN/RST/ERR, len=0, buf_index=0) 不应 append 到 rx_descs
            // 否则 close() 中遍历 rx_descs 会遇到 buf_index=0 触发空指针 panic
            if (!is_close_event) {
                conn.rx_descs.ensureTotalCapacity(std.heap.c_allocator, conn.rx_descs.items.len + 1) catch {};
                conn.rx_descs.appendAssumeCapacity(desc);
            }
            conn.mutex.unlock();

            enqueueLocalEvent(decodeShard(desc.conn_id), .{
                .typ = event_type,
                .conn_id = desc.conn_id,
                .listener_id = null,
                .data = null,
                .data_len = 0,
            }) catch {};
        } else {
            // \u7f13\u5b58\u5b64\u513f\u5e27\uff08\u5305\u62ec FIN/RST\uff09\uff0c\u5f85 accept() \u540e\u5728 replayPendingRxForConn \u4e2d\u56de\u653e\u3002
            // FIN/RST \u5e27 desc.len==0\u3001buf_index==0\uff08\u54e8\u5175\uff09\uff0cappendPendingRx \u5185\u90e8\u5df2\u505a\u4fdd\u62a4\u3002
            // \u4e0d\u518d\u76f4\u63a5\u4e22\u5f03 FIN/RST\uff0c\u5426\u5219 app \u6c38\u8fdc\u770b\u4e0d\u5230\u8fde\u63a5\u5173\u95ed\u4fe1\u53f7\u3002
            appendPendingRx(desc.conn_id, desc);
        }
    }
    return count;
}

fn mapIpcError(status: i32) anyerror {
    const err: Error = @enumFromInt(status);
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

pub fn getXdpDebugInfo() ?*anyopaque {
    return null;
}
