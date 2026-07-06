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
const AsyncEventType = zabi.ipc.AsyncEventType;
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

// 共享内存池描述符类型（v1 ABI 内部类型，非公开 API）
// 注意：此类型仅用于后端实现内部，不应出现在 v1 ABI 头文件中
const ShmDescriptor = extern struct {
    conn_id: u64,
    buf_index: u32,
    offset: u32,
    len: u32,
    flags: u32,

    pub const FLAG_FIN: u32 = 1;
    pub const FLAG_RST: u32 = 2;
    pub const FLAG_ERR: u32 = 4;
};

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

// IPC 消息类型（v1 ABI 内部类型，非公开 API）
const IpcMsgType = enum(u8) {
    register_app = 1,
    bind_port = 2,
    connect_req = 3,
    accept_conn = 4,
    close_conn = 5,
    async_event = 6,
    register_async = 7,
    bind_port_all = 8,
    register_worker = 9,
};

// IPC 消息头部（v1 ABI 内部类型，非公开 API）
const IpcHeader = extern struct {
    magic: u32 = 0x5A4C5354, // "ZLST"
    msg_type: IpcMsgType,
    reserved: u8 = 0,
    len: u16,
};

// IPC 请求/响应结构（v1 ABI 内部类型，非公开 API）
const RegisterAppReq = extern struct {
    pid: i32,
    worker_count: u32,
};

const RegisterAppResp = extern struct {
    status: i32,
    hugepage_path: [128]u8,
    pool_size: u64,
    rx_ring_offset: u64,
    tx_ring_offset: u64,
};

const BindPortReq = extern struct {
    port: u16,
};

const BindPortResp = extern struct {
    status: i32,
    listener_id: u64,
};

const ConnectReq = extern struct {
    remote_ip: u32,
    remote_port: u16,
};

const ConnectResp = extern struct {
    status: i32,
    conn_id: u64,
};

const AcceptConnReq = extern struct {
    listener_id: u64,
};

const AcceptConnResp = extern struct {
    status: i32,
    conn_id: u64,
};

const CloseConnReq = extern struct {
    conn_id: u64,
};

const CloseConnResp = extern struct {
    status: i32,
};

// 注意：必须使用 AsyncEventType (u8)，不是 EventType (c_int=4B)。
// zlstackd 写入的 AsyncEvent 体布局是 1B type + 7B reserved + 8B handle = 16B
const AsyncEvent = extern struct {
    event_type: AsyncEventType,
    reserved: [7]u8 = [_]u8{0} ** 7,
    handle: u64,
};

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
var uds_async_fd: i32 = -1;
var control_mutex = Mutex{};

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

// Global Connection Map
const Connection = struct {
    conn_id: u64,
    state: ConnState,
    rx_eventfd: i32,
    tx_eventfd: i32,
    partial_desc: ?ShmDescriptor = null,
    rx_descs: std.ArrayList(ShmDescriptor),
    mutex: Mutex,
};

var conns_mutex = Mutex{};
var conns = std.AutoHashMap(u64, *Connection).init(std.heap.c_allocator);
var pending_rx_mutex = Mutex{};
var pending_rx = std.AutoHashMap(u64, std.ArrayList(ShmDescriptor)).init(std.heap.c_allocator);

// Worker thread events
const WorkerState = struct {
    event_queue: std.ArrayList(SocketEvent),
    mutex: Mutex,
};
var g_worker_states: [128]WorkerState = undefined;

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

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_WORKERS")) |w_str| {
        return std.fmt.parseInt(usize, std.mem.span(w_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "global", "workers")) |count| {
        return count;
    }
    return 1;
}

pub fn getQueueCount(allocator: std.mem.Allocator) usize {
    if (std.c.getenv("ZLSTACK_QUEUES")) |q_str| {
        return std.fmt.parseInt(usize, std.mem.span(q_str), 10) catch 1;
    }
    if (readCountFromConfig(allocator, "af_xdp", "queue_count")) |count| {
        return count;
    }
    return 1;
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

    // Load worker count
    g_worker_count = getWorkersCount(std.heap.c_allocator);

    // Initialize worker states
    for (0..128) |i| {
        g_worker_states[i] = .{
            .event_queue = std.ArrayList(SocketEvent).initCapacity(std.heap.c_allocator, 0) catch unreachable,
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

    // Register application via UDS IPC
    control_mutex.lock();
    defer control_mutex.unlock();

    const req = RegisterAppReq{
        .pid = std.os.linux.getpid(),
        .worker_count = @intCast(g_worker_count),
    };
    sendIpcRequest(uds_fd, RegisterAppReq, .register_app, req);
    const resp: RegisterAppResp = recvIpcResponse(uds_fd, RegisterAppResp);

    if (resp.status != 0) {
        std.log.err("initRuntime: register app failed, status: {d}", .{resp.status});
        std.process.exit(1);
    }

    std.log.err("initRuntime SUCCESS: uds_fd={} uds_async_fd={} worker_count={}", .{ uds_fd, uds_async_fd, g_worker_count });

    // === 第二条 UDS 连接：专用 async_event 通道 ===
    // 关键：sync 控制面流量与 worker sendAsyncEvent 不能共用同一 fd，
    // 否则两个 reader (main thread & udsAsyncEventLoop) 会从同一 socket 抢字节，
    // 导致 sync 响应与 async_event 互相错位。
    {
        const fd_raw2 = std.os.linux.socket(std.os.linux.AF.UNIX, std.os.linux.SOCK.STREAM, 0);
        const signed_fd2 = @as(isize, @bitCast(fd_raw2));
        if (signed_fd2 < 0) {
            std.log.err("initRuntime: async socket create failed", .{});
            std.process.exit(1);
        }
        uds_async_fd = @intCast(signed_fd2);
        const connect_rc2 = std.os.linux.connect(uds_async_fd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.un));
        if (std.os.linux.errno(connect_rc2) != .SUCCESS) {
            std.log.err("initRuntime: async connect to zlstackd failed", .{});
            std.process.exit(1);
        }
        const async_req = RegisterAppReq{
            .pid = std.os.linux.getpid(),
            .worker_count = 0,
        };
        sendIpcRequest(uds_async_fd, RegisterAppReq, .register_async, async_req);
        const async_resp: RegisterAppResp = recvIpcResponse(uds_async_fd, RegisterAppResp);
        if (async_resp.status != 0) {
            std.log.err("initRuntime: register_async failed, status: {d}", .{async_resp.status});
            std.process.exit(1);
        }
        std.log.info("initRuntime: async channel registered (fd={})", .{uds_async_fd});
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

    // 后台线程持续读取 zlstackd 通过 UDS 推送的 async_event 消息，
    // 解析后入队到对应 worker 的 event_queue。缺少这一步会导致
    // accept_ready / connected / closed 永远到不了 zlwebserver。
    const reader = std.Thread.spawn(.{}, udsAsyncEventLoop, .{}) catch |err| {
        std.log.err("initRuntime: spawn udsAsyncEventLoop failed: {any}", .{err});
        init_state.store(@intFromEnum(InitState.failed), .release);
        return;
    };
    reader.detach();
}

fn udsAsyncEventLoop() void {
    // 等待 async 通道 fd 就绪
    while (@as(InitState, @enumFromInt(init_state.load(.acquire))) == .initing) {
        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 1 * std.time.ns_per_ms }, null);
    }
    // 再多等一拍确保 initRuntime 完成 uds_async_fd 设置
    var wait_count: u32 = 0;
    while (uds_async_fd == -1 and wait_count < 1000) {
        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 1 * std.time.ns_per_ms }, null);
        wait_count += 1;
    }
    if (uds_async_fd == -1) {
        std.debug.print("udsAsyncEventLoop: uds_async_fd never set, aborting\n", .{});
        return;
    }
    std.debug.print("udsAsyncEventLoop: starting on fd={}\n", .{uds_async_fd});

    while (@as(InitState, @enumFromInt(init_state.load(.acquire))) == .ready) {
        var header: IpcHeader = undefined;
        const rc = std.os.linux.read(uds_async_fd, std.mem.asBytes(&header), @sizeOf(IpcHeader));
        const signed_rc = @as(isize, @bitCast(rc));
        if (signed_rc <= 0) {
            if (signed_rc < 0) {
                const e = std.os.linux.errno(rc);
                if (e != .AGAIN and e != .INTR) {
                    std.debug.print("udsAsyncEventLoop: read header failed errno={any}\n", .{e});
                }
            } else {
                std.debug.print("udsAsyncEventLoop: read header returned 0 (EOF/Connection closed by peer)\n", .{});
                _ = std.os.linux.nanosleep(&.{ .sec = 1, .nsec = 0 }, null);
            }
            _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
            continue;
        }
        if (@as(usize, @intCast(signed_rc)) != @sizeOf(IpcHeader)) {
            std.debug.print("udsAsyncEventLoop: short header read {} / {}\n", .{ signed_rc, @sizeOf(IpcHeader) });
            continue;
        }
        if (header.magic != 0x5A4C5354) {
            std.debug.print("udsAsyncEventLoop: bad magic={x} raw_header_bytes={x}\n", .{ header.magic, std.mem.asBytes(&header) });
            continue;
        }

        if (header.msg_type != .async_event) {
            std.debug.print("udsAsyncEventLoop: non-async message type={any} len={}\n", .{ header.msg_type, header.len });
            // async 通道理论上只承载 async_event；其它消息丢弃
            if (header.len > 0) {
                var discard: [256]u8 = undefined;
                var left: usize = header.len;
                while (left > 0) {
                    const want = @min(discard.len, left);
                    const k = std.os.linux.read(uds_async_fd, &discard, want);
                    const signed_k = @as(isize, @bitCast(k));
                    if (signed_k <= 0) break;
                    left -= @as(usize, @intCast(signed_k));
                }
            }
            continue;
        }

        if (header.len < @sizeOf(AsyncEvent)) {
            std.debug.print("udsAsyncEventLoop: header.len={} < sizeOf(AsyncEvent)={}\n", .{ header.len, @sizeOf(AsyncEvent) });
            continue;
        }
        var async: AsyncEvent = undefined;
        const body_n = std.os.linux.read(uds_async_fd, std.mem.asBytes(&async), @sizeOf(AsyncEvent));
        const signed_body_n = @as(isize, @bitCast(body_n));
        if (signed_body_n != @sizeOf(AsyncEvent)) {
            std.debug.print("udsAsyncEventLoop: short body read {} / {}\n", .{ signed_body_n, @sizeOf(AsyncEvent) });
            continue;
        }

        const event_type: EventType = switch (async.event_type) {
            .accept_ready => .accept_ready,
            .connected => .connected,
            .closed => .closed,
            .err => .err,
            .send_ready => .send_ready,
        };

        // accept_ready 事件没有 conn_id，仅 listener_id；
        // 其他事件用 handle 编码的 shard 索引路由到目标 worker。
        const is_accept = async.event_type == .accept_ready;
        const target_worker: usize = if (is_accept)
            0
        else
            decodeShard(async.handle) % g_worker_count;

        std.debug.print("udsAsyncEventLoop: recv async_event typ={any} handle={} -> worker={} is_accept={}\n", .{ event_type, async.handle, target_worker, is_accept });

        const ws = &g_worker_states[target_worker];
        std.debug.print("udsAsyncEventLoop: ws ptr={*}\n", .{ws});
        ws.mutex.lock();
        std.debug.print("udsAsyncEventLoop: locked\n", .{});
        ws.event_queue.ensureTotalCapacity(std.heap.c_allocator, ws.event_queue.items.len + 1) catch |err| {
            std.debug.print("udsAsyncEventLoop: ensureTotalCapacity failed: {any}\n", .{err});
        };
        std.debug.print("udsAsyncEventLoop: capacity_ensured\n", .{});
        ws.event_queue.appendAssumeCapacity(.{
            .typ = event_type,
            .conn_id = if (is_accept) null else async.handle,
            .listener_id = if (is_accept) async.handle else null,
            .data = null,
            .data_len = 0,
        });
        std.debug.print("udsAsyncEventLoop: appended\n", .{});
        ws.mutex.unlock();
        std.debug.print("udsAsyncEventLoop: unlocked\n", .{});
        std.log.debug("ZLCORE async_event: typ={any} handle={} -> worker={}", .{ event_type, async.handle, target_worker });
    }
}

fn writeAll(fd: i32, data: []const u8) void {
    var pos: usize = 0;
    while (pos < data.len) {
        const n = std.os.linux.write(fd, data[pos..].ptr, data[pos..].len);
        const signed_rc = @as(isize, @bitCast(n));
        if (signed_rc < 0) {
            const err = std.os.linux.errno(n);
            if (err == .INTR or err == .AGAIN) continue;
            std.log.err("writeAll: write failed errno={any}", .{err});
            std.process.exit(1);
        }
        pos += @as(usize, @intCast(signed_rc));
    }
}

fn readExact(fd: i32, buf: []u8) void {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = std.os.linux.read(fd, buf[pos..].ptr, buf[pos..].len);
        const signed_rc = @as(isize, @bitCast(n));
        if (signed_rc < 0) {
            const err = std.os.linux.errno(n);
            if (err == .INTR or err == .AGAIN) continue;
            std.log.err("readExact: read failed errno={any}", .{err});
            std.process.exit(1);
        }
        if (signed_rc == 0) {
            std.log.err("readExact: unexpected EOF", .{});
            std.process.exit(1);
        }
        pos += @as(usize, @intCast(signed_rc));
    }
}

fn sendIpcRequest(fd: i32, comptime Req: type, msg_type: IpcMsgType, req: Req) void {
    const header = IpcHeader{
        .msg_type = msg_type,
        .len = @sizeOf(Req),
    };
    writeAll(fd, std.mem.asBytes(&header));
    writeAll(fd, std.mem.asBytes(&req));
}

fn appendPendingRx(conn_id: u64, desc: ShmDescriptor) void {
    pending_rx_mutex.lock();
    defer pending_rx_mutex.unlock();

    const gop = pending_rx.getOrPut(conn_id) catch {
        std.log.warn("ZLCORE appendPendingRx: getOrPut failed conn_id={}", .{conn_id});
        zlstack_buf_release(@ptrFromInt(desc.buf_index));
        return;
    };
    if (!gop.found_existing) {
        gop.value_ptr.* = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch {
            std.log.warn("ZLCORE appendPendingRx: init list failed conn_id={}", .{conn_id});
            zlstack_buf_release(@ptrFromInt(desc.buf_index));
            return;
        };
    }
    gop.value_ptr.append(std.heap.c_allocator, desc) catch {
        std.log.warn("ZLCORE appendPendingRx: append failed conn_id={}", .{conn_id});
        zlstack_buf_release(@ptrFromInt(desc.buf_index));
    };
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
            zlstack_buf_release(@ptrFromInt(desc.buf_index));
        }
        return;
    };

    conn.mutex.lock();
    defer conn.mutex.unlock();

    conn.rx_descs.ensureTotalCapacity(std.heap.c_allocator, conn.rx_descs.items.len + entry.value.items.len) catch {
        for (entry.value.items) |desc| {
            zlstack_buf_release(@ptrFromInt(desc.buf_index));
        }
        return;
    };

    for (entry.value.items) |desc| {
        conn.rx_descs.appendAssumeCapacity(desc);
    }
}

fn recvIpcResponse(fd: i32, comptime Resp: type) Resp {
    return recvIpcResponseWithFds(fd, Resp, null, null);
}

fn recvIpcResponseWithFds(fd: i32, comptime Resp: type, rx_fd_out: ?*i32, tx_fd_out: ?*i32) Resp {
    var header_bytes: [@sizeOf(IpcHeader)]u8 = undefined;
    var resp_bytes: [@sizeOf(Resp)]u8 = undefined;
    var control_buf: [128]u8 align(@alignOf(std.os.linux.cmsghdr)) = undefined;
    @memset(control_buf[0..], 0);

    var iov = [2]std.posix.iovec{
        .{ .base = @ptrCast(&header_bytes), .len = @sizeOf(IpcHeader) },
        .{ .base = @ptrCast(&resp_bytes), .len = @sizeOf(Resp) },
    };

    var msg = std.os.linux.msghdr{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 2,
        .control = &control_buf[0],
        .controllen = control_buf.len,
        .flags = 0,
    };

    const rc = std.os.linux.syscall3(std.os.linux.SYS.recvmsg, @intCast(fd), @intFromPtr(&msg), 0);
    const signed_rc = @as(isize, @bitCast(rc));
    if (signed_rc < 0) {
        const err = std.os.linux.errno(rc);
        std.log.err("ZLCORE recvIpcResponse recvmsg failed err={any}", .{err});
        std.process.exit(1);
    }

    const total_read: usize = @intCast(signed_rc);
    if (total_read < @sizeOf(IpcHeader)) {
        readExact(fd, header_bytes[total_read..]);
        readExact(fd, &resp_bytes);
    } else {
        const body_read = @min(total_read - @sizeOf(IpcHeader), @sizeOf(Resp));
        if (body_read < @sizeOf(Resp)) {
            readExact(fd, resp_bytes[body_read..]);
        }
    }

    const header_ptr: *align(1) const IpcHeader = @ptrCast(&header_bytes);
    const header = header_ptr.*;
    if (header.magic != 0x5A4C5354) {
        std.log.err("ZLCORE recvIpcResponse bad magic={x} type={s} len={d}", .{ header.magic, @typeName(Resp), header.len });
        std.process.exit(1);
    }
    if (header.len != @sizeOf(Resp)) {
        std.log.warn("ZLCORE recvIpcResponse size mismatch type={s} header_len={} expected={}", .{ @typeName(Resp), header.len, @sizeOf(Resp) });
    }

    if (rx_fd_out != null or tx_fd_out != null) {
        const cmsg: *align(1) const std.os.linux.cmsghdr = @ptrCast(&control_buf[0]);
        if (cmsg.len >= @sizeOf(std.os.linux.cmsghdr) + 2 * @sizeOf(i32) and cmsg.level == std.os.linux.SOL.SOCKET and cmsg.type == 1) {
            const fd_ptr: [*]const i32 = @ptrCast(@alignCast(&control_buf[@sizeOf(std.os.linux.cmsghdr)]));
            if (rx_fd_out) |out| out.* = fd_ptr[0];
            if (tx_fd_out) |out| out.* = fd_ptr[1];
        } else {
            if (rx_fd_out) |out| out.* = -1;
            if (tx_fd_out) |out| out.* = -1;
        }
    }

    std.log.debug("ZLCORE recvIpcResponse type={s} size={d} raw={x}", .{ @typeName(Resp), @sizeOf(Resp), resp_bytes });
    const resp_ptr: *align(1) const Resp = @ptrCast(&resp_bytes);
    return resp_ptr.*;
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    control_mutex.lock();
    defer control_mutex.unlock();

    const req = zabi.ipc.RegisterWorkerReq{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    };

    sendIpcRequest(uds_fd, zabi.ipc.RegisterWorkerReq, .register_worker, req);
    const resp: zabi.ipc.RegisterWorkerResp = recvIpcResponse(uds_fd, zabi.ipc.RegisterWorkerResp);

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
    sendIpcRequest(uds_fd, BindPortReq, .bind_port, req);
    const resp: BindPortResp = recvIpcResponse(uds_fd, BindPortResp);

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
    };
    try conns.put(resp.listener_id, conn);

    return resp.listener_id;
}

pub fn listenOnAllShards(port: u16) !void {
    std.log.err("listenOnAllShards ENTRY: port={} uds_fd={}", .{ port, uds_fd });
    initRuntime();

    control_mutex.lock();
    defer control_mutex.unlock();

    const req = BindPortReq{ .port = port };
    sendIpcRequest(uds_fd, BindPortReq, .bind_port_all, req);
    const resp: BindPortResp = recvIpcResponse(uds_fd, BindPortResp);

    std.log.err("listenOnAllShards RESP: port={} status={} listener_id={}", .{ port, resp.status, resp.listener_id });

    if (resp.status != 0) {
        std.log.err("ZLCORE listenOnAllShards: bind_port_all resp.status={d}", .{resp.status});
        return mapIpcError(resp.status);
    }

    std.log.err("listenOnAllShards SUCCESS: port={} listener_id={}", .{ port, resp.listener_id });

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
    sendIpcRequest(uds_fd, AcceptConnReq, .accept_conn, req);
    var rx_fd: i32 = -1;
    var tx_fd: i32 = -1;
    const resp: AcceptConnResp = recvIpcResponseWithFds(uds_fd, AcceptConnResp, &rx_fd, &tx_fd);
    if (resp.status != 0) return mapIpcError(resp.status);

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connected,
        .rx_eventfd = rx_fd,
        .tx_eventfd = tx_fd,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
    };
    if (rx_fd < 0 or tx_fd < 0) {
        std.log.warn("ZLCORE accept: missing eventfds for conn_id={} rx_fd={} tx_fd={}", .{ resp.conn_id, rx_fd, tx_fd });
    }
    try conns.put(resp.conn_id, conn);
    replayPendingRxForConn(resp.conn_id);

    return resp.conn_id;
}

pub fn connect(host: []const u8, port: u16) !u64 {
    initRuntime();

    const ip = try resolveHost(host);

    const resp = zlstack_ipc_connect_req(ip, port);

    if (resp.status != 0) {
        return mapIpcError(resp.status);
    }

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connecting,
        .rx_eventfd = -1,
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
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

    // Allocate buffer from SHM free_stack directly (works in both daemon and client process)
    const header = g_pool_header orelse return error.WouldBlock;
    const free_stack = g_free_stack orelse return error.WouldBlock;
    const buffers = g_buffers orelse return error.WouldBlock;

    // Spin-lock to allocate a buffer index from the shared free stack
    while (header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    const buf_idx: u32 = blk: {
        if (header.free_stack_top == 0) {
            header.alloc_lock.store(false, .release);
            return error.WouldBlock;
        }
        header.free_stack_top -= 1;
        const idx = free_stack[header.free_stack_top];
        header.alloc_lock.store(false, .release);
        break :blk idx;
    };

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
        // Release buffer back to free_stack on TX ring full
        while (header.alloc_lock.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
        if (header.free_stack_top < header.buffer_count) {
            free_stack[header.free_stack_top] = buf_idx;
            header.free_stack_top += 1;
        }
        header.alloc_lock.store(false, .release);
        return error.WouldBlock;
    }

    std.log.info("socket.send: conn_id={} buf_idx={} len={} pushed to TX ring", .{ conn_id, buf_idx, write_len });

    const val: u64 = 1;
    if (conn.tx_eventfd >= 0) {
        _ = std.os.linux.write(conn.tx_eventfd, @ptrCast(&val), 8);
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
        zlstack_buf_release(@ptrFromInt(desc.buf_index));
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
        zlstack_buf_release(handle);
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

    zlstack_ipc_close_conn(conn_id);

    conns_mutex.lock();
    _ = conns.remove(conn_id);
    conns_mutex.unlock();

    if (conn.rx_eventfd != -1) _ = std.os.linux.close(conn.rx_eventfd);
    if (conn.tx_eventfd != -1) _ = std.os.linux.close(conn.tx_eventfd);

    while (conn.rx_descs.items.len > 0) {
        const desc = conn.rx_descs.orderedRemove(0);
        zlstack_buf_release(@ptrFromInt(desc.buf_index));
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
    const initial_len = ws.event_queue.items.len;
    ws.mutex.unlock();

    if (initial_len > 0 or timeout_ms == 0) {
        return initial_len;
    }

    // zlwebserver 进程不持有 zlstack runtime，不能直接调用 zlstack_wait_on
    // zlstackd 进程会独立驱动 backend.poll()
    // zlwebserver 只需等待共享内存 ring 中的事件
    var elapsed_ms: i32 = 0;
    const poll_interval_ns = 100_000; // 100 微秒
    while (true) {
        _ = drainRxRing();

        ws.mutex.lock();
        const current_len = ws.event_queue.items.len;
        ws.mutex.unlock();

        if (current_len > 0) {
            return current_len;
        }

        if (timeout_ms >= 0 and elapsed_ms >= timeout_ms) {
            return 0;
        }

        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = poll_interval_ns }, null);

        elapsed_ms += 1;
    }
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
    _ = drainRxRing();

    // 1. 先从 zlstack 完成事件队列获取事件（connected/recv_ready/send_ready/closed）
    //    zlstack_reap_on 返回 sentinel (conn_id=0, listener_id=0) 表示无事件
    {
        if (__zlstack_runtime_ready()) {
            const c_ev = zlstack_reap_on(worker_id);
            if (c_ev.conn_id != 0 or c_ev.listener_id != 0) {
                const ev = SocketEvent{
                    .typ = c_ev.typ,
                    .conn_id = c_ev.conn_id,
                    .listener_id = c_ev.listener_id,
                    .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
                    .data_len = @intCast(c_ev.data_len),
                };
                std.log.debug("reapOn: zlstack event worker={} typ={any} conn_id={?} listener_id={?}", .{
                    worker_id, ev.typ, ev.conn_id, ev.listener_id,
                });
                return ev;
            }
        }
    }

    // 2. 再从 UDS 事件队列获取事件（accept 等控制面事件）
    const ws = &g_worker_states[worker_id];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    // 移除高频 debug.print，仅在异常情况输出
    if (ws.event_queue.items.len > 0) {
        const ev = ws.event_queue.orderedRemove(0);
        std.log.info("reapOn: worker_id={} event typ={any} conn_id={?} listener_id={?}", .{ worker_id, ev.typ, ev.conn_id, ev.listener_id });
        return ev;
    }
    return null;
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    _ = drainRxRing();

    // 1. 先从 zlstack 完成事件队列批量获取事件
    var c_scratch: [64]C_SocketEvent = undefined;
    const c_count = if (__zlstack_runtime_ready())
        zlstack_reap_on_batch(worker_id, &c_scratch, @min(out.len, c_scratch.len))
    else
        0;

    if (c_count > 0) {
        for (c_scratch[0..c_count], out[0..c_count]) |c_ev, *ev| {
            ev.* = .{
                .typ = c_ev.typ,
                .conn_id = c_ev.conn_id,
                .listener_id = c_ev.listener_id,
                .data = if (c_ev.data_ptr) |ptr| @as([*]const u8, @ptrCast(ptr))[0..c_ev.data_len] else null,
                .data_len = @intCast(c_ev.data_len),
            };
        }
        return c_count;
    }

    // 2. 再从 UDS 事件队列获取事件
    const ws = &g_worker_states[worker_id];
    ws.mutex.lock();
    defer ws.mutex.unlock();

    const count = @min(out.len, ws.event_queue.items.len);
    @memcpy(out[0..count], ws.event_queue.items[0..count]);
    ws.event_queue.items = ws.event_queue.items[count..];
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

    const buf_idx = zlstack_buf_alloc() orelse return error.WouldBlock;
    const buf_ptr_idx = @intFromPtr(buf_idx);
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
        zlstack_buf_release(buf_idx);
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
        zlstack_buf_release(@ptrFromInt(desc.buf_index));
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
    return @intCast((handle >> 48) & 0xFFFF);
}

fn resolveHost(host: []const u8) !u32 {
    const addr = try std.Io.net.Ip4Address.parse(host, 0);
    return std.mem.readInt(u32, &addr.bytes, .big);
}

// TX ring push (using extern function)
fn txPush(desc: ShmDescriptor) bool {
    if (g_tx_ring == null or g_pool_header == null) return false;

    const ring = g_tx_ring.?;
    const header = g_pool_header.?;
    const mask = header.ring_mask;

    const w = header.tx_write_index.load(.monotonic);
    const slot = &ring[w & mask];
    const seq = slot.sequence.load(.acquire);

    if (seq == w) {
        slot.desc = desc;
        slot.sequence.store(w + 1, .release);
        header.tx_write_index.store(w + 1, .release);
        return true;
    }
    return false;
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

    var count: usize = 0;
    var desc: ShmDescriptor = undefined;

    while (poolRxPop(&desc)) {
        count += 1;

        conns_mutex.lock();
        const conn_opt = conns.get(desc.conn_id);
        conns_mutex.unlock();

        if (conn_opt) |conn| {
            conn.mutex.lock();
            conn.rx_descs.ensureTotalCapacity(std.heap.c_allocator, conn.rx_descs.items.len + 1) catch {};
            conn.rx_descs.appendAssumeCapacity(desc);
            conn.mutex.unlock();

            var event_type: EventType = .recv_ready;
            if (desc.len == 0) {
                if (desc.flags & ShmDescriptor.FLAG_FIN != 0) {
                    event_type = .closed;
                    conn.state = .closing;
                } else if (desc.flags & (ShmDescriptor.FLAG_RST | ShmDescriptor.FLAG_ERR) != 0) {
                    event_type = .err;
                    conn.state = .closed;
                }
            }

            const target_worker = decodeShard(desc.conn_id) % g_worker_count;
            const ws = &g_worker_states[target_worker];
            ws.mutex.lock();
            ws.event_queue.ensureTotalCapacity(std.heap.c_allocator, ws.event_queue.items.len + 1) catch {};
            ws.event_queue.appendAssumeCapacity(.{
                .typ = event_type,
                .conn_id = desc.conn_id,
                .listener_id = null,
                .data = null,
                .data_len = 0,
            });
            ws.mutex.unlock();
        } else {
            if (desc.len > 0 and desc.flags == 0) {
                appendPendingRx(desc.conn_id, desc);
            } else {
                zlstack_buf_release(@ptrFromInt(desc.buf_index));
            }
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
