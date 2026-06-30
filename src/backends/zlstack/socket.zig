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

// 控制面 IPC（通过 extern 函数间接调用，避免直接依赖 ipc 模块）
extern fn zlstack_ipc_register_app(pid: i32, worker_count: u32) RegisterAppResp;
extern fn zlstack_ipc_bind_port(port: u16) BindPortResp;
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
    magic: u32 = 0x5A4C5354, // "ZLST"
    version: u32 = 1,
    pool_size: u64,
    buffer_count: u32,
    buffer_size: u32,
    rx_write_index: std.atomic.Value(u64),
    rx_read_index: std.atomic.Value(u64),
    tx_write_index: std.atomic.Value(u64),
    tx_read_index: std.atomic.Value(u64),
    ring_capacity: u32,
    ring_mask: u32,
    alloc_lock: std.atomic.Value(bool),
    free_stack_top: u32,
};

const ShmSlot = extern struct {
    sequence: std.atomic.Value(u64),
    desc: ShmDescriptor,
};

// ============================================================================
// 全局状态
// ============================================================================

var is_initialized = std.atomic.Value(bool).init(false);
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
    if (is_initialized.swap(true, .seq_cst)) return;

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

    std.log.info("SDK client initialized successfully with pool_size={} MB, buffers={d}", .{ resp.pool_size / (1024 * 1024), buffer_count });

    // 后台线程持续读取 zlstackd 通过 UDS 推送的 async_event 消息，
    // 解析后入队到对应 worker 的 event_queue。缺少这一步会导致
    // accept_ready / connected / closed 永远到不了 zlwebserver。
    const reader = std.Thread.spawn(.{}, udsAsyncEventLoop, .{}) catch |err| {
        std.log.err("initRuntime: spawn udsAsyncEventLoop failed: {any}", .{err});
        return;
    };
    reader.detach();
}

// Drain async_event notifications from the UDS control socket and enqueue them on
// the matching worker's event_queue. Without this loop, zlstackd's forwardShmTraffic
// sendAsyncEvent calls would never be observed by zlwebserver, so accept/connected
// events would silently disappear and the HTTP path would never start.
fn udsAsyncEventLoop() void {
    // 等待 async 通道 fd 就绪
    while (!is_initialized.load(.acquire)) {
        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 1 * std.time.ns_per_ms }, null);
    }
    // 再多等一拍确保 initRuntime 完成 uds_async_fd 设置
    var wait_count: u32 = 0;
    while (uds_async_fd == -1 and wait_count < 1000) {
        _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 1 * std.time.ns_per_ms }, null);
        wait_count += 1;
    }
    if (uds_async_fd == -1) {
        std.log.err("udsAsyncEventLoop: uds_async_fd never set, aborting", .{});
        return;
    }
    std.log.info("udsAsyncEventLoop: starting on fd={}", .{uds_async_fd});

    while (is_initialized.load(.acquire)) {
        var header: IpcHeader = undefined;
        const hdr_n = std.os.linux.read(uds_async_fd, std.mem.asBytes(&header), @sizeOf(IpcHeader));
        if (hdr_n <= 0) {
            if (hdr_n == -1) {
                const e = std.os.linux.errno(hdr_n);
                if (e != .AGAIN and e != .INTR) {
                    std.log.warn("udsAsyncEventLoop: read header failed errno={any}", .{e});
                }
            }
            _ = std.os.linux.nanosleep(&.{ .sec = 0, .nsec = 5 * std.time.ns_per_ms }, null);
            continue;
        }
        if (hdr_n != @sizeOf(IpcHeader)) {
            std.log.warn("udsAsyncEventLoop: short header read {} / {}", .{ hdr_n, @sizeOf(IpcHeader) });
            continue;
        }
        if (header.magic != 0x5A4C5354) {
            std.log.warn("udsAsyncEventLoop: bad magic={x} raw_header_bytes={x}", .{ header.magic, std.mem.asBytes(&header) });
            continue;
        }

        if (header.msg_type != .async_event) {
            // async 通道理论上只承载 async_event；其它消息丢弃
            if (header.len > 0) {
                var discard: [256]u8 = undefined;
                var left: usize = header.len;
                while (left > 0) {
                    const want = @min(discard.len, left);
                    const k = std.os.linux.read(uds_async_fd, &discard, want);
                    if (k <= 0) break;
                    left -= @intCast(k);
                }
            }
            continue;
        }

        if (header.len < @sizeOf(AsyncEvent)) continue;
        var async: AsyncEvent = undefined;
        const body_n = std.os.linux.read(uds_async_fd, std.mem.asBytes(&async), @sizeOf(AsyncEvent));
        if (body_n != @sizeOf(AsyncEvent)) continue;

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

        if (async.event_type == .send_ready) {
            std.log.info("ZLCORE udsAsyncEventLoop: send_ready handle={} -> worker={}", .{ async.handle, target_worker });
        }

        const ws = &g_worker_states[target_worker];
        ws.mutex.lock();
        ws.event_queue.ensureTotalCapacity(std.heap.c_allocator, ws.event_queue.items.len + 1) catch {};
        ws.event_queue.appendAssumeCapacity(.{
            .typ = event_type,
            .conn_id = if (is_accept) null else async.handle,
            .listener_id = if (is_accept) async.handle else null,
            .data = null,
            .data_len = 0,
        });
        ws.mutex.unlock();
        std.log.debug("ZLCORE async_event: typ={any} handle={} -> worker={}", .{ event_type, async.handle, target_worker });
    }
}

fn writeAll(fd: i32, data: []const u8) void {
    var pos: usize = 0;
    while (pos < data.len) {
        const n = std.os.linux.write(fd, data[pos..].ptr, data[pos..].len);
        pos += @intCast(n);
    }
}

fn readExact(fd: i32, buf: []u8) void {
    var pos: usize = 0;
    while (pos < buf.len) {
        const n = std.os.linux.read(fd, buf[pos..].ptr, buf[pos..].len);
        if (n == 0) {
            std.log.err("readExact: unexpected EOF", .{});
            std.process.exit(1);
        }
        pos += @intCast(n);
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

fn recvIpcResponse(fd: i32, comptime Resp: type) Resp {
    var header_bytes: [@sizeOf(IpcHeader)]u8 = undefined;
    readExact(fd, &header_bytes);
    const header_ptr: *align(1) const IpcHeader = @ptrCast(&header_bytes);
    const header = header_ptr.*;
    if (header.magic != 0x5A4C5354) {
        std.log.err("ZLCORE recvIpcResponse bad magic={x} type={s} len={d}", .{ header.magic, @typeName(Resp), header.len });
        std.process.exit(1);
    }
    if (header.len != @sizeOf(Resp)) {
        std.log.warn("ZLCORE recvIpcResponse size mismatch type={s} header_len={} expected={}", .{ @typeName(Resp), header.len, @sizeOf(Resp) });
    }
    var resp_bytes: [@sizeOf(Resp)]u8 = undefined;
    readExact(fd, &resp_bytes);
    std.log.debug("ZLCORE recvIpcResponse type={s} size={d} raw={x}", .{ @typeName(Resp), @sizeOf(Resp), resp_bytes });
    const resp_ptr: *align(1) const Resp = @ptrCast(&resp_bytes);
    return resp_ptr.*;
}

pub fn registerWorker(config: WorkerConfig) !u32 {
    _ = config;
    return 0;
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
    _ = try listen(port);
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
    const resp: AcceptConnResp = recvIpcResponse(uds_fd, AcceptConnResp);
    if (resp.status != 0) return mapIpcError(resp.status);

    conns_mutex.lock();
    defer conns_mutex.unlock();

    const conn = std.heap.c_allocator.create(Connection) catch unreachable;
    conn.* = .{
        .conn_id = resp.conn_id,
        .state = .connected,
        .rx_eventfd = -1, // TODO: get from IPC response
        .tx_eventfd = -1,
        .partial_desc = null,
        .rx_descs = std.ArrayList(ShmDescriptor).initCapacity(std.heap.c_allocator, 0) catch unreachable,
        .mutex = .{},
    };
    try conns.put(resp.conn_id, conn);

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

    // Use extern function for buffer allocation
    const buf_ptr = zlstack_buf_alloc() orelse {
        return error.WouldBlock;
    };

    // Copy data to buffer
    const buf_idx = @intFromPtr(buf_ptr);
    const slice = if (g_buffers) |buffers| buffers[buf_idx * g_buffer_size .. buf_idx * g_buffer_size + g_buffer_size] else return error.WouldBlock;
    const write_len = @min(slice.len, buf.len);
    @memcpy(slice[0..write_len], buf[0..write_len]);

    const desc = ShmDescriptor{
        .conn_id = conn_id,
        .buf_index = @intCast(buf_idx),
        .offset = 0,
        .len = @intCast(write_len),
        .flags = 0,
    };

    // Push to TX ring
    if (!txPush(desc)) {
        zlstack_buf_release(buf_ptr);
        return error.WouldBlock;
    }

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
    const current_len = ws.event_queue.items.len;
    ws.mutex.unlock();

    if (current_len > 0 or timeout_ms == 0) {
        return current_len;
    }

    // Use extern function for waiting
    const count = zlstack_wait_on(worker_id, timeout_ms);
    _ = drainRxRing();

    return count;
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

    // 2. 再从 UDS 事件队列获取事件（accept 等控制面事件）
    const ws = &g_worker_states[worker_id];
    ws.mutex.lock();
    defer ws.mutex.unlock();
    return if (ws.event_queue.items.len > 0) ws.event_queue.orderedRemove(0) else null;
}

pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize {
    _ = drainRxRing();

    // 1. 先从 zlstack 完成事件队列批量获取事件
    var c_scratch: [64]C_SocketEvent = undefined;
    const c_count = zlstack_reap_on_batch(worker_id, &c_scratch, @min(out.len, c_scratch.len));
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
    if (!is_initialized.load(.acquire)) return 0;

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
            zlstack_buf_release(@ptrFromInt(desc.buf_index));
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
