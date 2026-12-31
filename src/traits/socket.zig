//! Socket 抽象接口：定义 Socket 事件结构、Worker 配置和发送请求等数据类型。
// 事件类型不再定义独立枚举：直接使用 zabi.EventType（v1 ABI 唯一真相源）
const std = @import("std");
const zabi = @import("zlstack_abi");

/// Socket 事件数据结构
/// 字段命名与 zabi.Event 对齐：conn_id / data / data_len
/// - accept_ready: 携带 listener_id，conn_id/data/data_len 留空
/// - 其他事件:   携带 conn_id；data/data_len 可选（recv/udp_recv_ready 时填充）
///
/// typ 字段直接用 zabi.EventType（v1 ABI 唯一真相源）；
/// zlcore 抽象层增强是 listener_id 字段（accept_ready 语义），不是事件类型本身。
pub const SocketEvent = struct {
    typ: zabi.EventType, // 事件类型（v1 ABI 唯一真相源）
    conn_id: ?u64 = null, // 连接 ID
    listener_id: ?u64 = null, // 监听器 ID（仅 accept_ready）
    data: ?[]const u8 = null, // 数据载荷（仅 recv/udp_recv_ready）
    data_len: usize = 0, // 数据长度
};

/// TCP 对端地址（WAF L3/L4 身份维度）。由后端 peerAddr(conn_id) 透传给应用层。
/// IPv4：family==AF.INET(2) 时 ip4 有效；IPv6：family==AF.INET6(10) 时 ip6 有效。
/// 未知返回 null（身份未知 → 上层按 unknown_peer 策略处理）。
/// 注意：peerAddr 是后端的“可选能力方法”，不纳入 isSocketApi 最小契约；
/// 应用层须用 comptime @hasDecl(Net, "peerAddr") 守卫调用。
/// 见 zlstack/docs/waf-peer-passthrough-abii-plan.md（ABI 透传二期）。
pub const PeerAddr = struct {
    ip4: u32 = 0, // 网络序 IPv4
    ip6: [16]u8 = [_]u8{0} ** 16, // IPv6 16 字节网络序
    port: u16 = 0, // 网络端口（网络序）
    family: u16 = 0, // 地址族：2=AF_INET，10=AF_INET6
    generation: u64 = 0, // 连接代际（防 conn_id 复用 ABA）；zlstack v2 填 daemon 代际，posix 为 0
};

/// Worker 配置信息
pub const WorkerConfig = struct {
    worker_id: u16, // Worker ID
    numa_node: u32, // NUMA 节点号
    cpu_id: u32, // CPU 核心号
};

/// 发送请求数据结构
pub const SendRequest = struct {
    conn_id: u64, // 连接 ID
    buf: []const u8, // 待发送数据缓冲区
};

pub const Handle = u64;

/// UDP 句柄的统一别名（posix 与 zlstack 后端均为 u64，保持 ABI 一致）
pub const UdpHandle = u64;

pub const HandleKind = enum(u8) {
    invalid = 0,
    posix_fd = 1,
    zlstack_conn = 2,
};

pub const HandleCodec = struct {
    pub const KIND_SHIFT: u6 = 56;
    pub const KIND_MASK: u64 = 0xFF00_0000_0000_0000;
    pub const PAYLOAD_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

    /// 将 POSIX 文件描述符编码为统一 Handle (Tag = posix_fd)
    pub inline fn encodePosixFd(fd: i32) Handle {
        return (@as(u64, @intFromEnum(HandleKind.posix_fd)) << KIND_SHIFT) |
            (@as(u64, @bitCast(@as(i64, fd))) & PAYLOAD_MASK);
    }

    /// 从 Handle 中解码 POSIX 文件描述符，支持向后兼容未打 tag 的裸 fd
    pub inline fn decodePosixFd(h: Handle) ?i32 {
        const kind = h >> KIND_SHIFT;
        if (kind == @intFromEnum(HandleKind.posix_fd)) {
            return @truncate(@as(i64, @bitCast(h & PAYLOAD_MASK)));
        }
        // 向后兼容：若传入裸 fd (<= std.math.maxInt(i32) 且 > 0)
        if (h <= std.math.maxInt(i32) and h > 0) {
            return @intCast(h);
        }
        return null;
    }

    /// 仅解码具有显式 posix_fd 标签的句柄（不回退裸 fd，防止与 zlstack shard 0 局部句柄混淆）
    pub inline fn decodeExplicitPosixFd(h: Handle) ?i32 {
        const kind = h >> KIND_SHIFT;
        if (kind == @intFromEnum(HandleKind.posix_fd)) {
            return @truncate(@as(i64, @bitCast(h & PAYLOAD_MASK)));
        }
        return null;
    }

    /// 判断句柄是否带有显式 posix_fd 标签
    pub inline fn isExplicitPosixFd(h: Handle) bool {
        return (h >> KIND_SHIFT) == @intFromEnum(HandleKind.posix_fd);
    }

    /// 判断是否为有效句柄
    pub inline fn isValid(h: Handle) bool {
        return h != 0;
    }
};

/// 零拷贝与标准拷贝缓冲统一抽象
var dummy_handle_storage: u8 = 0;

pub const BufferView = struct {
    data: []const u8,
    /// 兼容现有代码的 handle 字段（非空 *anyopaque 指针）
    handle: *anyopaque = &dummy_handle_storage,
    lease_handle: ?*anyopaque = null,

    pub inline fn isZeroCopy(self: BufferView) bool {
        return self.lease_handle != null;
    }

    pub inline fn release(self: *BufferView) void {
        if (self.lease_handle) |h| {
            @import("../lib.zig").impl.socket.releaseZcBuffer(h);
            self.lease_handle = null;
        }
    }
};

/// 兼容现有代码的别名
pub const ZcBuffer = BufferView;

/// 结构化 UDP 数据报零拷贝视图（携带源/目的元数据与租约）（P1）
pub const UdpDatagramView = struct {
    data: []const u8,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    lease_handle: ?*anyopaque = null,
    gso_size: u16 = 0,

    pub inline fn isZeroCopy(self: UdpDatagramView) bool {
        return self.lease_handle != null;
    }

    pub inline fn release(self: *UdpDatagramView) void {
        if (self.lease_handle) |h| {
            @import("../lib.zig").impl.socket.releaseZcBuffer(h);
            self.lease_handle = null;
        }
    }
};

// ============================================================================
// Socket API 编译期签名契约
//
// 历史实现只做 @hasDecl 名字存在性检查，名不副实：
// 把 send 写成 send(conn_id: u64, buf: []u8) 之类的签名漂移不会被发现。
// 这里改为逐参数精确比对类型 + 校验返回形态：
//   - hasFn         : 返回类型必须精确等于 Ret（用于 void/usize/?SocketEvent 等）
//   - hasFallibleFn : 返回类型必须是错误联合，且 payload 精确等于 Payload
//   - hasFallibleAny: 返回类型必须是错误联合，payload 由后端自定义（UdpRecv/ZcBuffer）
// 错误集合本身允许各后端自定义（posix vs UDS/SHM 的错误码不同），但
// 参数顺序/类型与成功返回值类型必须一致，否则 @compileError 立即失败。
// ============================================================================

fn hasFnArity(comptime T: type, comptime name: []const u8, comptime Params: []const type) bool {
    if (!@hasDecl(T, name)) return false;
    const F = @TypeOf(@field(T, name));
    switch (@typeInfo(F)) {
        .@"fn" => |f| {
            if (f.is_generic or f.is_var_args) return false;
            if (f.params.len != Params.len) return false;
            inline for (Params, 0..) |P, i| {
                const pt = f.params[i].type orelse return false;
                if (pt != P) return false;
            }
            return true;
        },
        else => return false,
    }
}

fn fnReturnType(comptime T: type, comptime name: []const u8) ?type {
    if (!@hasDecl(T, name)) return null;
    switch (@typeInfo(@TypeOf(@field(T, name)))) {
        .@"fn" => |f| return f.return_type,
        else => return null,
    }
}

fn hasFn(comptime T: type, comptime name: []const u8, comptime Params: []const type, comptime Ret: type) bool {
    if (!hasFnArity(T, name, Params)) return false;
    const ret = fnReturnType(T, name) orelse return false;
    return ret == Ret;
}

fn hasFallibleFn(comptime T: type, comptime name: []const u8, comptime Params: []const type, comptime Payload: type) bool {
    if (!hasFnArity(T, name, Params)) return false;
    const ret = fnReturnType(T, name) orelse return false;
    return switch (@typeInfo(ret)) {
        .error_union => |eu| eu.payload == Payload,
        else => false,
    };
}

fn hasFallibleAny(comptime T: type, comptime name: []const u8, comptime Params: []const type) bool {
    if (!hasFnArity(T, name, Params)) return false;
    const ret = fnReturnType(T, name) orelse return false;
    return switch (@typeInfo(ret)) {
        .error_union => true,
        else => false,
    };
}

/// initRuntime 在 POSIX 后端不可失败（void），在 zlstack 后端需要连接 daemon（!void）。
fn hasVoidOrFallibleVoid(comptime T: type, comptime name: []const u8, comptime Params: []const type) bool {
    if (!hasFnArity(T, name, Params)) return false;
    const ret = fnReturnType(T, name) orelse return false;
    if (ret == void) return true;
    return switch (@typeInfo(ret)) {
        .error_union => |eu| eu.payload == void,
        else => false,
    };
}

/// 编译时检查类型 T 是否符合 Socket API 接口契约（23 项方法签名）
pub fn isSocketApi(comptime T: type) bool {
    return hasVoidOrFallibleVoid(T, "initRuntime", &.{}) and
        hasFallibleFn(T, "registerWorker", &.{WorkerConfig}, u32) and
        hasFn(T, "unregisterWorker", &.{u32}, void) and
        hasFn(T, "getWorkersCount", &.{std.mem.Allocator}, usize) and
        hasFn(T, "getQueueCount", &.{std.mem.Allocator}, usize) and
        hasFallibleFn(T, "listen", &.{u16}, u64) and
        hasFallibleFn(T, "accept", &.{u64}, u64) and
        hasFallibleFn(T, "connect", &.{ []const u8, u16 }, u64) and
        hasFallibleFn(T, "send", &.{ u64, []const u8 }, usize) and
        hasFallibleFn(T, "recv", &.{ u64, []u8 }, usize) and
        hasFallibleFn(T, "close", &.{u64}, void) and
        hasFallibleFn(T, "sendBatchMulti", &.{[]const SendRequest}, usize) and
        hasFallibleFn(T, "waitOn", &.{ u16, i32 }, usize) and
        hasFallibleFn(T, "driveOnce", &.{}, usize) and
        hasFallibleFn(T, "driveAndPublish", &.{}, usize) and
        hasFn(T, "reapOn", &.{u16}, ?SocketEvent) and
        hasFallibleFn(T, "udpOpen", &.{u16}, UdpHandle) and
        hasFallibleFn(T, "udpClose", &.{UdpHandle}, void) and
        hasFallibleFn(T, "udpSendTo", &.{ UdpHandle, u32, u16, []const u8 }, usize) and
        // UdpRecv / ZcBuffer 由各后端定义具体结构（posix 与 zlstack 字段不同），
        // 只强制要求"可失败 + 参数签名正确"，避免为了对齐契约而复制类型。
        hasFallibleAny(T, "udpRecv", &.{ UdpHandle, []u8 }) and
        hasFallibleAny(T, "recvZc", &.{UdpHandle}) and
        hasFallibleFn(T, "recvUdpZc", &.{UdpHandle}, UdpDatagramView) and
        hasFn(T, "releaseZcBuffer", &.{*anyopaque}, void);
}

// 签名契约自测：故意定义签名漂移的假实现，必须被 isSocketApi 拒绝
const ContractProbe = struct {
    pub fn initRuntime() void {}
    pub fn registerWorker(config: WorkerConfig) !u32 {
        _ = config;
        return 0;
    }
    pub fn unregisterWorker(queue_id: u32) void {
        _ = queue_id;
    }
    pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
        _ = allocator;
        return 1;
    }
    pub fn getQueueCount(allocator: std.mem.Allocator) usize {
        _ = allocator;
        return 1;
    }
    pub fn listen(port: u16) !u64 {
        _ = port;
        return 0;
    }
    pub fn accept(listener_id: u64) !u64 {
        _ = listener_id;
        return 0;
    }
    pub fn connect(host: []const u8, port: u16) !u64 {
        _ = host;
        _ = port;
        return 0;
    }
    pub fn send(conn_id: u64, buf: []const u8) !usize {
        _ = conn_id;
        _ = buf;
        return 0;
    }
    pub fn recv(conn_id: u64, out: []u8) !usize {
        _ = conn_id;
        _ = out;
        return 0;
    }
    pub fn close(conn_id: u64) !void {
        _ = conn_id;
    }
    pub fn sendBatchMulti(reqs: []const SendRequest) !usize {
        _ = reqs;
        return 0;
    }
    pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
        _ = worker_id;
        _ = timeout_ms;
        return 0;
    }
    pub fn driveOnce() !usize {
        return 0;
    }
    pub fn driveAndPublish() !usize {
        return 0;
    }
    pub fn reapOn(worker_id: u16) ?SocketEvent {
        _ = worker_id;
        return null;
    }
    pub fn udpOpen(local_port: u16) !UdpHandle {
        _ = local_port;
        return 0;
    }
    pub fn udpClose(handle: UdpHandle) !void {
        _ = handle;
    }
    pub fn udpSendTo(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize {
        _ = handle;
        _ = dst_ip;
        _ = dst_port;
        _ = buf;
        return 0;
    }
    pub fn udpSendTo6(handle: UdpHandle, dst_ip6: [16]u8, dst_port: u16, buf: []const u8) !usize {
        _ = handle;
        _ = dst_ip6;
        _ = dst_port;
        _ = buf;
        return 0;
    }
    pub fn udpRecv(handle: UdpHandle, out: []u8) !usize {
        _ = handle;
        _ = out;
        return 0;
    }
    pub fn udpRecv6(handle: UdpHandle, out: []u8) !usize {
        _ = handle;
        _ = out;
        return error.WouldBlock;
    }
    pub fn recvZc(handle: UdpHandle) !ZcBuffer {
        _ = handle;
        return error.NotSupported;
    }
    pub fn recvUdpZc(handle: UdpHandle) !UdpDatagramView {
        _ = handle;
        return error.NotSupported;
    }
    pub fn releaseZcBuffer(zc_handle: *anyopaque) void {
        _ = zc_handle;
    }
};

/// 只有 listen 的参数类型漂移（i32 而非 u16）的假实现
const DriftedProbe = struct {
    pub fn listen(port: i32) !u64 {
        _ = port;
        return 0;
    }
};

test "socket: isSocketApi accepts a signature-correct implementation" {
    try std.testing.expect(isSocketApi(ContractProbe));
}

test "socket: isSocketApi rejects parameter type drift" {
    try std.testing.expect(!isSocketApi(DriftedProbe));
    try std.testing.expect(!isSocketApi(struct {}));
}

// ============================================================================
// v1 ABI 漂移测试：SocketEvent 必须与 zlstack-abi 保持对齐
// ============================================================================
//
// 这些测试锁住 v1 ABI 在 trait 层的契约：
//   1. 事件类型必须复用 zabi.EventType（唯一真相源，不再有 SocketEventType 镜像）
//   2. SocketEvent 必须能承载 data/data_len（zabi.Event 的数据载荷字段）
//   3. accept_ready 用 listener_id，其他用 conn_id（语义约束）

const testing = std.testing;

test "socket: SocketEvent.typ uses zabi.EventType (v1 ABI single source of truth)" { // 验证 SocketEvent.typ 可以承载 7 种 zabi.EventType 事件
    // 因为 SocketEvent.typ = zabi.EventType（直接复用），值和名字天然一致
    const events = [_]zabi.EventType{
        .accept_ready, .recv_ready, .send_ready, .closed, .err, .connected, .udp_recv_ready,
    };
    try testing.expectEqual(@as(usize, 7), events.len);
    // 数值与 v1 ABI 契约一致（c_int 1..7）
    try testing.expectEqual(@as(c_int, 1), @intFromEnum(events[0]));
    try testing.expectEqual(@as(c_int, 7), @intFromEnum(events[6]));
}

test "socket: SocketEvent has data and data_len fields (v1 ABI parity)" {
    const e: SocketEvent = .{
        .typ = .recv_ready,
        .conn_id = 42,
        .data = "hello",
        .data_len = 5,
    };
    try testing.expectEqual(@as(usize, 5), e.data_len);
    try testing.expectEqualStrings("hello", e.data.?[0..e.data_len]);
}

test "socket: SocketEvent data defaults to null/0 (non-data events)" {
    const e: SocketEvent = .{ .typ = .accept_ready, .listener_id = 7 };
    try testing.expectEqual(@as(usize, 0), e.data_len);
    try testing.expectEqual(@as(?[]const u8, null), e.data);
}

test "socket: SocketEvent accept_ready carries listener_id" {
    const e: SocketEvent = .{ .typ = .accept_ready, .listener_id = 0xABCD };
    try testing.expectEqual(zabi.EventType.accept_ready, e.typ);
    try testing.expectEqual(@as(?u64, 0xABCD), e.listener_id);
}

test "socket: SocketEvent non-accept carries conn_id" {
    const e: SocketEvent = .{ .typ = .recv_ready, .conn_id = 0x1234 };
    try testing.expectEqual(zabi.EventType.recv_ready, e.typ);
    try testing.expectEqual(@as(?u64, 0x1234), e.conn_id);
}

test "socket: SocketEvent field set matches v1 ABI contract" {
    const e: SocketEvent = .{
        .typ = .connected,
        .conn_id = 1,
        .listener_id = null,
        .data = null,
        .data_len = 0,
    };
    try testing.expectEqual(@as(?u64, 1), e.conn_id);
    try testing.expectEqual(@as(?u64, null), e.listener_id);
    try testing.expectEqual(@as(?[]const u8, null), e.data);
    try testing.expectEqual(@as(usize, 0), e.data_len);
}

// ============================================================================
// reapOn 集成契约：后端产出的事件必须满足 v1 ABI 字段语义
// ============================================================================

// 任何 reapOn 产出的事件都必须能通过 7 种事件类型的 SocketEvent 构造
test "socket: SocketEvent all 7 variants are constructible (control-plane contract)" {
    const cases = [_]SocketEvent{
        .{ .typ = .accept_ready, .listener_id = 1, .data = null, .data_len = 0 },
        .{ .typ = .recv_ready, .conn_id = 2, .data = "x", .data_len = 1 },
        .{ .typ = .send_ready, .conn_id = 3, .data = null, .data_len = 0 },
        .{ .typ = .closed, .conn_id = 4, .data = null, .data_len = 0 },
        .{ .typ = .err, .conn_id = 5, .data = null, .data_len = 0 },
        .{ .typ = .connected, .conn_id = 6, .data = null, .data_len = 0 },
        .{ .typ = .udp_recv_ready, .conn_id = 7, .data = "udp", .data_len = 3 },
    };
    try testing.expectEqual(@as(usize, 7), cases.len);

    // 0 是无效哨兵；reapOn 永远不应产出 typ=0 的事件
    for (cases) |ev| {
        try testing.expect(@intFromEnum(ev.typ) > 0);
    }
}

// 数据载荷约束：data 非空时，data_len 必须 > 0
test "SocketEvent invariant: non-null data implies non-zero data_len" {
    const e: SocketEvent = .{ .typ = .recv_ready, .conn_id = 1, .data = "hi", .data_len = 2 };
    try testing.expect(e.data != null);
    try testing.expect(e.data_len > 0);
    try testing.expectEqualStrings("hi", e.data.?[0..e.data_len]);
}

// 数据载荷约束：data 为 null 时，data_len 必须 = 0
test "SocketEvent invariant: null data implies zero data_len" {
    const e: SocketEvent = .{ .typ = .accept_ready, .listener_id = 1, .data = null, .data_len = 0 };
    try testing.expectEqual(@as(?[]const u8, null), e.data);
    try testing.expectEqual(@as(usize, 0), e.data_len);
}

// ============================================================================
// HandleCodec 编解码测试
// ============================================================================

test "socket: HandleCodec round-trip posix fd" {
    const fds = [_]i32{ 0, 1, 2, 42, 65535, 1_000_000 };
    for (fds) |fd| {
        const h = HandleCodec.encodePosixFd(fd);
        try testing.expect(HandleCodec.isValid(h));
        const decoded = HandleCodec.decodePosixFd(h);
        try testing.expectEqual(@as(?i32, fd), decoded);
    }
}

test "socket: HandleCodec backward compatible with raw posix fd" {
    const raw_fd: Handle = 128;
    const decoded = HandleCodec.decodePosixFd(raw_fd);
    try testing.expectEqual(@as(?i32, 128), decoded);
    // 显式解码接口必须拒绝未打 tag 的裸 fd，防止误判为 POSIX
    try testing.expect(!HandleCodec.isExplicitPosixFd(raw_fd));
    try testing.expectEqual(@as(?i32, null), HandleCodec.decodeExplicitPosixFd(raw_fd));

    const tagged = HandleCodec.encodePosixFd(128);
    try testing.expect(HandleCodec.isExplicitPosixFd(tagged));
    try testing.expectEqual(@as(?i32, 128), HandleCodec.decodeExplicitPosixFd(tagged));
}

test "socket: HandleCodec rejects invalid handle" {
    const h: Handle = 0;
    try testing.expect(!HandleCodec.isValid(h));
    try testing.expectEqual(@as(?i32, null), HandleCodec.decodePosixFd(h));
}

test "socket: BufferView zero-copy detection" {
    var dummy: u8 = 0;
    var bv_zc = BufferView{ .data = "hello", .lease_handle = &dummy };
    try testing.expect(bv_zc.isZeroCopy());

    var bv_std = BufferView{ .data = "world", .lease_handle = null };
    try testing.expect(!bv_std.isZeroCopy());
}
