// Socket 抽象接口 - 定义 Socket 事件结构、Worker 配置和发送请求等数据类型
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

/// P1: 结构化 UDP 数据报零拷贝视图（携带源/目的元数据与租约）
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

/// 编译时检查类型 T 是否符合 Socket API 接口契约
pub fn isSocketApi(comptime T: type) bool {
    return @hasDecl(T, "initRuntime") and
        @hasDecl(T, "registerWorker") and
        @hasDecl(T, "unregisterWorker") and
        @hasDecl(T, "getWorkersCount") and
        @hasDecl(T, "getQueueCount") and
        @hasDecl(T, "listen") and
        @hasDecl(T, "accept") and
        @hasDecl(T, "connect") and
        @hasDecl(T, "send") and
        @hasDecl(T, "recv") and
        @hasDecl(T, "close") and
        @hasDecl(T, "sendBatchMulti") and
        @hasDecl(T, "waitOn") and
        @hasDecl(T, "driveOnce") and
        @hasDecl(T, "driveAndPublish") and
        @hasDecl(T, "reapOn") and
        @hasDecl(T, "udpOpen") and
        @hasDecl(T, "udpClose") and
        @hasDecl(T, "udpSendTo") and
        @hasDecl(T, "udpRecv") and
        @hasDecl(T, "recvZc") and
        @hasDecl(T, "recvUdpZc") and
        @hasDecl(T, "releaseZcBuffer");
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

test "SocketEvent.typ uses zabi.EventType (v1 ABI single source of truth)" {
    // 验证 SocketEvent.typ 可以承载 7 种 zabi.EventType 事件
    // 因为 SocketEvent.typ = zabi.EventType（直接复用），值和名字天然一致
    const events = [_]zabi.EventType{
        .accept_ready, .recv_ready, .send_ready, .closed, .err, .connected, .udp_recv_ready,
    };
    try testing.expectEqual(@as(usize, 7), events.len);
    // 数值与 v1 ABI 契约一致（c_int 1..7）
    try testing.expectEqual(@as(c_int, 1), @intFromEnum(events[0]));
    try testing.expectEqual(@as(c_int, 7), @intFromEnum(events[6]));
}

test "SocketEvent has data and data_len fields (v1 ABI parity)" {
    const e: SocketEvent = .{
        .typ = .recv_ready,
        .conn_id = 42,
        .data = "hello",
        .data_len = 5,
    };
    try testing.expectEqual(@as(usize, 5), e.data_len);
    try testing.expectEqualStrings("hello", e.data.?[0..e.data_len]);
}

test "SocketEvent data defaults to null/0 (non-data events)" {
    const e: SocketEvent = .{ .typ = .accept_ready, .listener_id = 7 };
    try testing.expectEqual(@as(usize, 0), e.data_len);
    try testing.expectEqual(@as(?[]const u8, null), e.data);
}

test "SocketEvent accept_ready carries listener_id" {
    const e: SocketEvent = .{ .typ = .accept_ready, .listener_id = 0xABCD };
    try testing.expectEqual(zabi.EventType.accept_ready, e.typ);
    try testing.expectEqual(@as(?u64, 0xABCD), e.listener_id);
}

test "SocketEvent non-accept carries conn_id" {
    const e: SocketEvent = .{ .typ = .recv_ready, .conn_id = 0x1234 };
    try testing.expectEqual(zabi.EventType.recv_ready, e.typ);
    try testing.expectEqual(@as(?u64, 0x1234), e.conn_id);
}

test "SocketEvent field set matches v1 ABI contract" {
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
test "SocketEvent all 7 variants are constructible (control-plane contract)" {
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

test "HandleCodec round-trip posix fd" {
    const fds = [_]i32{ 0, 1, 2, 42, 65535, 1_000_000 };
    for (fds) |fd| {
        const h = HandleCodec.encodePosixFd(fd);
        try testing.expect(HandleCodec.isValid(h));
        const decoded = HandleCodec.decodePosixFd(h);
        try testing.expectEqual(@as(?i32, fd), decoded);
    }
}

test "HandleCodec backward compatible with raw posix fd" {
    const raw_fd: Handle = 128;
    const decoded = HandleCodec.decodePosixFd(raw_fd);
    try testing.expectEqual(@as(?i32, 128), decoded);
}

test "HandleCodec rejects invalid handle" {
    const h: Handle = 0;
    try testing.expect(!HandleCodec.isValid(h));
    try testing.expectEqual(@as(?i32, null), HandleCodec.decodePosixFd(h));
}

test "BufferView zero-copy detection" {
    var dummy: u8 = 0;
    var bv_zc = BufferView{ .data = "hello", .lease_handle = &dummy };
    try testing.expect(bv_zc.isZeroCopy());

    var bv_std = BufferView{ .data = "world", .lease_handle = null };
    try testing.expect(!bv_std.isZeroCopy());
}

