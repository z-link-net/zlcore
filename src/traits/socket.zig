// Socket 抽象接口 - 定义 Socket 事件类型、事件结构、Worker 配置和发送请求等数据类型
const std = @import("std");

/// Socket 事件类型枚举
pub const SocketEventType = enum(u8) {
    accept_ready, // 有新的连接可以接受
    connected, // 连接已建立
    recv_ready, // 有数据可读
    send_ready, // 可以发送数据
    closed, // 连接已关闭
    err, // 发生错误
};

/// Socket 事件数据结构
pub const SocketEvent = struct {
    typ: SocketEventType, // 事件类型
    conn_id: ?u64 = null, // 连接 ID
    listener_id: ?u64 = null, // 监听器 ID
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

/// 编译时检查类型 T 是否符合 Socket API 接口
pub fn isSocketApi(comptime T: type) bool {
    return @hasDecl(T, "registerWorker") and
        @hasDecl(T, "unregisterWorker") and
        @hasDecl(T, "listen") and
        @hasDecl(T, "accept") and
        @hasDecl(T, "connect") and
        @hasDecl(T, "send") and
        @hasDecl(T, "recv") and
        @hasDecl(T, "close") and
        @hasDecl(T, "waitOn") and
        @hasDecl(T, "driveOnce") and
        @hasDecl(T, "driveAndPublish") and
        @hasDecl(T, "reapOn") and
        @hasDecl(T, "sendBatchMulti");
}
