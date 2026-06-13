// zlstack_socket.zig
// 基于用户态协议栈 zlstack 的 Socket API 实现
const std = @import("std");
const socket = @import("../traits/socket.zig");
const SocketEvent = socket.SocketEvent;
const SocketEventType = socket.SocketEventType;
const WorkerConfig = socket.WorkerConfig;
const SendRequest = socket.SendRequest;
const zlstack = @import("zlstack");

pub const ZcBuffer = zlstack.abi.zig_api.ZcBuffer;
pub const ConnState = zlstack.abi.zig_api.ConnState;
pub const StageStats = zlstack.observability.stats.StageStats;
pub const SHARD_SHIFT = zlstack.types.SHARD_SHIFT;

pub fn getWorkersCount(allocator: std.mem.Allocator) usize {
    const cfg = zlstack.config.load(allocator);
    return cfg.workers;
}

/// 初始化运行时
pub fn initRuntime() void {
    _ = zlstack.runtime.init.getOrInit();
}

/// 获取全局性能统计指标
pub fn globalStageStats() *zlstack.observability.stats.StageStats {
    return zlstack.observability.stats.globalStageStats();
}

/// 导出观测快照生成接口
pub fn writeSnapshot(path: []const u8) !void {
    try zlstack.observability.debug_export.writeSnapshot(path);
}

/// 注册 Worker 线程，分配并绑定底层的网卡队列
pub fn registerWorker(config: WorkerConfig) !u32 {
    return try zlstack.abi.zig_api.registerWorker(.{
        .worker_id = config.worker_id,
        .numa_node = config.numa_node,
        .cpu_id = config.cpu_id,
    });
}

/// 注销 Worker，释放底层队列
pub fn unregisterWorker(queue_id: u32) void {
    zlstack.abi.zig_api.unregisterWorker(queue_id);
}

/// 监听本地端口
pub fn listen(port: u16) !u64 {
    return try zlstack.abi.zig_api.listen(port);
}

/// 在所有 Shards 上广播式监听同一端口
pub fn listenOnAllShards(port: u16) !void {
    try zlstack.abi.zig_api.listenOnAllShards(port);
}

/// 接受新的连接
pub fn accept(listener_id: u64) !u64 {
    return try zlstack.abi.zig_api.accept(listener_id);
}

/// 发起非阻塞连接
pub fn connect(host: []const u8, port: u16) !u64 {
    const ip = try zlstack.abi.zig_api.resolveHost(host);
    return try zlstack.abi.zig_api.connect(ip, port);
}

/// 发送数据包
pub fn send(conn_id: u64, buf: []const u8) !usize {
    return try zlstack.abi.zig_api.send(conn_id, buf);
}

/// 接收数据包
pub fn recv(conn_id: u64, out: []u8) !usize {
    return try zlstack.abi.zig_api.recv(conn_id, out);
}

/// 零拷贝接收数据
pub fn recvZc(conn_id: u64) !ZcBuffer {
    return try zlstack.abi.zig_api.recvZc(conn_id);
}

/// 释放零拷贝缓冲区
pub fn releaseZcBuffer(handle: *anyopaque) void {
    zlstack.abi.zig_api.releaseZcBuffer(handle);
}

/// 关闭连接或监听器
pub fn close(conn_id: u64) !void {
    try zlstack.abi.zig_api.close(conn_id);
}

/// 获取连接状态
pub fn getStateById(conn_id: u64) ConnState {
    return zlstack.abi.zig_api.getStateById(conn_id);
}

/// 等待事件就绪
pub fn waitOn(worker_id: u16, timeout_ms: i32) !usize {
    return try zlstack.abi.zig_api.waitOn(worker_id, timeout_ms);
}

/// 驱动单次循环
pub fn driveOnce() !usize {
    return try zlstack.abi.zig_api.driveOnce();
}

/// 驱动单次循环并发布事件
pub fn driveAndPublish() !usize {
    return try zlstack.abi.zig_api.driveAndPublish();
}

/// 在指定 Worker 上驱动单次循环并发布事件
pub fn driveAndPublishOn(worker_id: u16) !usize {
    return try zlstack.abi.zig_api.driveAndPublishOn(worker_id);
}

/// 取出一个就绪事件并进行类型转换
pub fn reapOn(worker_id: u16) ?SocketEvent {
    if (zlstack.abi.zig_api.reapOn(worker_id)) |ev| {
        const typ: SocketEventType = switch (ev.typ) {
            .accept_ready => .accept_ready,
            .connected => .connected,
            .recv_ready => .recv_ready,
            .send_ready => .send_ready,
            .closed => .closed,
            .err => .err,
        };
        return SocketEvent{
            .typ = typ,
            .conn_id = ev.conn_id,
            .listener_id = ev.listener_id,
        };
    }
    return null;
}

/// 批量并发发送多个请求
pub fn sendBatchMulti(reqs: []const SendRequest) !usize {
    var cast_reqs: [256]zlstack.abi.zig_api.SendRequest = undefined;
    const count = @min(reqs.len, cast_reqs.len);
    for (reqs[0..count], 0..) |req, i| {
        cast_reqs[i] = .{
            .conn_id = req.conn_id,
            .buf = req.buf,
        };
    }
    return try zlstack.abi.zig_api.sendBatchMulti(cast_reqs[0..count]);
}
