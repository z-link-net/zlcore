# 05 · Socket API 契约（23 项）

`src/traits/socket.zig` 定义统一网络套接字接口。任何后端必须完全实现并通过
`isSocketApi(T)` 编译期断言——断言**逐项比对参数类型与返回类型**，
仅声明同名方法不足以通过。

## 1. 核心类型

```zig
pub const SocketEvent = struct {
    typ: zabi.EventType,        // 8 变体，见 07 页
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
    data: ?[]const u8 = null,
    data_len: usize = 0,
};

pub const WorkerConfig = struct { worker_id: u16, numa_node: u32, cpu_id: u32 };
pub const SendRequest  = struct { conn_id: u64, buf: []const u8 };

pub const UdpHandle = u64;      // posix 与 zlstack 均为 u64，0 为无效哨兵

pub const BufferView = struct {  // 零拷贝缓冲视图
    data: []const u8,
    handle: ?*anyopaque,
    lease_handle: ?*anyopaque,
    // isZeroCopy() / release()
};
pub const ZcBuffer = BufferView; // 兼容别名

pub const UdpDatagramView = struct { // P1 结构化 UDP 零拷贝数据报视图
    data: []const u8,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    lease_handle: ?*anyopaque = null,
    gso_size: u16 = 0,               // GSO 分段大小，0 = 未启用
};

pub const PeerAddr = struct {        // WAF L3/L4 身份透传（契约外可选能力）
    ip4: u32 = 0,        // 网络序 IPv4（一期仅 IPv4）
    port: u16 = 0,       // 网络序端口
    family: u16 = 0,     // 地址族：2 = AF_INET
    generation: u64 = 0, // 连接代际（防 conn_id 复用 ABA）；一期后端恒 0
};
```

> `UdpRecv` 由各后端自定义字段（posix 与 zlstack 定义同构：
> `{ n: usize, conn_id: UdpHandle, remote_ip: u32, remote_port: u16 }`），
> 契约仅要求 `udpRecv` 可失败且参数为 `(UdpHandle, []u8)`。

## 2. 23 项契约方法速查（与 src/traits/socket.zig 一一对应）

| 分类 | 方法 | 签名 | 说明 |
|------|------|------|------|
| **运行时与 Worker 生命周期** | `initRuntime` | `() void` 或 `() !void` | POSIX 恒成功为 `void`；zlstack 需连接 daemon 为 `!void`，两形态均合法 |
| | `registerWorker` | `(config: WorkerConfig) !u32` | 注册 Worker，返回队列 ID |
| | `unregisterWorker` | `(queue_id: u32) void` | 注销 Worker 并释放资源 |
| | `getWorkersCount` | `(allocator) usize` | 获取配置 Worker 数量 |
| | `getQueueCount` | `(allocator) usize` | 获取总队列/分片数量 |
| **TCP 基础** | `listen` | `(port: u16) !u64` | 监听端口，返回 listener_id |
| | `accept` | `(listener_id: u64) !u64` | 接受连接，返回 conn_id |
| | `connect` | `(host: []const u8, port: u16) !u64` | 非阻塞发起连接（IPv4/IPv6） |
| | `send` | `(conn_id: u64, buf: []const u8) !usize` | 发送，返回已写字节数（部分写语义见 [04](04-design-principles.md) §7） |
| | `recv` | `(conn_id: u64, out: []u8) !usize` | 接收，返回已读字节数 |
| | `close` | `(conn_id: u64) !void` | 关闭连接并清状态 |
| **批量与事件驱动** | `sendBatchMulti` | `(reqs: []const SendRequest) !usize` | 批量矢量发送（按成功条数返回） |
| | `waitOn` | `(worker_id: u16, timeout_ms: i32) !usize` | 驱动等待事件到达 |
| | `driveOnce` | `() !usize` | 轻量驱动周期（跳过 poll 挂起） |
| | `driveAndPublish` | `() !usize` | 驱动并发布就绪事件 |
| | `reapOn` | `(worker_id: u16) ?SocketEvent` | 收割单个已就绪事件 |
| **UDP 数据面** | `udpOpen` | `(local_port: u16) !UdpHandle` | 绑定并打开 UDP 端口 |
| | `udpClose` | `(handle: UdpHandle) !void` | 关闭 UDP 句柄 |
| | `udpSendTo` | `(handle, dst_ip: u32, dst_port: u16, buf) !usize` | 发送 UDP 数据报 |
| | `udpRecv` | `(handle, out: []u8) !UdpRecv` | 拷贝接收 UDP 数据报 |
| **零拷贝租约** | `recvZc` | `(handle: UdpHandle) !ZcBuffer` | UDP 零拷贝接收 |
| | `recvUdpZc` | `(handle: UdpHandle) !UdpDatagramView` | 结构化零拷贝接收（含对端元数据/GSO） |
| | `releaseZcBuffer` | `(zc_handle: *anyopaque) void` | 归还租约槽位至底层物理池 |

## 3. 句柄编解码（HandleCodec）

`traits/socket.zig` 的 `HandleCodec` 当前**只承担 POSIX fd 的统一编码**
（64 位 `Handle` 高 8 位打 `HandleKind` tag，低 56 位存载荷，`KIND_SHIFT = 56`）：

```zig
pub const HandleKind = enum(u8) { invalid = 0, posix_fd = 1, zlstack_conn = 2 };

HandleCodec.encodePosixFd(fd: i32) Handle;   // tag=posix_fd 移位拼装载荷
HandleCodec.decodePosixFd(h: Handle) ?i32;   // 兼容未打 tag 的裸 fd（0 < h <= maxInt(i32)）
HandleCodec.isValid(h: Handle) bool;         // h != 0 即有效
```

> zlstack 后端 `conn_id`/`listener_id` 的分片编码由 zlstack-abi 的
> `zabi.Handle`（`SHARD_SHIFT` 等）负责，**不在** zlcore `HandleCodec` 中实现。

## 4. 契约之外的后端能力方法

双后端均有提供，但不纳入 `isSocketApi` 最小契约；跨后端调用方必须用
`comptime @hasDecl(Net, "...")` 守卫：

| 方法 | 签名 | 后端可用性 |
|------|------|-----------|
| `getStateById` | `(conn_id: u64) ConnState` | 双后端；查询连接状态（原子快照） |
| `reapOnBatch` | `(worker_id: u16, out: []SocketEvent) usize` | zlstack；批量收割 |
| `recvZcTcp` | `(conn_id: u64) !ZcBuffer` | zlstack；TCP 零拷贝借出 |
| `peerAddr` | `(conn_id: u64) ?PeerAddr` | posix 返回真实 IPv4/IPv6；zlstack 在 daemon peer passthrough v2 下返回 IPv4/IPv6（含 generation），旧 daemon 返回 null |
| `listenOnAllShards` / `acceptOn` / `acceptBatch` | — | 多分片监听与定向/批量 accept |
| `sendLent` / `setZeroCopyTx` / `enableZeroCopyTx` | — | 直接 UMEM 借出零拷贝 TX（zlstack） |

## 5. 零拷贝生命周期契约

- `ZcBuffer.data` 只在**下一次同线程 `recvZc`/`recvUdpZc` 之前**有效
  （posix 复用 threadlocal 接收缓冲；zlstack 由 SHM 借出 chunk 承载）。
- 跨调用或跨线程保留数据必须显式拷贝。
- `releaseZcBuffer` 对 posix 后端是空操作；对 zlstack 必须调用，否则泄漏借出槽位。
- `UdpDatagramView.release()` 同理（经 `view.release()` 归还 `lease_handle`）。

## 6. 调用模式示例

事件驱动主循环（后端无关）：

```zig
while (running) {
    _ = try Socket.waitOn(worker_id, 100);       // 或 driveOnce()/driveAndPublish() 非阻塞推进
    while (Socket.reapOn(worker_id)) |ev| {
        switch (ev.typ) {
            .accept_ready => { const c = try Socket.accept(ev.listener_id.?); /* ... */ },
            .recv_ready   => { const n = try Socket.recv(ev.conn_id.?, &buf); /* ... */ },
            .send_ready   => { /* 写侧唤醒：续发 pending 数据 */ },
            .connected    => { /* connect 完成通知 */ },
            .closed       => try Socket.close(ev.conn_id.?),
            .reset        => { /* zabi.EventType.reset：连接复位处理 */ },
            .udp_recv_ready, .err => {},
        }
    }
}
```

批量发送（注意先按容量切片）：

```zig
const max = Socket.maxSendPayload(); // zlstack: SHM 单 buffer（默认 2048B）
// 每条 SendRequest.buf 长度 ≤ max，否则 sendBatchMulti 返回 error.MessageTooBig
_ = try Socket.sendBatchMulti(reqs);
```

---
> 编写依据：`src/traits/socket.zig`、`src/impl/posix/socket.zig`、`src/backends/zlstack/socket.zig`、
> `src/backends/zlstack/transfer.zig` 源码核查 · 更新时间：2026-10-30
