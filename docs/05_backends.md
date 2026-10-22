# zlcore 后端实现参考

> 文档状态：CURRENT (2026-10)  
> 适用分支：main  
> 验证门禁：`./scripts/ci_gate.sh`（POSIX + zlstack 双后端 100/100 测试通过）

## 1. 后端选择

zlcore 通过 `-Dbackend` 构建选项选择网络后端，编译期决定：

```zig
// build.zig
const backend = b.option(enum { posix, zlstack }, "backend", "Network backend type") orelse .posix;

// src/lib.zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

无论是 POSIX 还是 zlstack 后端，均在编译期通过 `traits.socket.isSocketApi(T)` 强校验，提供一致的 23 个套接字/事件接口。

## 2. POSIX Socket 后端

### 2.1 概述

基于原生 Linux 系统调用（epoll + non-blocking socket + futex）的高性能内核网络后端，无 libc 依赖，适配 Zig 0.16。

### 2.2 核心特性与架构

- **线程本地 epoll FD**：每个 Worker 拥有独立的 epoll 实例与 SPSC 待办就绪队列。
- **全局监听器注册表**：监听器跨 Worker 共享，支持 `SO_REUSEPORT` 多队列均衡。
- **无锁事件判定**：`epoll_event.data` 最高位标记 listener、低 32 位存 fd；`reapOn` 不再持注册表锁扫描。
- **原子连接状态**：`Connection.state` 统一走 `getState()`/`setState()`（`@atomicLoad`/`@atomicStore`），跨线程查询无数据竞争。
- **句柄编解码（HandleCodec）**：64 位 `conn_id` 编码了 `shard_id`、底层 `fd` 与代数 `generation`，支持直接寻址并防护 ABA 句柄重用。
- **Zig 0.16 原生地址模型**：基于 `PosixAddress`（`sockaddr.in` / `sockaddr.in6`）与零分配 `parseIpv4Opt`/`parseIpv6Opt`。
- **23 项 Socket 接口全对齐**：完全支持 `recvZcTcp`、`releaseZcBuffer`、`reapOnBatch`、`getStateById`、`getWorkersCount`、`getQueueCount` 以及完整 UDP 句柄操作（`udpOpen`, `udpClose`, `udpSendTo`, `udpRecv`）。

### 2.3 事件类型映射

| epoll 事件 | SocketEvent 类型 | 说明 |
|------------|------------------|------|
| `EPOLLIN`（监听套接字） | `accept_ready` | 新连接就绪 |
| `EPOLLOUT` | `send_ready` | 发送缓冲区可写 |
| `EPOLLIN`（连接套接字） | `recv_ready` | 接收缓冲区有数据 |
| `EPOLLRDHUP` / `EPOLLHUP` | `closed` | 对端关闭连接 |
| `EPOLLERR` | `err` | 套接字发生异常 |

## 3. zlstack 后端

### 3.1 概述

通过 UDS + 共享内存与 zlstack 守护进程通信，实现用户态网络栈接入。

### 3.2 通信架构

```
zlcore (应用进程)                    zlstack (守护进程)
     │                                    │
     │──── UDS (SOCK_SEQPACKET) ────────→│ 控制面：注册、监听、连接
     │                                    │
     │←─── 共享内存 (HugePage) ──────────│ 数据面：RX/TX ring
     │                                    │
     │←─── eventfd ──────────────────────│ 通知：新数据到达
     │                                    │
```

### 3.3 控制面（UDS IPC）

Unix Domain Socket (SOCK_SEQPACKET) 序包协议，用于控制面通信：

| IPC 操作 | 说明 |
|----------|------|
| `zlstack_ipc_register_app(pid, worker_count)` | 注册应用进程 |
| `zlstack_ipc_bind_port(port)` | 绑定端口 |
| `zlstack_ipc_bind_port_all(port)` | 在所有分片上绑定端口 |
| `zlstack_ipc_accept_conn(listener_id)` | 接受连接 |
| `zlstack_ipc_connect_req(remote_ip, remote_port)` | 发起连接 |
| `zlstack_ipc_close_conn(conn_id)` | 关闭连接 |

**在途命令槽位**：进程内同一时刻只允许一条同步 IPC 在途。槽位用
`std.atomic.Value(usize)` + `cmpxchgStrong` 占用（0 表示空闲），响应通过
`has_response` 的 release/acquire 标志发布，取走响应同时复位标志。旧实现用
`?*PendingCommand` 普通全局变量做“判空 → 赋值”，多 Worker 可同时通过判空后
互相覆盖，响应被路由到错误栈帧；现在后到者直接得到 `NotConnected`（fail-closed）。

**关闭请求兜底**：本地 close 队列 OOM 时退化为单条 UDS `close_conn`；两者都失败
才计入 `ipc_close_lost`，保证计数与队列长度不变式一致。

### 3.4 数据面（共享内存 Ring）

- **RX ring**：SPMC（单生产者多消费者），从 zlstack 到应用
- **TX ring**：MPSC（多生产者单消费者），从应用到 zlstack
- **大页内存**：使用 HugePage 减少 TLB 缺失
- **单条 send 部分写**：遵循 POSIX 契约返回"已写字节数"；消息超过 SHM 单 buffer
  （默认 2048B）时只写前缀并累加 `tx_partial_writes`，调用方（pipeline/tls_engine/
  decouple_adapter）按 `sent += n` 续发，禁止把未写部分当成已发送。
- **批量发送 fail-closed**：`sendBatchMulti` 按"成功条数"返回，无法表达部分写；
  超过 buffer 的请求返回 `error.MessageTooBig` 并累加 `tx_truncated`。调用方需用
  `maxSendPayload()` 切片，保证每条请求不超过后端单次容量。
- **零拷贝借出安全**：`lendGetSlice` 先校验 `chunk_size > headroom`，避免无符号下溢
  产生超大切片；容量不足时回退 SHM 拷贝路径。

### 3.5 零拷贝接收

```zig
pub fn recvZcTcp(conn_id: u64) !ZcBuffer;
pub fn releaseZcBuffer(handle: *anyopaque) void;

pub const ZcBuffer = struct {
    data: []const u8,        // 数据引用
    handle: *anyopaque,      // 缓冲区句柄
};
```

**生命周期契约**：`ZcBuffer.data` 只在“下一次同线程 `recvZc`/`recvUdpZc` 之前”有效
（POSIX 后端复用 threadlocal 接收缓冲，zlstack 后端由 SHM 借出 chunk 承载）；
跨调用或跨线程保留数据必须显式拷贝。`releaseZcBuffer` 对 POSIX 后端是空操作。

### 3.6 特有功能

| 功能 | 方法 | 说明 |
|------|------|------|
| 零拷贝接收 | `recvZcTcp` / `recvZc` | 直接映射内核缓冲区 |
| 批量收割 | `reapOnBatch` | 一次 Mutex 操作收割所有事件 |
| 连接状态查询 | `getStateById` | 查询连接当前状态（原子快照） |
| Worker 数量 | `getWorkersCount` | 从配置读取 Worker 数 |
| 队列数量 | `getQueueCount` | 从配置读取队列数 |
| UDP 操作 | `udpOpen` / `udpSendTo` / `udpRecv` | UDP 套接字操作 |

## 4. Kernel 实现

### 4.1 KernelEventLoop

直接 epoll 系统调用封装：

- `init(cpu_id)`：创建 epoll FD
- `wait(timeout_ms)`：epoll_wait，128 事件缓冲区
- `reap()`：从就绪列表收割事件
- `post(event)`：提交事件到事件队列

### 4.2 KernelBufferPool

基于分配器的简单缓冲区池：

- `acquire()`：`allocator.alloc(u8, buffer_size)`
- `release(buf)`：`allocator.free(buf)`
- 无预分配，按需分配

## 5. Default 实现

用于测试和原型开发的 mock/dummy 实现：

| 实现 | 行为 |
|------|------|
| DefaultEventLoop | `wait` 时 sleep，`reap` 返回 null，`post` 为 no-op |
| DefaultBufferPool | mmap 大页内存池，CAS 原子 acquire/release |
| DefaultConfig | 内存 StringHashMap，支持 watch 观察者 |
| DefaultLogger | 级别过滤，输出到 stderr |
| DefaultResourceLimit | 阈值检查，始终返回 true |
| DefaultTaskPool | 无锁 MPSC 有界环形队列 |
| DefaultMetrics | 原子 Counter/Gauge，Histogram 为 no-op |
| DefaultCrypto | 基于 Zig stdlib 的加密实现 |
| DefaultRuntime | 默认运行时实现，支持 `buildDefault()` 构建器收敛与生命周期管理 |