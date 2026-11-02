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
- **有界 futex 等待**：`waitForWorkerCount` 每次 `FUTEX_WAIT` 带 100ms 超时、
  整体 10s 预算——worker 注册失败时计数永不到达 n，避免调用线程永久休眠。
- **句柄编解码（HandleCodec）**：POSIX 后端的 `conn_id`/`listener_id` 即 `HandleCodec.encodePosixFd(fd)`——64 位句柄高 8 位打 `posix_fd` tag、低 56 位存 fd，兼容裸 fd；分片寻址不由句柄编码承担（见 `getConnWorker` 的取模路由）。
- **Zig 0.16 原生地址模型**：基于 `PosixAddress`（`sockaddr.in` / `sockaddr.in6`）与零分配 `parseIpv4Opt`/`parseIpv6Opt`。
- **23 项 Socket 契约全对齐**：通过 `isSocketApi` 编译期断言；另提供契约外能力方法 `recvZcTcp`（仅 zlstack）、`reapOnBatch`、`getStateById`、`getWorkersCount`、`getQueueCount`、`peerAddr`（返回真实 IPv4）以及完整 UDP 句柄操作（`udpOpen`、`udpClose`、`udpSendTo`、`udpRecv`）。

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

Unix Domain Socket (SOCK_SEQPACKET) 序包协议，用于控制面通信，并可通过
`SCM_RIGHTS` 随响应传递 eventfd 等内核句柄（单条记录最多
`2 * ACCEPT_BATCH_MAX` 个 fd）。UDS 路径由 `ZLSTACK_IPC_PATH` 环境变量覆盖，
默认沿用历史约定 `/var/run/zlstack.sock`（空串视为未设置，回退默认路径）。

命令类型由 zlstack-abi 的 `zabi.ipc.IpcMsgType`（v1 ABI 契约，只 append 不修改）定义：

| msg_type | 命令 | 说明 |
|----------|------|------|
| 1 | `register_app` | 注册应用进程（携带 pid、worker_count） |
| 2 | `bind_port` | 绑定监听端口 |
| 3 | `connect_req` | 发起出站连接 |
| 4 | `accept_conn` | 接受连接 |
| 5 | `close_conn` | 关闭连接 |
| 7 | `register_async` | `register_app` 后再次 connect，建立纯 async_event 通道 |
| 8 | `bind_port_all` | 广播到所有 processing shards 的端口绑定 |
| 9 | `register_worker` | 注册 worker 并分配 AF_XDP 队列 |
| 10 | `bind_udp_port` | 绑定 UDP 端口 |
| 11 | `handoff_takeover` | 零停机连接迁移与热接管 |
| 12 | `accept_conn_batch` | 批量 accept：一次 IPC 往返接受多个连接 |
| 13 | `close_conn_batch` | 批量 close：单条 IPC 携带至多 `CLOSE_BATCH_MAX` 个连接，根除 FIN 洪峰下的 UDS 拥塞 |
| 14 | `share_umem` | daemon 共享 UMEM memfd 给 app（直接 UMEM 借出零拷贝 TX） |
| 15 | `set_tls_crypto` | 下发对称密钥，开启网卡硬件 Inline TLS 卸载 |

zlcore 侧实现分层：[`ipc.zig`](../../src/backends/zlstack/ipc.zig)（IpcRecord 序列化/
收发原语，进程内最多 `MAX_IPC_CONNECTIONS = 4` 条连接）与
[`ipc_client.zig`](../../src/backends/zlstack/ipc_client.zig)（命令封装与响应路由）；
连接建立、DNS 解析、`mapIpcError` 在 [`ipc_client_conn.zig`](../../src/backends/zlstack/ipc_client_conn.zig)。

**在途命令槽位**：进程内同一时刻只允许一条同步 IPC 在途。槽位用
`std.atomic.Value(usize)` + `cmpxchgStrong` 占用（0 表示空闲），响应通过
`has_response` 的 release/acquire 标志发布，取走响应同时复位标志。旧实现用
`?*PendingCommand` 普通全局变量做“判空 → 赋值”，多 Worker 可同时通过判空后
互相覆盖，响应被路由到错误栈帧；现在后到者直接得到 `NotConnected`（fail-closed）。

**关闭请求兜底**：本地 close 队列 OOM 时退化为单条 UDS `close_conn`；两者都失败
才计入 `ipc_close_lost`，保证计数与队列长度不变式一致。

### 3.4 数据面（共享内存 Ring）

[`shm.zig`](../../src/backends/zlstack/shm.zig) 直接复用 zlstack-abi 的共享布局类型
（`ShmPoolHeader` 等，仅靠 size 相等不能证明字段偏移一致，必须有 layout 测试），
映射出 rx_ring / tx_ring / accept_ring / close_ring / udp_rx_ring 与每 worker 的
`rx_sub_rings` 环形区：

- **RX ring**：SPMC（单生产者多消费者），从 zlstack 到应用
- **TX ring**：MPSC（多生产者单消费者），从应用到 zlstack
- **大页内存**：使用 HugePage 减少 TLB 缺失
- **need_wakeup 唤醒优化**：app worker 入睡前 `markAppSleeping()` 累加
  `app_sleeping_count`，daemon 投递前读该计数：为 0 表示全部 worker 忙轮询，
  可跳过 `write(eventfd)`（零内核调用）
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

## 4. zlstack 后端模块地图

[`socket.zig`](../../src/backends/zlstack/socket.zig) 是门面（re-export + 契约断言），
内部按职责分层（均位于 `src/backends/zlstack/`）：

| 模块 | 职责 |
|------|------|
| `socket.zig` | 门面：聚合各子模块导出，comptime 强校验 `isSocketApi` |
| `runtime.zig` | 连接状态机：`.failed`（首次握手失败，daemon 未就绪等，允许重试）与 `.session_lost`（曾 ready 后 daemon 断开；本地 id 已被级联清理，盲重连会产生半失效会话，恢复语义 = 进程重启，`initRuntime` 对此状态直接失败） |
| `ipc.zig` / `ipc_client.zig` / `ipc_client_conn.zig` | UDS 控制面：记录序列化、命令封装、连接/解析/错误映射 |
| `shm.zig` | SHM 池映射与环形区访问、need_wakeup 状态、worker 线程绑定 |
| `transfer.zig` | 数据面收发：`send`/`recv`/`recvZcTcp`/`sendBatchMulti`/UMEM 借出零拷贝 TX |
| `poll.zig` | 事件驱动：`waitOn`/`driveOnce`/`driveAndPublish(On)`/`reapOn(Batch)` |
| `event_queue.zig` | 本地事件入队与 worker 唤醒（含 RX OOM/回退计数器） |
| `pending_rx.zig` | 待处理接收描述符队列：8 分片锁（fmix64 混合 conn_id 低位）降低跨 worker 锁竞争 |
| `close_queue.zig` | 延迟/批量 close 队列，OOM 时回退单条 UDS |
| `conn.zig` | 连接表与归属路由（`ConnState` 8 态、`setConnWorker`/`getConnWorker`） |
| `worker_epoll.zig` | 每 worker epoll 实例管理 |
| `control_ring.zig` | 基于共享内存的跨进程 SPSC 生命周期控制环（accept/close 批量推入） |
| `udp.zig` | UDP 数据报收发与零拷贝（含 `recvUdpBatchZc`、池耗尽限流日志） |
| `stats.zig` | 阶段化埋点（`StageStats`/`SocketStageSnapshot`/`ipcDiagStats`） |
| `ffi.zig` | daemon 侧提供的 `extern` 符号声明（`zlstack_reap_on`、`zlstack_drive_once` 等）：仅声明，实现由链接的 zlstack 库提供 |

> `direct_socket.zig`（direct in-process 适配层）已废弃：accept 恒 `WouldBlock`、
UDP 全 stub，仅 `-Denable_deprecated_direct=true` 时编入。

## 5. Kernel 实现（已废弃，默认不编译）

### 5.1 KernelEventLoop

直接 epoll 系统调用封装：

- `init(cpu_id)`：创建 epoll FD
- `wait(timeout_ms)`：epoll_wait，128 事件缓冲区
- `reap()`：从就绪列表收割事件
- `post(event)`：提交事件到事件队列

### 5.2 KernelBufferPool

基于分配器的简单缓冲区池：

- `acquire()`：`allocator.alloc(u8, buffer_size)`
- `release(buf)`：`allocator.free(buf)`
- 无预分配，按需分配

## 6. Default 实现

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