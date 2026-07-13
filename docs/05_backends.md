# zlcore 后端实现参考

> 文档状态：stable  
> 适用分支：main  
> 最近更新时间：2026-07-13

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

## 2. POSIX Socket 后端

### 2.1 概述

基于 epoll 的非阻塞 TCP socket 实现，直接使用 Linux 系统调用（无 libc 依赖）。

### 2.2 架构

- **线程本地 epoll FD**：每个 Worker 拥有独立的 epoll 实例
- **全局监听器注册表**：监听器跨 Worker 共享，支持 `SO_REUSEPORT`
- **futex 同步**：Worker 间通过 futex 进行轻量级同步

### 2.3 核心方法

| 方法 | 说明 |
|------|------|
| `registerWorker(config)` | 创建 epoll FD，注册 Worker |
| `unregisterWorker(queue_id)` | 关闭 epoll FD |
| `waitForWorkerCount(n)` | 等待指定数量的 Worker 就绪 |
| `listen(port)` | 创建 TCP socket，bind + listen |
| `listenOnAllShards(port)` | 在所有 Worker 上监听（SO_REUSEPORT） |
| `accept(listener_id)` | accept4 非阻塞接受连接 |
| `connect(host, port)` | 非阻塞 connect |
| `send(conn_id, buf)` | 非阻塞 send |
| `recv(conn_id, out)` | 非阻塞 recv |
| `close(conn_id)` | 关闭连接 |
| `waitOn(worker_id, timeout_ms)` | epoll_wait |
| `reapOn(worker_id)` | 从事件队列收割事件 |
| `sendBatchMulti(reqs)` | 批量发送 |

### 2.4 事件类型映射

| epoll 事件 | SocketEvent 类型 |
|------------|------------------|
| `EPOLLIN` + accept 请求 | `accept_ready` |
| `EPOLLOUT` | `send_ready` |
| `EPOLLIN` | `recv_ready` |
| `EPOLLRDHUP` / `EPOLLHUP` | `closed` |
| `EPOLLERR` | `err` |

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

### 3.4 数据面（共享内存 Ring）

- **RX ring**：SPMC（单生产者多消费者），从 zlstack 到应用
- **TX ring**：MPSC（多生产者单消费者），从应用到 zlstack
- **大页内存**：使用 HugePage 减少 TLB 缺失

### 3.5 零拷贝接收

```zig
pub fn recvZcTcp(conn_id: u64) !ZcBuffer;
pub fn releaseZcBuffer(handle: *anyopaque) void;

pub const ZcBuffer = struct {
    data: []const u8,        // 数据引用
    handle: *anyopaque,      // 缓冲区句柄
};
```

### 3.6 特有功能

| 功能 | 方法 | 说明 |
|------|------|------|
| 零拷贝接收 | `recvZcTcp` / `recvZc` | 直接映射内核缓冲区 |
| 批量收割 | `reapOnBatch` | 一次 Mutex 操作收割所有事件 |
| 连接状态查询 | `getStateById` | 查询连接当前状态 |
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