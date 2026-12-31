# 08 · 后端：POSIX（epoll）

[`src/impl/posix/socket.zig`](../../src/impl/posix/socket.zig)（约 1100 行）是基于
原生 Linux 系统调用（epoll + non-blocking socket + futex）的高性能内核网络后端，
**不依赖 libc 网络函数**（直接系统调用），为 `-Dbackend` 的默认选项。

## 1. 架构要点

| 机制 | 说明 |
|------|------|
| 线程本地 epoll FD | 每个 Worker 独立 epoll 实例 + SPSC 待办就绪队列 |
| 全局监听器注册表 | 监听器跨 Worker 共享；`SO_REUSEPORT` 多队列均衡 |
| 无锁事件判定 | `epoll_event.data` 最高位标记 listener、低 32 位存 fd；`reapOn` 不持注册表锁扫描 |
| 原子连接状态 | `Connection.state` 统一 `getState()/setState()`（`@atomicLoad`/`@atomicStore`），跨线程查询无 data race |
| 有界 futex 等待 | `waitForWorkerCount` 每次 `FUTEX_WAIT` 带 100ms 超时、整体 10s 预算——worker 注册失败时计数永不到达 n，避免调用线程永久休眠 |
| 句柄编解码 | `conn_id`/`listener_id` 即 `HandleCodec.encodePosixFd(fd)`；分片寻址不由句柄承担（`getConnWorker` 取模路由） |
| Zig 0.16 地址模型 | `PosixAddress` 联合体（`sockaddr.in`/`sockaddr.in6`），零堆分配解析器 `parseIpv4Opt`/`parseIpv6Opt` |

23 项契约全对齐（`isSocketApi` 编译期断言）；`initRuntime` 在 posix 后端为
`() void`（恒成功），`releaseZcBuffer` 为空操作（threadlocal 缓冲无需归还）。

## 2. 事件映射

| epoll 事件 | SocketEvent.typ | 说明 |
|------------|-----------------|------|
| `EPOLLIN`（监听套接字） | `accept_ready` | 新连接就绪 |
| `EPOLLIN`（连接套接字） | `recv_ready` | 接收缓冲区有数据 |
| `EPOLLOUT` | `send_ready` | 发送缓冲区可写 |
| `EPOLLRDHUP` / `EPOLLHUP` | `closed` | 对端关闭连接 |
| `EPOLLERR` | `err` | 套接字异常 |

## 3. 契约外能力

posix 后端同样提供 `getStateById`、`getWorkersCount`、`getQueueCount`、
完整 UDP 句柄操作（`udpOpen`/`udpClose`/`udpSendTo`/`udpRecv`）、
`recvZc`/`recvUdpZc`（threadlocal 缓冲借出），以及
`peerAddr`——**返回真实 IPv4/IPv6**（zlstack 后端经 daemon peer passthrough v2 返回 IPv4/IPv6，旧 daemon 返回 `null`，见 [09 页](09-backend-zlstack.md)）。

`recvZcTcp`、`reapOnBatch`、UMEM 借出零拷贝 TX 等为 zlstack 后端独有能力；
跨后端代码必须 `@hasDecl` 守卫。

## 4. 与 zlstack 后端的语义差异（切换须知）

| 维度 | posix | zlstack |
|------|-------|---------|
| `initRuntime` | `void` 恒成功 | `!void`（需 daemon 在线） |
| 零拷贝接收 | threadlocal 缓冲，release 空操作 | SHM 借出 chunk，必须归还租约 |
| 单条 send 上限 | 内核 socket buffer | SHM 单 buffer（默认 2048B，超长部分写） |
| `peerAddr` | 真实 IPv4/IPv6 | IPv4/IPv6 经 v2 透传；旧 daemon 为 `null` |
| 依赖 | 无外部进程 | zlstack daemon |

---
> 编写依据：`src/impl/posix/socket.zig`、`src/impl/posix/socket_test.zig` 源码核查 · 更新时间：2026-10-30
