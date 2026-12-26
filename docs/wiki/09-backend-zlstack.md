# 09 · 后端：zlstack（UDS 控制面 + SHM 数据面）

[`src/backends/zlstack/`](../../src/backends/zlstack/) 实现与 zlstack daemon 对接的
用户态网络栈客户端：控制面走 UDS，数据面走 HugePage 共享内存环，
通过 `-Dbackend=zlstack` 启用。

## 1. 通信架构

```
zlcore (应用进程)                    zlstack (守护进程)
     │                                    │
     │──── UDS (SOCK_SEQPACKET) ────────→│ 控制面：注册、监听、连接
     │←─── SCM_RIGHTS (fd 传递) ─────────│ eventfd 等内核句柄随响应传递
     │←─── 共享内存 (HugePage) ──────────│ 数据面：RX/TX ring
     │←─── eventfd ──────────────────────│ 通知：新数据到达
```

## 2. 控制面（UDS IPC）

- SOCK_SEQPACKET 序包协议；`SCM_RIGHTS` 随响应传递 eventfd 等内核句柄
  （单条记录最多 `2 * ACCEPT_BATCH_MAX` 个 fd）。`register_app` 响应常规为
  `[rx_efd, tx_efd]`；协商 `NEG_CAP_WORKER_RX_EFD`（`requested_abi_version >= 4`）时追加
  每 worker 的 RX 唤醒 efd（`[rx_efd, tx_efd, worker0..workerN-1]`，共 `2+worker_count`），
  每个 worker 仅把自己那个 efd 加入 epoll。
- UDS 路径由 **`ZLSTACK_IPC_PATH`** 环境变量覆盖，默认 `/var/run/zlstack.sock`
  （空串视为未设置，回退默认）。
- 命令全集（`zabi.ipc.IpcMsgType` 15 项）见 [07 页](07-abi-v1.md) §3。
- 进程内最多 `MAX_IPC_CONNECTIONS = 4` 条 IPC 连接。
- **在途命令槽位**：同一时刻只允许一条同步 IPC 在途。槽位用
  `std.atomic.Value(usize)` + `cmpxchgStrong` 占用（0 = 空闲），响应经
  `has_response` release/acquire 标志发布。旧实现用普通全局
  `?*PendingCommand` 做"判空 → 赋值"，多 Worker 可同时通过判空互相覆盖，
  响应被路由到错误栈帧；现在后到者直接得 `NotConnected`（fail-closed）。
- **关闭请求兜底**：本地 close 队列 OOM 时退化为单条 UDS `close_conn`；
  两者都失败才计入 `ipc_close_lost`，保证计数与队列长度不变式一致。

分层：[`ipc.zig`](../../src/backends/zlstack/ipc.zig)（IpcRecord 序列化/收发原语）→
[`ipc_client.zig`](../../src/backends/zlstack/ipc_client.zig)（命令封装与响应路由）→
[`ipc_client_conn.zig`](../../src/backends/zlstack/ipc_client_conn.zig)
（连接建立、DNS 解析、`mapIpcError`）。

## 3. 数据面（共享内存 Ring）

[`shm.zig`](../../src/backends/zlstack/shm.zig) 复用 zlstack-abi 共享布局类型
（`ShmPoolHeader` 等 + layout 测试守护），映射出 rx_ring / tx_ring / accept_ring /
close_ring / udp_rx_ring 与每 worker 的 `rx_sub_rings` 环形区：

| 环 | 模型 | 方向 |
|----|------|------|
| RX ring | SPMC（单生产多消费） | daemon → 应用 |
| TX ring | MPSC（多生产单消费） | 应用 → daemon |
| accept / close / udp_rx ring | 批量生命周期与 UDP | 双向 |

关键机制：

- **大页内存**：HugePage 减少 TLB 缺失。
- **need_wakeup 唤醒优化**：v7 起 app worker 入睡前对自己的独立 cacheline
  睡眠槽 `store(1)`（`app_sleep_slots[worker_id]`，无 flags/count RMW）；
  daemon 投递前扫描各 worker 槽位，全部为 0 表示全部 worker 忙轮询，
  可跳过 `write(eventfd)`（零内核调用）。
- **部分写**：单条 send 超 SHM 单 buffer（默认 2048B）只写前缀并累加
  `tx_partial_writes`，调用方按 `sent += n` 续发。
- **批量 fail-closed**：`sendBatchMulti` 超限返回 `error.MessageTooBig`
  并累加 `tx_truncated`；调用方用 `maxSendPayload()` 切片。
- **零拷贝借出安全**：`lendGetSlice` 先校验 `chunk_size > headroom`，
  避免无符号下溢产生超大切片；容量不足回退 SHM 拷贝路径。

## 4. 零拷贝接收

```zig
pub fn recvZcTcp(conn_id: u64) !ZcBuffer;          // TCP：直接借出 SHM RX ring 报文 slice
pub fn recvUdpBatchZc(...) ...                      // UDP 批量零拷贝（udp.zig）
pub fn releaseZcBuffer(handle: *anyopaque) void;   // 归还环形游标——必须调用
```

生命周期契约与 posix 差异见 [05 页](05-socket-api.md) §5 / [08 页](08-backend-posix.md) §4。

## 5. 连接生命周期状态机（runtime.zig）

| 状态 | 含义 | 处理 |
|------|------|------|
| `.failed` | 首次握手失败（daemon 未就绪等） | 允许重试 |
| `.ready` | 正常服务 | — |
| `.session_lost` | 曾 ready 后 daemon 断开；本地 id 已被级联清理 | **恢复语义 = 进程重启**；盲重连会产生半失效会话，`initRuntime` 对此状态直接失败 |

## 6. 模块地图（16 个子模块）

[`socket.zig`](../../src/backends/zlstack/socket.zig) 是门面
（re-export + `isSocketApi` comptime 强校验），内部按职责分层：

| 模块 | 职责 |
|------|------|
| `socket.zig` | 门面：聚合各子模块导出，契约断言；`peerAddr` 返回 accept 缓存的 IPv4/IPv6 + generation（协商 `NEG_CAP_PEER_PASSTHROUGH_V2` 时），旧 daemon 返回 `null` |
| `runtime.zig` | 连接生命周期状态机（§5） |
| `ipc.zig` / `ipc_client.zig` / `ipc_client_conn.zig` | UDS 控制面三件套 |
| `shm.zig` | SHM 池映射与环形区访问、need_wakeup、worker 线程绑定 |
| `transfer.zig` | 数据面收发：`send`/`recv`/`recvZcTcp`/`sendBatchMulti`/UMEM 借出零拷贝 TX |
| `poll.zig` | 事件驱动：`waitOn`/`driveOnce`/`driveAndPublish(On)`/`reapOn(Batch)` |
| `event_queue.zig` | 本地事件入队与 worker 唤醒（含 RX OOM/回退计数器） |
| `pending_rx.zig` | 待处理接收描述符队列：8 分片锁（fmix64 混合 conn_id 低位）降跨 worker 锁竞争 |
| `close_queue.zig` | 延迟/批量 close 队列，OOM 回退单条 UDS |
| `conn.zig` | 连接表与归属路由（`ConnState` 8 态、`setConnWorker`/`getConnWorker`） |
| `worker_epoll.zig` | 每 worker epoll 实例管理 |
| `control_ring.zig` | 基于共享内存的跨进程 SPSC 生命周期控制环（accept/close 批量推入） |
| `udp.zig` | UDP 数据报收发与零拷贝（含 `recvUdpBatchZc`、池耗尽限流日志） |
| `stats.zig` | 阶段化埋点（`StageStats`/`SocketStageSnapshot`/`ipcDiagStats`） |
| `ffi.zig` | daemon 侧 `extern` 符号声明（`zlstack_reap_on`、`zlstack_drive_once` 等）：仅声明，实现由链接的 zlstack 库提供 |
| `abi_layout_test.zig` / `socket_test.zig` | 布局断言与后端单测 |

## 7. 已废弃面（默认不编译）

- `direct_socket.zig`（direct in-process 适配层）：accept 恒 `WouldBlock`、
  UDP 全 stub，仅 `-Denable_deprecated_direct=true` 时编入。
- `src/impl/kernel/`（KernelEventLoop/KernelBufferPool 虚表实验）同上；
  KernelEventLoop 为直接 epoll 封装（128 事件缓冲区），KernelBufferPool 为
  无预分配的分配器实现。

---
> 编写依据：`src/backends/zlstack/` 全模块源码核查 · 更新时间：2026-10-30
