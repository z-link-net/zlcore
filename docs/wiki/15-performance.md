# 15 · 性能调优指南

zlcore 的性能设计以**零开销抽象**为核心原则：热路径编译期单态化，无运行时 vtable 分发；
冷路径用虚表多态按需注入。本页总结各层的性能关键点与调优手段。

## 1. 编译期单态化 vs 运行时多态

| 路径 | 模式 | 机制 | 适用 |
|------|------|------|------|
| Socket 数据面 | **静态单态化** | `comptime if` 路由，产物零分发开销 | 每次 recv/send 都走过的热路径 |
| Runtime/EventLoop/Crypto/TLS | **虚表多态** | `ptr + vtable` | 初始化期注入，运行期不变 |

```zig
// lib.zig —— 编译期二选一，产物中无分发指令
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

**调优要点**：不要在 Socket 热路径中引入虚表分发。需要扩展能力时，用 `@hasDecl` 守卫
可选方法（见 [05 页](05-socket-api.md) §4），不要改为虚表接口。

## 2. 缓存行对齐（伪共享消除）

热路径数据结构强制 64 字节对齐（`utils/cache_align.zig`）：

| 位置 | 实践 |
|------|------|
| `shared_state` 全局原子计数器 | 逐一对齐 `align(CACHE_LINE_SIZE)` 隔离 |
| `SpscRing` 读写指针 | 分居不同缓存行 |
| zlstack `pending_rx` 8 分片锁 | 各 `align(64)` 独立缓存行 |
| zlstack `poll` worker state | 每 worker 独立 `WorkerState` 含独立 epoll/events |

```zig
pub const CACHE_LINE_SIZE = 64;
pub fn CacheAligned(comptime T: type) type;  // [T] padded to CACHE_LINE_SIZE
```

**调优要点**：新增跨线程共享的热路径结构时，必须 `align(64)` 隔离——否则多核
`fetchAdd` 会产生缓存行乒乓。

## 3. zlstack 后端性能优化

### 3.1 need_wakeup 唤醒优化

Worker 进入 `epoll_wait` 睡眠前 `markAppSleepingFor(worker_id)`：对自身独占
cacheline 睡眠槽 `store(1, .seq_cst)`（v7，无共享 flags/count RMW）；daemon
投递前检查对应 worker 睡眠槽（或全局判定）：全部槽位为 0 表示所有 worker 在忙轮询，
**跳过** `write(eventfd)`（零内核调用）。醒来后 `clearAppSleepingFor(worker_id)`。

双检协议：置位后再次确认 RX 环 / 本地事件队列无待处理数据才真正入睡。

### 3.2 busy-poll 系统调用自适应消除

`poll.zig` 的 `waitOn` 实现三级快速路径：

1. **快速路径 1**：直接从 SHM RX 环批量拉取就绪事件（0 系统调用）
2. **快速路径 2**：本地事件队列已有就绪事件（无锁快速返回）
3. **系统调用路径**：仅在前两条都空时进入 `epoll_wait`

稳态（距上次建连 > 2000ms）下启用 busy-skip 配额：连续 4 次空轮询后获得 7 次
跳过配额，减少 `epoll_wait(0)` 系统调用。

POSIX 嵌套 epoll 的零超时补拉默认只在外层 worker epoll 返回
`EPOLL_POSIX_TAG` 时执行。可用环境变量调整：

- `ZLSTACK_POSIX_WAIT_ON_ZERO=false` 完全关闭补拉。
- `ZLSTACK_POSIX_WAIT_ON_ZERO_ONLY_READY=false` 保留每轮补拉，用于未挂载嵌套 epoll 的旧集成。

**关键**：控制面待办（close 队列 / pending RX / accept 待取 / RX 环有数据）时
**不允许**跳过系统调用。

### 3.3 TX eventfd 批量聚合

`send()` 后不立即 `write(tx_eventfd)`，而是并入线程局部 fd 集合（最多 16 个去重 fd），
累计 64 次或 `waitOn` 循环边界时统一 flush。消除逐 send 一次 `write` 系统调用。

```zig
pub const TX_NOTIFY_BATCH_THRESHOLD: usize = 64;
```

### 3.4 RX 描述符 head 索引优化

原实现使用 `orderedRemove(0)` 从队首删除（O(n)），导致 86% CPU 消耗在 `memset`。
改用 head 索引：读取 `rx_descs[head]` 后 `head++`，当 `head >= items.len/2` 时 compact。

### 3.5 clock_gettime 采样化

`waitOn` 每次前后两次 `clock_gettime` 在高频 busy-poll 下放大明显（~5.6% CPU）。
改为每 256 次 poll 中采样一次计时（`(poll_call & 0xFF) == 0`）。

### 3.6 pending_rx 分片锁

原实现单全局 mutex + 单 map，所有 worker 的 append/replay/cleanup 串行。
改为 8 个 shard：conn_id 经 `fmix64` 混合后取低位路由，每个 shard mutex `align(64)`。

### 3.7 直接 UMEM 借出零拷贝 TX

`sendLent()` 直接把响应写入 daemon 共享的 UMEM chunk（`lendGetSlice`），
再以 `FLAG_LENT` 描述符投递。daemon 侧零拷贝提交到 NIC，消除
SHM→PacketBuf→UMEM 两次拷贝。借出池耗尽时回退到普通 `send`。

首次启用有 100ms 节流冷却，避免 UDS 探测风暴。

## 4. 无锁数据结构选型

| 结构 | 同步手段 | 适用 |
|------|----------|------|
| `SpscRing` | 无 CAS，仅 acquire/release 屏障 | 单生产单消费（日志队列等） |
| `DefaultTaskPool` | CAS + commit gate | MPSC 任务提交 |
| `DefaultBufferPool` | CAS LIFO 栈 | 缓冲区获取/归还 |
| SHM TX/RX 环 | 显式 acquire/release | 跨进程共享内存 |
| IPC 在途命令槽位 | `cmpxchgStrong` | 单在途 IPC 请求 |

**调优要点**：SPSC 场景优先用 `SpscRing`（无 CAS，仅内存屏障）；
`pushBatch`/`popBatch` 可进一步降低逐条原子开销。

## 5. 热路径日志风暴防护

- `lib.zig` 全局 `std_options.log_level = .err`，抑制 info/debug 日志。
- 热路径 `catch` 必须至少 `swallowed.note(site)` 原子计数，禁止静默吞错。
- 吞错计数器固定 8 槽，`Site` 超限编译期断言拦截。

## 6. 编译优化模式

```bash
zig build -Doptimize=ReleaseFast  # 生产构建（门禁 Step 5 验证）
```

ReleaseFast 下需注意：
- `@memset` 清零可能被编译器优化掉——敏感材料清零用 volatile 指针逐字节写入
  （仿 `Sm4Gcm.Ctx.wipe()`）
- `comptime if` 分支不可引入只在 Debug 下成立的假设
- align/comptime 问题可能在 ReleaseFast 下才暴露

## 7. posix 后端性能要点

- 每线程独立 epoll FD + 128 事件缓冲区（threadlocal）
- `SO_REUSEPORT` 多 Worker 均衡
- `epoll_event.data` 最高位标记 listener，低 32 位存 fd——`reapOn` 不持注册表锁扫描
- `waitForWorkerCount` 有界 futex 等待（100ms 超时 × 10s 预算）
- `connect` 支持 IPv4/IPv6 双栈（`PosixAddress` 联合体零堆分配）
- 零拷贝接收使用 threadlocal 缓冲，`releaseZcBuffer` 为空操作

### 7.1 UDP GRO / GSO

| 能力 | 触发条件 | 收益 | 回退 |
|------|----------|------|------|
| UDP GRO 接收 | `udpOpen` 自动 | 内核把多段同流报文合成一次 `recvmsg`，`gso_size` 告知段长 | `setsockopt` 失败静默忽略，逐包语义不变 |
| UDP GSO 发送 | `sendTransmitBatch` 检测到同目标、等长的前导连续报文 | 一次 `sendmmsg` 提交最多 64 段（总载荷 ≤64KB），减少系统调用 | 内核报 `EINVAL`/`EOPNOTSUPP` 时置禁用标志，回退 `sendmmsg` 逐条 |

调优要点：GRO 只对**按 gso_size 切分**的消费方有利；若上层把一次 recv 当作一个
完整数据报（如 HTTP/3 需要按 QUIC 包边界解析），必须先切分再处理，否则会破坏语义。

### 7.2 TCP 跨连接批量发送（io_uring）

[`src/impl/posix/send_batch.zig`](../../src/impl/posix/send_batch.zig) 把多个连接的
SEND 合并到一次 `io_uring_enter`：线程局部环（256 条目），仅当待发请求 ≥16 条时启用，
最多跟踪 1024 条；提交后按 CQE 顺序回收。

| 条件 | 行为 |
|------|------|
| 正常完成 | 返回已成功条数，与逐 fd 路径的「成功前缀」计数契约一致 |
| `io_uring_setup` 失败 / 容器禁用 / 小批量 | 回退逐 fd `send`，语义不变 |
| `ZL_POSIX_URING=0` | 显式禁用 io_uring，强制逐 fd 路径 |

失败映射：`EAGAIN`/`ENOBUFS` → `error.WouldBlock`，`EBADF` → `error.BadFd`，
其余 → `error.SystemResources`；已成功的前缀不回滚。

## 8. 性能统计接口

zlstack 后端 `stats.zig` 的 `SocketStageSnapshot`（`getSocketStageSnapshot()`）
提供阶段化耗时与计数，覆盖 poll / 控制锁 / send 准备 / TX 入队 / runtime flush /
ipc close 六个阶段，以及 accept 命中层、IPC 与 pending RX 计数：

```zig
const stats = zlcore.impl.socket;  // zlstack 后端导出
const snap = stats.getSocketStageSnapshot();
// poll_sys_time_total_ns：epoll_wait 总耗时
// ctrl_mutex_lock_max_ns：控制锁最大等待
// tx_partial_writes / tx_truncated：部分写与截断计数
// accept_from_control_ring / accept_from_uds：accept 命中层（AppControlShm 环 / UDS 批量命令）
// ipc_close_lost：close 请求丢失（需告警）
```

兼容性：`accept_from_shm_ring` 字段保留为 0（旧 SHM accept 环已删除），
以免改变已发布 C ABI 观测结构的布局；新增能力用新字段表达（如
`accept_from_control_ring`）。

**关键告警指标**：
- `ipc_close_lost > 0`：close 请求永久丢失（OOM + UDS 兜底失败）
- `ipc_session_lost > 0`：daemon 断开（session_lost 终态）
- `pending_rx_mismatch > 0`：RX 描述符计数失配
- `ctrl_mutex_lock_max_ns > 100ms`：控制锁竞争严重

## 9. 影响吞吐的关键常量

以下值直接来自源码（静态声明数），改动会改变稳态 syscall 频率，调整前后应各自
跑一次基准再对比：

| 常量 | 当前值 | 来源 | 调大 / 调小的后果 |
|------|--------|------|-------------------|
| `busy_skip_quota` 阶梯 | 空轮询 1 次 → 1，2-3 次 → 3，≥4 次 → 7 | [`poll.zig`](../../src/backends/zlstack/poll.zig) | 配额越大 syscall 越少，延迟上界越长 |
| `TX_NOTIFY_BATCH_THRESHOLD` | 64 | `transfer.zig` | 越大 eventfd 写越少，单次唤醒的数据量越大 |
| `PENDING_RX_SHARDS` | 8 | `pending_rx.zig` | 分片越多锁竞争越低，内存占用越高 |
| `ACCEPT_BATCH_MAX` | 64 | zlstack-abi 合约（`contract/zlstack-contract.json`） | 批量 accept 上限，受 IPC 响应缓冲尺寸约束 |
| `RING_ENTRIES` / `URING_MIN_BATCH` | 256 / 16 | [`send_batch.zig`](../../src/impl/posix/send_batch.zig) | 环越小越易 SQ 满回退；批量阈值越低回退越少但单次开销占比升高 |
| `MAX_GSO_DGRAMS` | 64 | [`udp_gso.zig`](../../src/impl/posix/udp_gso.zig) | GSO 单次最多合并段数 |

---
> 编写依据：`src/backends/zlstack/poll.zig`、`src/backends/zlstack/transfer.zig`、
> `src/backends/zlstack/shm.zig`、`src/backends/zlstack/pending_rx.zig`、`src/backends/zlstack/stats.zig`、
> `src/impl/posix/socket.zig`、`src/impl/posix/udp_gro.zig`、`src/impl/posix/udp_gso.zig`、
> `src/impl/posix/send_batch.zig`、`src/utils/`（ring_buffer/cache_align/swallowed）、
> `src/lib.zig` 源码核查 · 状态：CURRENT（2026-12-11 源码核查）
