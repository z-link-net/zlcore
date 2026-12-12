# 12 · 工具模块（src/utils/）

12 个高性能工具模块，仅依赖 `std`（`prometheus` 例外：导入 `traits.metrics` 类型）。

## 1. cpu_affinity — CPU 亲和性

```zig
pub fn pinThreadToCore(core_id: usize) !void;
```

## 2. shared_state — 缓存行对齐全局原子状态

```zig
pub fn GenericGlobalState(comptime WorkerType: type) type;
```

全局原子计数器均 `align(CACHE_LINE_SIZE)` 隔离伪共享：
`active_conns`、`total_requests`、`rx_bytes`、`tx_bytes`；
每 Worker 维度含 `completion_connected/recv_ready/send_ready/closed/err`、
`pipeline_steps`、`app_send_attempts/wouldblock`、
`response_complete/single_send/partial_send`、`close_completion_closed` 等。

`timeout_scan_*` 5 个计数器由 `recordTimeoutScan(scanned, closed, elapsed_ns)` 在自旋锁 +
奇偶序号保护下成组更新；`timeoutSnapshot()` 读取时做 seqlock 校验（前后序号一致才接受），
16 次重试后返回 best-effort 快照并累加 `timeout_snapshot_fallbacks`。

## 3. cache_align — 缓存行对齐包装

```zig
pub const CACHE_LINE_SIZE = 64;
pub fn CacheAligned(comptime T: type) type;
```

## 4. ring_buffer — 无锁 SPSC 环形队列

```zig
pub fn SpscRing(comptime T: type, comptime capacity: usize) type;
// init() / push(data) bool / pop() ?T / count() usize
// pushBatch(slice) usize / popBatch(out) usize（批量降低原子开销）
```

单生产单消费，无 CAS（仅内存屏障）；容量必须 2 的幂（否则 `@compileError`，
位运算取模）；读写指针分居缓存行。

## 5. conn_pool — 泛型 TCP 连接池

`TcpConnPool(T)`；`release` 线性检测重复归还，避免同一槽位被重复压栈。

## 6. file_cache — mmap 文件缓存

`FileCache`：StringHashMap 懒加载；内容按**不可变语义**使用
（文件变更需重建实例），`deinit()` 释放映射与键。

## 7. logger_thread — 专用日志线程

每 Worker 独立 SPSC 队列：`LogQueue = SpscRing(LogMessage, 1024)`。
输出基于 Zig 0.16 `std.Io`（`File.stdout().writer(io, buf)` + `io.sleep`），
空闲时 1ms 轮询。

## 8. mutex — 自旋互斥锁

`std.atomic.Mutex` 之上的忙等待封装：前 **64** 次碰撞用
`std.atomic.spinLoopHint()`（CPU pause）短自旋，超限后 `std.Thread.yield()`
退避——避免持锁线程被抢占时等待核整核空转；另提供 `tryLock()` 非阻塞入口。

## 9. prometheus — 文本格式导出器

导入 `traits.metrics.MetricFamily`，适配 Zig 0.16 泛型 I/O：

- `renderPrometheus(allocator, writer, families) !void`：直写目标 `Writer`，
  零二次拷贝；空 `help` 不输出 `# HELP` 噪声行。
- `renderToBuffer(allocator, families) ![]u8`：预估总输出尺寸一次性申请，
  消除高频抓取下的反复动态扩容。
- 支持 `counter` / `gauge` / `histogram`（自动渲染 `+Inf`、`_sum`、`_count` 与桶标签）。

## 10. secure_random — CSPRNG

```zig
pub fn getRandomBytes(buf: []u8) error{RandomFailed}!void;
```

Linux `getrandom` 系统调用，自动处理 `EINTR` 重试。调用方失败时配合
`swallowed.note(.crypto_random)` 留痕并**清零输出**（不把未初始化内存当密钥/nonce）。

## 11. timer_wheel — 分层时间轮

Hierarchical Timing Wheel：4 层、每层 256 槽（`WHEEL_BITS = 8`），
槽位按到期时间差 `diff` 逐层归档，O(1) 超时增删与到期触发；
已过期节点挂入下一槽位。`TimerNode` 双向链表内嵌节点
（`prev` 指向上游 `next` 字段地址，O(1) 摘除），`isRegistered()` 可重入防重复入轮。

```zig
TimerWheel.init(start_tick) / add(node) / remove(node) / advance(now_tick) // advance 推进并触发到期回调
```

## 12. swallowed — 吞错统一计数点

[`swallowed.zig`](../../src/utils/swallowed.zig)："不得不吞掉的错误"的原子计数。

```zig
pub const Site = enum(u8) { event_enqueue, ipc_best_effort, zc_enable, sockopt, epoll_register, crypto_random };
pub fn note(site: Site) void;      // 累加
pub fn notePrev(site: Site) u64;   // 累加并返回旧值（配合"只打首条日志"）
pub fn count(site: Site) u64;
pub fn total() u64;
```

规范：热路径禁止 `catch {}` 静默吞错；确实没有返回通道时至少累加计数。
`epoll_register` 专门记录 epoll 注册失败（该 fd 事件可能永久不可达）。
计数器数组固定 8 槽，`Site` 超限由编译期断言拦截。

## 附：标准配置键（traits.config）

| 键 | 说明 |
|-----|------|
| `runtime.batch_size` / `runtime.worker_count` / `runtime.cpu_affinity` | 批大小 / Worker 数 / 亲和性 |
| `buffer.size` / `buffer.pool_size` | 缓冲区大小 / 池大小 |
| `log.level` | 日志级别 |
| `limit.max_conns` | 最大连接数 |
| `network.stack_type` | 网络栈类型 |

---
> 编写依据：`src/utils/` 全 12 模块源码核查 · 更新时间：2026-10-30
