# 04 · 设计原则

## 1. 零开销抽象（静态单态化）

热路径弃用运行时 vtable 间接寻址，改用编译期 `comptime if` + 泛型内联展开：

```zig
// src/lib.zig —— 后端在编译期二选一，产物中无运行时分发开销
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

`traits/socket.zig` 的 `isSocketApi(T)` 对候选实现做**逐参数**签名比对
（类型 + 返回形态），仅声明同名方法不足以通过——契约错误在编译期爆炸，
而不是运行时崩溃。

## 2. 双模多态

| 模式 | 位置 | 机制 | 适用 |
|------|------|------|------|
| 动态多态 | `traits/` 接口类型 | `ptr: *anyopaque + vtable` | Runtime/EventLoop/Crypto/TLS 等需要跨模块注入的能力 |
| 静态多态 | `impl/`、`backends/` | 泛型 + comptime duck-typing | Socket 热路径（零分发） |

Provider 类接口（zlquic 三大 Provider、`RuntimeBuilder.buildFn`）走虚表模式；
数据面 API 走编译期单态化——两种模式按热程度分界，各司其职。

## 3. 缓存行对齐

热路径数据结构强制 64 字节对齐，消除多核伪共享：

```zig
pub const CACHE_LINE_SIZE = 64;           // utils/cache_align.zig
pub fn CacheAligned(comptime T: type) type;
```

实践点位：`shared_state` 全局原子计数器逐一对齐隔离；`SpscRing` 读写指针分居
缓存行；zlstack `pending_rx` 8 分片锁各占独立缓存行。

## 4. 无锁数据结构选型

| 结构 | 实现 | 同步手段 |
|------|------|----------|
| `SpscRing`（utils/ring_buffer.zig） | 单生产单消费有界环，容量必须 2 的幂 | 无 CAS，仅 acquire/release 内存屏障 |
| `DefaultTaskPool` | MPSC 有界环形队列 | CAS + commit gate |
| `DefaultBufferPool` | LIFO 无锁栈（mmap 大页池） | CAS acquire/release |
| SHM TX/RX 环（zlstack 后端） | Vyukov SPSC/MPSC | 显式 acquire/release，索引为原子值 |
| IPC 在途命令槽位 | `std.atomic.Value(usize)` + `cmpxchgStrong` | 0 表示空闲；后到者 fail-closed 得 `NotConnected` |
| `utils/mutex.zig` | `std.atomic.Mutex` 之上忙等待封装 | 前 64 次碰撞 `spinLoopHint()`，超限 `Thread.yield()` 退避 |

## 5. 跨线程可见性约定（强约束）

| 数据 | 约定 |
|------|------|
| `Connection.state` | 统一 `getState()`/`setState()`（`@atomicLoad`/`@atomicStore`，monotonic）；直接字段访问仅限对象未发布时 |
| IPC 响应 | `has_response` release/acquire 标志发布；取走响应同时复位 |
| SHM 环 | 生产者 release 写索引，消费者 acquire 读索引 |
| 吞错计数 | `utils/swallowed` 的 `std.atomic.Value(u64)`，热路径只做 `fetchAdd` |

**禁则**：跨线程读普通字段（即便 x86 上对齐访问无撕裂）在 Zig 内存模型下属
data race；确需无锁读取必须使用原子类型并在注释中说明内存序。

## 6. 错误处理哲学：fail-closed + 可观测吞错

> 通用错误处理与日志写法见跨仓基线 [docs/coding-conventions.md](../../../docs/coding-conventions.md)；本节只保留 zlcore 的 fail-closed/吞错留痕约束。

- **fail-closed**：状态不确定时拒绝而不是放行——IPC 在途槽位冲突直接
  `NotConnected`；证书 `cert_file`/`key_file` 缺一即 `MissingCertFile`/`MissingKeyFile`，
  绝不静默回退内置证书；批量发送无法表达部分写时返回 `error.MessageTooBig`。
- **吞错必须留痕**：热路径禁止 `catch {}` 静默吞错；确实没有返回通道时，
  至少 `utils/swallowed.note(site)` 原子计数（6 类 Site，编译期断言 ≤ 8 槽位）。
  CSPRNG 失败额外清零输出，避免把未初始化内存当密钥/nonce。
- **错误码唯一真相源**：`zabi.Error` 14 变体（只 append 不复用），
  `mapIpcError` 逐一映射为 Zig error，见 [07 v1 ABI 速查](07-abi-v1.md)。

## 7. 部分写与批量语义（数据面契约）

- **单条 `send`**：遵循 POSIX 语义返回"已写字节数"。zlstack SHM 单 buffer
  默认 2048B，超长消息只写前缀并累加 `tx_partial_writes`，调用方按 `sent += n`
  续发——**禁止把未写部分当成已发送**。
- **`sendBatchMulti`**：按"成功条数"返回，无法表达部分写；超限请求 fail-closed
  返回 `error.MessageTooBig` 并累加 `tx_truncated`。调用方先用 `maxSendPayload()` 切片。

## 8. 生命周期与资源回收

- TLS 连接对象由 `SoftwareTls.server_pool` 跟踪；`close()` 后须 `releaseServer()`
  回收——密钥材料先整体清零再销毁，TLS 状态（nonce/seq）不可安全复用，对象不复用。
- 零拷贝视图是**租约**：`ZcBuffer.data` 只在下一次同线程接收前有效；
  zlstack 后端必须 `releaseZcBuffer` 归还环形游标，否则泄漏借出槽位。
- zlstack runtime 状态机区分 `.failed`（daemon 未就绪，允许重试）与
  `.session_lost`（曾 ready 后断开；本地 id 已被级联清理，盲重连会产生半失效会话，
  **恢复语义 = 进程重启**，`initRuntime` 对该状态直接失败）。

## 9. 防御性工程约定

- **ABI layout 测试**：跨进程共享结构（`ShmPoolHeader` 等）必须有字段偏移断言测试
  ——仅 size 相等不能证明布局一致。
- **链接防御**：zlquic hybrid 引擎的 `log_helper.c` 回调 `zlquic_ngtcp2_log_sink`
  导出符号；Zig 懒分析下无人引用会链接期报 undefined symbol，故 `lib.zig` 在
  comptime 块以 `@hasDecl` 守卫显式引用一次（兼容旧版 zlquic）。
- **有界等待**：posix `waitForWorkerCount` 每次 `FUTEX_WAIT` 带 100ms 超时、
  整体 10s 预算——注册失败时避免调用线程永久休眠。
- **敏感材料清零**：volatile 指针逐字节写入（`Sm4Gcm.Ctx.wipe()`），阻止编译器
  将 memset 当死存储优化掉。

---
> 编写依据：`src/traits/socket.zig`、`src/utils/`（ring_buffer/cache_align/mutex/swallowed）、
> `src/backends/zlstack/`（runtime/ipc_client_conn/transfer/pending_rx）、`src/impl/tls/`（sw_engine/sm_crypto）、
> `src/lib.zig` 源码核查 · 更新时间：2026-10-30
