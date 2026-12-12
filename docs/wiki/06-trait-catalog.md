# 06 · Trait 全集（除 Socket 外的 11 项契约）

`src/traits/` 共 12 个契约模块。Socket 见 [05 页](05-socket-api.md)；
其余 11 项均为 `ptr + vtable` 动态多态接口（除注明外）。

## 1. traits.runtime — 运行时生命周期

```zig
pub const Runtime = struct {
    ptr: *anyopaque, vtable: *const VTable,
    // 方法：init, deinit, start, stop, getWorker, getWorkerCount, getConfig
};

pub const RuntimeBuilder = struct {
    pub fn init(allocator) RuntimeBuilder;
    pub fn withConfig(self, cfg) *RuntimeBuilder;
    pub fn withLogger(self, log) *RuntimeBuilder;
    pub fn withMetrics(self, met) *RuntimeBuilder;
    pub fn withStackType(self, st: StackType) *RuntimeBuilder; // kernel | userspace
    /// 未指定自定义 buildFn 时，默认收敛调用 DefaultRuntime.buildDefault()
    pub fn build(self) !Runtime;
};
```

生命周期：`init(config)` → `start()`（幂等，按配置创建 Worker）→ `stop()` → `deinit()`。

## 2. traits.event_loop — 事件循环

```zig
pub const EventLoop = struct { ptr, vtable /* init, deinit, wait, reap, post */ };
pub const Event = struct {
    event_type: EventType,  // = zabi.EventType（唯一真相源，8 变体）
    handle: u64, conn_id: u64, listener_id: u32, data: ?[]const u8,
};
```

## 3. traits.worker — Worker 单元

```zig
pub const Worker = struct {
    ptr, vtable /* init, deinit, run, stop, getEventLoop, getBufferPool, getTaskPool, getId */
};
```

## 4. traits.buffer_pool — 缓冲区池

```zig
pub const BufferPool = struct { ptr, vtable /* init, deinit, acquire, release, getStats */ };
pub const BufferPoolStats = struct {
    total_buffers: usize, free_buffers: usize, used_buffers: usize, hit_rate: f32,
};
```

## 5. traits.task_pool — 任务池

```zig
pub const TaskPool = struct { ptr, vtable /* init, deinit, submit, steal, getPendingCount */ };
pub const Task = struct {
    id: u64, data: []const u8, callback: *const fn (*anyopaque, []const u8) void,
};
```

## 6. traits.config — 配置管理

```zig
pub const Config = struct {
    ptr, vtable /* load, save, get, set, reload, watch; 便捷：getInt, getBool, getDurationNs */
};
```

标准键（`Config.keys`）：

| 键 | 说明 |
|-----|------|
| `runtime.batch_size` | 批处理大小 |
| `runtime.worker_count` | Worker 数量 |
| `runtime.cpu_affinity` | CPU 亲和性 |
| `buffer.size` | 缓冲区大小 |
| `buffer.pool_size` | 缓冲区池大小 |
| `log.level` | 日志级别 |
| `limit.max_conns` | 最大连接数 |
| `network.stack_type` | 网络栈类型 |

## 7. traits.logger — 日志

```zig
pub const Logger = struct { ptr, vtable /* init, deinit, log, flush, setLevel */ };
pub const LogLevel = enum { debug, info, warn, err, fatal };
```

高吞吐场景配合 `utils/logger_thread.zig`（每 Worker SPSC 队列 + 专用日志线程）。

## 8. traits.resource_limit — 资源限制

```zig
pub const ResourceLimit = struct {
    ptr, vtable /* init, deinit, setMaxConnections, setMaxMemory, setMaxCpuPercent,
                   checkConnection, checkMemory, checkCpu */
};
```

## 9. traits.crypto — 加密原语

```zig
pub const Crypto = struct {
    ptr, vtable,
    // AEAD: aeadInit, aeadEncrypt, aeadDecrypt, aeadDeinit
    // Hash: hashInit, hashUpdate, hashFinal, hashDeinit
    // HMAC: hmacInit, hmacUpdate, hmacFinal, hmacDeinit
    // HKDF: hkdfExtract, hkdfExpand
    // KeyExchange: keyExchangeGenerate, keyExchangeCompute
    // Utility: randomBytes
};
pub const AeadAlgorithm    = enum { aes_128_gcm, aes_256_gcm, chacha20_poly1305 };
pub const HashAlgorithm    = enum { sha256, sha384, sha512 };
pub const KeyExchangeAlgorithm = enum { x25519, p256, p384 };
```

实现覆盖度（`DefaultCrypto`）：**KeyExchange 仅 x25519 落地**，p256/p384 返回
`error.UnsupportedAlgorithm`；其余全实现。详见 [10 页](10-tls-crypto.md) §8。

## 10. traits.tls — TLS 协议

```zig
pub const Tls = struct {
    ptr, vtable /* init, deinit, newServer, newClient, getSession, saveSession, clearSessions */
};
pub const TlsConfig = struct {
    crypto: crypto.Crypto,
    cert_file, key_file, ca_file: ?[]const u8,
    min_version, max_version: TlsVersion,       // tls_1_2 | tls_1_3
    cipher_suites: []const CipherSuite,
    alpn_protocols: ?[]const []const u8,
    session_timeout: u32, max_sessions: usize,
    enable_0rtt: bool, max_early_data: u32,
};
pub const CipherSuite = enum {
    tls_aes_128_gcm_sha256,
    tls_aes_256_gcm_sha384,
    tls_chacha20_poly1305_sha256,
    tls_sm4_gcm_sm3,            // 国密套件（GB/T 38636-2020 扩展）
    tls_mlkem768_x25519_sha256, // 后量子混合套件（X25519 + ML-KEM-768）
};
```

**实现现状**（`impl/tls/sw_engine.zig`）：`newServer` 与 `newClient` 均已实现；
`newClient` 由 `impl.tls_client` 提供阻塞式客户端（`connect` 完成 TCP 连接与完整握手）；
`getSession` 恒 `null`、`saveSession`/`clearSessions` 显式 no-op；`enable_0rtt`/`max_early_data` 未实现；
`TlsVersion.tls_1_2` 仅为枚举占位（引擎只走 1.3）。全套契约细节见 [10 页](10-tls-crypto.md)。

## 11. traits.metrics — 指标采集

```zig
pub const Metrics = struct {
    ptr, vtable /* counterInc, gaugeSet, histogramRecord, getSnapshot */
};
pub const StatsCollector = struct {
    pub fn register(name, source) void;
    pub fn collectAll(allocator) ![]const MetricFamily;
};
pub const MetricFamily = struct { name, help, type: MetricType, metrics: []const MetricSample };
pub const MetricType   = enum { counter, gauge, histogram };
pub const MetricSample = struct { value: f64, labels: []const Label };
```

导出：`utils/prometheus.zig` 将 `MetricFamily` 渲染为 Prometheus 文本格式
（见 [12 页](12-utils.md) §9）。

## Default 实现一览（src/impl/default/）

供测试与原型使用的 mock/dummy 实现：

| 实现 | 关键行为 |
|------|----------|
| `DefaultRuntime` | 管理 Worker 生命周期；`buildDefault()` 供 RuntimeBuilder 收敛 |
| `DefaultEventLoop` | `wait` 时 sleep，`reap` 返回 null，`post` no-op |
| `DefaultWorker` | 持有 event loop + buffer pool + task pool |
| `DefaultBufferPool` | mmap 大页内存池，CAS 原子 acquire/release |
| `DefaultTaskPool` | 无锁 MPSC 有界环形队列（CAS + commit gate） |
| `DefaultConfig` | 内存 StringHashMap，支持 watch 观察者 |
| `DefaultLogger` | 级别过滤，输出 stderr |
| `DefaultResourceLimit` | 阈值检查，始终返回 true |
| `DefaultMetrics` | 原子 Counter/Gauge，Histogram no-op |
| `DefaultCrypto` | 虚表封装 Zig std.crypto（AEAD/Hash/HMAC/HKDF/x25519/randomBytes） |

---
> 编写依据：`src/traits/`（除 socket 外 11 文件）、`src/impl/default/` 源码 pub 面核查 · 更新时间：2026-10-30
