# zlcore API 参考

> 文档状态：CURRENT (2026-10)  
> 适用分支：main  
> 验证门禁：`./scripts/ci_gate.sh`（全量 100/100 测试通过）

## 1. traits 接口

### 1.1 traits.socket

统一网络套接字操作接口。后端（POSIX 或 zlstack）必须完全实现并通过 `isSocketApi(T)` 编译期断言（共 23 项核心 API；断言逐项比对参数类型与返回类型，仅声明同名方法不足以通过）。

```zig
pub const SocketEvent = struct {
    typ: zabi.EventType,
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
    data: ?[]const u8 = null,
    data_len: usize = 0,
};

pub const WorkerConfig = struct {
    worker_id: u16,
    numa_node: u32,
    cpu_id: u32,
};

pub const SendRequest = struct {
    conn_id: u64,
    buf: []const u8,
};

pub const ZcBuffer = BufferView; // 兼容别名；BufferView 含 data/handle/lease_handle 与 isZeroCopy()/release()

pub const UdpHandle = u64; // posix 与 zlstack 后端均为 u64，保持 ABI 一致

pub const UdpDatagramView = struct { // P1 结构化 UDP 零拷贝数据报视图
    data: []const u8,
    remote_ip: u32,
    remote_port: u16,
    local_port: u16,
    lease_handle: ?*anyopaque = null,
    gso_size: u16 = 0,
};

pub const PeerAddr = struct { // WAF L3/L4 身份透传（可选能力，不在 23 项契约内）
    ip4: u32 = 0, // 网络序 IPv4（一期仅 IPv4）
    port: u16 = 0, // 网络序端口
    family: u16 = 0, // 地址族：2 = AF_INET
    generation: u64 = 0, // 连接代际（防 conn_id 复用 ABA）；一期后端恒 0
};
```

> `UdpRecv` 由各后端自定义字段（posix 与 zlstack 定义同构：`{ n: usize, conn_id: UdpHandle, remote_ip: u32, remote_port: u16 }`），契约仅要求 `udpRecv` 为可失败函数且参数为 `(UdpHandle, []u8)`。

**23 项契约方法速查（`isSocketApi` 逐参数签名校验，与 `src/traits/socket.zig` 一一对应）**：

| 分类 | 方法 | 签名 | 说明 |
|------|------|------|------|
| **运行时与 Worker 生命周期** | `initRuntime` | `() void` 或 `() !void` | POSIX 恒成功故为 `void`；zlstack 需连接 daemon 故为 `!void`，两种形态均合法 |
| | `registerWorker` | `(config: WorkerConfig) !u32` | 注册 Worker，返回队列 ID |
| | `unregisterWorker` | `(queue_id: u32) void` | 注销 Worker |
| | `getWorkersCount` | `(allocator: Allocator) usize` | 获取配置 Worker 数量 |
| | `getQueueCount` | `(allocator: Allocator) usize` | 获取总队列/分片数量 |
| **TCP 基础** | `listen` | `(port: u16) !u64` | 监听端口，返回 listener_id |
| | `accept` | `(listener_id: u64) !u64` | 接受连接，返回 conn_id |
| | `connect` | `(host: []const u8, port: u16) !u64` | 连接远程目标，返回 conn_id |
| | `send` | `(conn_id: u64, buf: []const u8) !usize` | 发送数据，返回已写字节数 |
| | `recv` | `(conn_id: u64, out: []u8) !usize` | 接收数据，返回已读字节数 |
| | `close` | `(conn_id: u64) !void` | 关闭连接 |
| **批量与事件驱动** | `sendBatchMulti` | `(reqs: []const SendRequest) !usize` | 批量矢量发送（按成功条数返回） |
| | `waitOn` | `(worker_id: u16, timeout_ms: i32) !usize` | 驱动等待事件到达 |
| | `driveOnce` | `() !usize` | 轻量驱动周期（跳过 poll 挂起） |
| | `driveAndPublish` | `() !usize` | 驱动并发布就绪事件 |
| | `reapOn` | `(worker_id: u16) ?SocketEvent` | 单个收割事件 |
| **零拷贝支持** | `recvZc` | `(handle: UdpHandle) !ZcBuffer` | UDP 零拷贝接收（payload 类型由后端自定义） |
| | `recvUdpZc` | `(handle: UdpHandle) !UdpDatagramView` | 结构化 UDP 零拷贝接收 |
| | `releaseZcBuffer` | `(handle: *anyopaque) void` | 归还零拷贝缓冲区 |
| **UDP 支持** | `udpOpen` | `(local_port: u16) !UdpHandle` | 打开 UDP 句柄 |
| | `udpClose` | `(handle: UdpHandle) !void` | 关闭 UDP 句柄 |
| | `udpSendTo` | `(handle: UdpHandle, dst_ip: u32, dst_port: u16, buf: []const u8) !usize` | UDP 发送报文 |
| | `udpRecv` | `(handle: UdpHandle, out: []u8) !UdpRecv` | UDP 接收报文（payload 类型由后端自定义） |

**契约之外的后端能力方法**（双后端均有提供，但不纳入 `isSocketApi` 最小契约，调用方须用 `comptime @hasDecl(Net, "...")` 守卫）：

| 方法 | 签名 | 说明 |
|------|------|------|
| `getStateById` | `(conn_id: u64) ConnState` | 查询连接当前状态 |
| `reapOnBatch` | `(worker_id: u16, out: []SocketEvent) usize` 等 | 批量收割事件（zlstack 后端） |
| `recvZcTcp` | `(conn_id: u64) !ZcBuffer` | TCP 零拷贝缓冲区借出（zlstack 后端） |
| `peerAddr` | `(conn_id: u64) ?PeerAddr` | 对端地址透传；posix 返回真实 IPv4，zlstack 一期恒返回 `null`（身份未知 → 上层放行） |
| `listenOnAllShards` / `acceptOn` / `acceptBatch` | — | 多分片监听与定向/批量 accept |
| `sendLent` / `setZeroCopyTx` / `enableZeroCopyTx` | — | 直接 UMEM 借出零拷贝 TX（zlstack 后端） |

### 1.2 句柄编解码（HandleCodec）

`traits/socket.zig` 中的 `HandleCodec` 当前只承担 POSIX fd 的统一编码（64 位
`Handle` 高 8 位打 `HandleKind` tag，低 56 位存载荷）：

```zig
pub const HandleKind = enum(u8) { invalid = 0, posix_fd = 1, zlstack_conn = 2 };

HandleCodec.encodePosixFd(fd: i32) Handle;   // tag=posix_fd 移位拼装载荷
HandleCodec.decodePosixFd(h: Handle) ?i32;   // 兼容未打 tag 的裸 fd（0 < h <= maxInt(i32)）
HandleCodec.isValid(h: Handle) bool;         // h != 0 即有效
```

> zlstack 后端的 `conn_id`/`listener_id` 分片编码由 zlstack-abi 的
> `zabi.Handle`（`SHARD_SHIFT` 等）负责，不在 zlcore `HandleCodec` 中实现。

### 1.3 traits.runtime

运行时生命周期管理。

```zig
pub const Runtime = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, start, stop, getWorker, getWorkerCount, getConfig
};

pub const RuntimeBuilder = struct {
    pub fn init(allocator) RuntimeBuilder;
    pub fn withConfig(self, cfg) *RuntimeBuilder;
    pub fn withLogger(self, log) *RuntimeBuilder;
    pub fn withMetrics(self, met) *RuntimeBuilder;
    pub fn withStackType(self, st: StackType) *RuntimeBuilder;
    /// 当未指定自定义 buildFn 时，默认收敛调用 DefaultRuntime.buildDefault()
    pub fn build(self) !Runtime;
};

pub const StackType = enum { kernel, userspace };
```

### 1.4 traits.event_loop

事件循环抽象。

```zig
pub const EventLoop = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, wait, reap, post
};

pub const Event = struct {
    event_type: EventType,  // accept_ready | connected | recv_ready | send_ready | closed | err
    handle: u64,
    conn_id: u64,
    listener_id: u32,
    data: ?[]const u8,
};
```

### 1.5 traits.worker

Worker 单元抽象。

```zig
pub const Worker = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, run, stop, getEventLoop, getBufferPool, getTaskPool, getId
};
```

### 1.6 traits.buffer_pool

缓冲区池抽象。

```zig
pub const BufferPool = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, acquire, release, getStats
};

pub const BufferPoolStats = struct {
    total_buffers: usize,
    free_buffers: usize,
    used_buffers: usize,
    hit_rate: f32,
};
```

### 1.7 traits.task_pool

任务池抽象。

```zig
pub const TaskPool = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, submit, steal, getPendingCount
};

pub const Task = struct {
    id: u64,
    data: []const u8,
    callback: *const fn (*anyopaque, []const u8) void,
};
```

### 1.8 traits.config

配置管理抽象。

```zig
pub const Config = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：load, save, get, set, reload, watch
    // 便捷方法：getInt, getBool, getDurationNs
    pub const keys = struct {
        batch_size = "runtime.batch_size";
        worker_count = "runtime.worker_count";
        buffer_size = "buffer.size";
        pool_size = "buffer.pool_size";
        log_level = "log.level";
        max_conns = "limit.max_conns";
        cpu_affinity = "runtime.cpu_affinity";
        stack_type = "network.stack_type";
    };
};
```

### 1.9 traits.logger

日志抽象。

```zig
pub const Logger = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, log, flush, setLevel
};

pub const LogLevel = enum { debug, info, warn, err, fatal };
```

### 1.10 traits.resource_limit

资源限制抽象。

```zig
pub const ResourceLimit = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, setMaxConnections, setMaxMemory, setMaxCpuPercent,
    //       checkConnection, checkMemory, checkCpu
};
```

### 1.11 traits.crypto

加密原语抽象。

```zig
pub const Crypto = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // AEAD: aeadInit, aeadEncrypt, aeadDecrypt, aeadDeinit
    // Hash: hashInit, hashUpdate, hashFinal, hashDeinit
    // HMAC: hmacInit, hmacUpdate, hmacFinal, hmacDeinit
    // HKDF: hkdfExtract, hkdfExpand
    // Key Exchange: keyExchangeGenerate, keyExchangeCompute
    // Utility: randomBytes
};

pub const AeadAlgorithm = enum { aes_128_gcm, aes_256_gcm, chacha20_poly1305 };
pub const HashAlgorithm = enum { sha256, sha384, sha512 };
pub const KeyExchangeAlgorithm = enum { x25519, p256, p384 };
```

### 1.12 traits.tls

TLS 协议抽象。

```zig
pub const Tls = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, newServer, newClient, getSession, saveSession, clearSessions
};

pub const TlsConfig = struct {
    crypto: crypto.Crypto,
    cert_file, key_file, ca_file: ?[]const u8,
    min_version, max_version: TlsVersion,
    cipher_suites: []const CipherSuite,
    alpn_protocols: ?[]const []const u8,
    session_timeout: u32, max_sessions: usize,
    enable_0rtt: bool, max_early_data: u32,
};

pub const TlsVersion = enum { tls_1_2, tls_1_3 };
pub const CipherSuite = enum {
    tls_aes_128_gcm_sha256,
    tls_aes_256_gcm_sha384,
    tls_chacha20_poly1305_sha256,
    tls_sm4_gcm_sm3,               // 国密套件（GB/T 38636-2020 扩展）
    tls_mlkem768_x25519_sha256,    // 后量子混合套件 (X25519 + ML-KEM-768)
};
```

> 国密套件能力边界（源码注释明示）：仅记录层 SM4-GCM（GB/T 32907）落地，握手签名仍为 ECDSA P-256 内置证书（非 SM2）、KDF/摘要沿用 SHA-256（非 SM3），与严格 GB/T 38636 实现对端不互通，仅限内部闭环。

**实现现状（`impl/tls/sw_engine.zig`）**：只有服务端 `newServer` 是完整实现（含客户端 Finished 强制校验）；
`newClient` 返回 `error.TlsClientUnsupported`，`getSession`/`saveSession`/`clearSessions` 为显式 no-op，
`enable_0rtt`/`max_early_data` 字段未实现。0x1302（AES-256-GCM-SHA384）全链路使用 SHA-384 KDF 与 48 字节 Finished，
其余套件使用 SHA-256；`cert_file`/`key_file` 可通过 `TlsConfig` 注入，未配置时回退内置自签证书（仅联调）。

### 1.13 traits.metrics

指标采集抽象。

```zig
pub const Metrics = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：counterInc, gaugeSet, histogramRecord, getSnapshot
};

pub const StatsCollector = struct {
    pub fn register(name, source) void;
    pub fn collectAll(allocator) ![]const MetricFamily;
};

pub const MetricFamily = struct { name, help, type: MetricType, metrics: []const MetricSample };
pub const MetricType = enum { counter, gauge, histogram };
pub const MetricSample = struct { value: f64, labels: []const Label };
```

## 2. impl 实现

### 2.1 impl.socket 后端路由

编译时选择的 Socket 实现：

```zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

无论是 POSIX 还是 zlstack 后端，均完全实现 23 项 `isSocketApi` 契约，支持无感知切换。

### 2.2 POSIX Socket 实现特性

- **内核非阻塞系统调用**：使用原生 epoll、`accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)`、futex 同步。
- **Zig 0.16 地址模型**：使用 `PosixAddress` 联合体兼容 IPv4（`sockaddr.in`）与 IPv6（`sockaddr.in6`），提供零堆分配解析器 `parseIpv4Opt`/`parseIpv6Opt`。
- **HandleCodec**：对 connection/listener 句柄编解码，携带 `shard_id` 与 `generation` 避免冲突。

### 2.3 zlstack 后端实现特性

- **UDS + 共享内存 IPC**：通过 SOCK_SEQPACKET 与 zlstack 交互控制面，通过 HugePage SPSC ring 完成数据面高速收发。
- **真正的零拷贝**：`recvZcTcp` 直接借出 SHM RX ring 中的报文 slice，使用完毕通过 `releaseZcBuffer` 归还环形游标。

## 3. 工具模块

| 模块 | 关键类型 | 说明 |
|------|----------|------|
| `cpu_affinity` | `pinThreadToCore(core_id)` | 线程绑定 CPU 核心 |
| `shared_state` | `GenericGlobalState(WorkerType)` | 缓存行对齐的全局状态 |
| `cache_align` | `CacheAligned(T)` | 缓存行对齐包装 |
| `ring_buffer` | `SpscRing(T, capacity)` | 无锁 SPSC 环形队列 |
| `conn_pool` | `TcpConnPool(T)` | TCP 连接池 |
| `file_cache` | `FileCache` | mmap 文件缓存 |
| `logger_thread` | `LoggerManager` | 专用日志线程 |
| `mutex` | `Mutex` | 自旋锁 |
| `prometheus` | `renderPrometheus()` / `renderToBuffer()` | Prometheus 文本格式导出（适配 `traits.metrics.MetricFamily`，Zig 0.16 泛型 Writer 零二次拷贝） |
| `secure_random` | `getRandomBytes(buf)` | 密码学安全随机字节（`getrandom`，失败返回 `error.RandomFailed`） |
| `timer_wheel` | `TimerWheel` / `TimerNode` | 4 层分层时间轮，每层 256 槽，O(1) 超时增删与到期触发 |
| `swallowed` | `Site` / `note()` / `count()` | 热路径"被迫吞掉的错误"统一原子计数点（含 `epoll_register` 共 6 类，编译期断言 ≤ 8 槽位） |

## 4. 错误码

v1 ABI 错误码唯一真相源为 zlstack-abi 的 `zabi.Error`（`enum(c_int)`，0 为
SUCCESS、负数为错误码，值永不复用、只 append）。变体共 14 个：
`SUCCESS`、`WOULD_BLOCK(-1)`、`BAD_FD(-2)`、`NO_MEMORY(-3)`、`INVALID(-4)`、
`NOT_SUPPORTED(-5)`、`BACKEND_UNAVAILABLE(-6)`、`CONN_RESET(-7)`、`TIMED_OUT(-8)`、
`CONN_REFUSED(-9)`、`ADDR_IN_USE(-10)`、`CLOSED(-11)`、`BUFFER_TOO_SMALL(-12)`、
`UNKNOWN(-99)`。

zlstack 后端 IPC 响应状态到 Zig 错误的映射
（[`src/backends/zlstack/ipc_client_conn.zig`](../../src/backends/zlstack/ipc_client_conn.zig) `mapIpcError`）：

```zig
pub fn mapIpcError(status: i32) anyerror {
    const err: zabi.Error = @enumFromInt(status);
    return switch (err) {
        .SUCCESS => unreachable,
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .NO_MEMORY => error.OutOfMemory,
        .INVALID => error.InvalidArgument,
        .NOT_SUPPORTED => error.NotSupported,
        .BACKEND_UNAVAILABLE => error.BackendUnavailable,
        .CONN_RESET => error.ConnectionReset,
        .TIMED_OUT => error.TimedOut,
        .CONN_REFUSED => error.ConnectionRefused,
        .ADDR_IN_USE => error.AddressInUse,
        .CLOSED => error.Closed,
        .BUFFER_TOO_SMALL => error.BufferTooSmall,
        .UNKNOWN => error.Unknown,
    };
}
```