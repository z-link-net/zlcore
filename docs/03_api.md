# zlcore API 参考

> 文档状态：stable  
> 适用分支：main  
> 最近更新时间：2026-07-13

## 1. traits 接口

### 1.1 traits.socket

网络套接字操作接口。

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
```

**核心方法**：

| 方法 | 返回 | 说明 |
|------|------|------|
| `registerWorker(config)` | `!u32` | 注册 Worker，返回队列 ID |
| `unregisterWorker(queue_id)` | `void` | 注销 Worker |
| `listen(port)` | `!u64` | 监听端口，返回 listener_id |
| `accept(listener_id)` | `!u64` | 接受连接，返回 conn_id |
| `connect(host, port)` | `!u64` | 连接远程，返回 conn_id |
| `send(conn_id, buf)` | `!usize` | 发送数据，返回已发送字节数 |
| `recv(conn_id, out)` | `!usize` | 接收数据，返回已接收字节数 |
| `close(conn_id)` | `!void` | 关闭连接 |
| `waitOn(worker_id, timeout_ms)` | `!usize` | 等待事件，返回事件数 |
| `driveOnce()` | `!usize` | 轻量驱动（跳过 poll） |
| `driveAndPublish()` | `!usize` | 驱动并发布事件 |
| `reapOn(worker_id)` | `?SocketEvent` | 收割一个事件 |
| `sendBatchMulti(reqs)` | `!usize` | 批量发送 |

### 1.2 traits.runtime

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
    pub fn build(self) !Runtime;
};

pub const StackType = enum { kernel, userspace };
```

### 1.3 traits.event_loop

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

### 1.4 traits.worker

Worker 单元抽象。

```zig
pub const Worker = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, run, stop, getEventLoop, getBufferPool, getTaskPool, getId
};
```

### 1.5 traits.buffer_pool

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

### 1.6 traits.task_pool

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

### 1.7 traits.config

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

### 1.8 traits.logger

日志抽象。

```zig
pub const Logger = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, log, flush, setLevel
};

pub const LogLevel = enum { debug, info, warn, err, fatal };
```

### 1.9 traits.resource_limit

资源限制抽象。

```zig
pub const ResourceLimit = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    // 方法：init, deinit, setMaxConnections, setMaxMemory, setMaxCpuPercent,
    //       checkConnection, checkMemory, checkCpu
};
```

### 1.10 traits.crypto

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

### 1.11 traits.tls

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
    tls_aes_128_gcm_sha256, tls_aes_256_gcm_sha384, tls_chacha20_poly1305_sha256,
};
```

### 1.12 traits.metrics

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

### 2.1 impl.socket

编译时选择的 Socket 实现：

```zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

### 2.2 zlstack 后端特有方法

```zig
pub fn recvZcTcp(conn_id: u64) !ZcBuffer;
pub fn releaseZcBuffer(handle: *anyopaque) void;
pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize;
pub fn getStateById(conn_id: u64) ConnState;
pub fn getWorkersCount(allocator) usize;
pub fn getQueueCount(allocator) usize;
pub fn udpOpen(local_port: u16) !UdpHandle;
pub fn udpClose(handle: UdpHandle) !void;
pub fn udpSendTo(handle, dst_ip, dst_port, buf) !usize;
pub fn udpRecv(handle, out) !UdpRecv;
pub fn recvZc(handle: UdpHandle) !ZcBuffer;
```

## 3. 工具模块

| 模块 | 关键类型 | 说明 |
|------|----------|------|
| `cpu_affinity` | `pinThreadToCore(core_id)` | 线程绑定 CPU 核心 |
| `shared_state` | `GenericGlobalState(WorkerType)` | 缓存行对齐的全局状态 |
| `cache_align` | `CacheAligned(T)` | 缓存行对齐包装 |
| `ring_buffer` | `SpscRing(T, capacity)` | 无锁 SPSC 环形队列 |
| `conn_pool` | `TcpConnPool(T)` | TCP 连接池 |
| `session_pool` | `QuicSessionPool(T)` | QUIC 会话池 |
| `file_cache` | `FileCache` | mmap 文件缓存 |
| `logger_thread` | `LoggerManager` | 专用日志线程 |
| `mutex` | `Mutex` | 自旋锁 |
| `prometheus` | `renderPrometheus()` | Prometheus 导出 |

## 4. 错误码

zlstack 后端 IPC 错误映射：

```zig
fn mapIpcError(status: i32) anyerror {
    switch (err: Error) {
        .SUCCESS => unreachable,
        .WOULD_BLOCK => error.WouldBlock,
        .BAD_FD => error.BadFd,
        .NO_MEMORY => error.OutOfMemory,
        .INVALID => error.InvalidArgument,
        .NOT_SUPPORTED => error.NotSupported,
        .BACKEND_UNAVAILABLE => error.BackendUnavailable,
        .UNKNOWN => error.Unknown,
    };
}
```