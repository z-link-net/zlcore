# zlcore 架构文档

> 文档状态：stable  
> 适用分支：main  
> 最近更新时间：2026-07-13

## 1. 概述

zlcore 是 z-link-net 项目的通用运行时基座层，采用双轨制多态设计（动态 vtable + 静态泛型），为上层应用提供统一的接口抽象和多种后端实现。

### 核心设计原则

- **依赖倒置**：上层依赖 traits 接口，不依赖具体实现
- **双轨多态**：运行时通过 vtable 动态分发，编译期通过泛型静态分发
- **编译期后端选择**：通过 `-Dbackend` 编译选项选择网络后端
- **零开销抽象**：vtable 间接调用在热点路径中可通过泛型内联消除
- **缓存行对齐**：热路径数据结构使用 cache line 对齐防止伪共享

## 2. 双轨多态设计

### 2.1 动态多态（vtable）

所有 traits 接口使用 `ptr + vtable` 模式：

```zig
pub const Runtime = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
    pub const VTable = struct {
        init: *const fn (*anyopaque, config.Config) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        start: *const fn (*anyopaque) anyerror!void,
        stop: *const fn (*anyopaque) void,
        getWorker: *const fn (*anyopaque, usize) ?worker.Worker,
        getWorkerCount: *const fn (*anyopaque) usize,
        getConfig: *const fn (*anyopaque) config.Config,
    };
};
```

### 2.2 静态多态（comptime 泛型）

具体实现通过泛型参数在编译期选择：

```zig
// socket.zig (trait) 定义了接口契约
// impl/posix/socket.zig 和 backends/zlstack/socket.zig 提供实现

// 编译期选择：
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

## 3. 接口层次

```
zlcore
├── traits/           # 抽象接口定义
│   ├── socket.zig         # 网络套接字（11 个核心方法）
│   ├── runtime.zig        # 运行时生命周期（6 个方法 + Builder）
│   ├── event_loop.zig     # 事件循环（5 个方法）
│   ├── worker.zig         # Worker 单元（9 个方法）
│   ├── buffer_pool.zig    # 缓冲区池（6 个方法）
│   ├── task_pool.zig      # 任务池（6 个方法）
│   ├── config.zig         # 配置管理（7 个方法 + 观察者）
│   ├── logger.zig         # 日志（6 个方法）
│   ├── resource_limit.zig # 资源限制（8 个方法）
│   ├── crypto.zig         # 加密原语（AEAD/哈希/HMAC/HKDF/密钥交换）
│   ├── tls.zig            # TLS 协议（TLS 1.2/1.3）
│   └── metrics.zig        # 指标采集（Counter/Gauge/Histogram）
├── impl/             # 接口实现
│   ├── default/           # 默认实现（mock/dummy）
│   ├── kernel/            # epoll 内核实现
│   └── posix/             # POSIX socket 实现
├── backends/         # 后端实现
│   └── zlstack/           # zlstack 用户态后端
└── utils/            # 工具模块
```

## 4. Socket 接口

### 4.1 核心方法

| 方法 | 签名 | 说明 |
|------|------|------|
| `registerWorker` | `(config: WorkerConfig) !u32` | 注册 Worker，返回队列 ID |
| `unregisterWorker` | `(queue_id: u32) void` | 注销 Worker |
| `listen` | `(port: u16) !u64` | 创建 TCP 监听器 |
| `accept` | `(listener_id: u64) !u64` | 接受连接 |
| `connect` | `(host: []const u8, port: u16) !u64` | 发起连接 |
| `send` | `(conn_id: u64, buf: []const u8) !usize` | 发送数据 |
| `recv` | `(conn_id: u64, out: []u8) !usize` | 接收数据 |
| `close` | `(conn_id: u64) !void` | 关闭连接 |
| `waitOn` | `(worker_id: u16, timeout_ms: i32) !usize` | 等待事件 |
| `driveOnce` | `() !usize` | 轻量驱动 |
| `driveAndPublish` | `() !usize` | 驱动 + 发布事件 |
| `reapOn` | `(worker_id: u16) ?SocketEvent` | 收割事件 |
| `sendBatchMulti` | `(reqs: []const SendRequest) !usize` | 批量发送 |

### 4.2 事件类型

```zig
pub const SocketEvent = struct {
    typ: zabi.EventType,       // accept_ready | connected | recv_ready | send_ready | closed | err
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
    data: ?[]const u8 = null,
    data_len: usize = 0,
};
```

### 4.3 发送请求

```zig
pub const SendRequest = struct {
    conn_id: u64,
    buf: []const u8,
};
```

## 5. 实现层次

### 5.1 Default 实现

提供 mock/dummy 实现，适用于测试和原型开发：

| 实现 | 关键行为 |
|------|----------|
| `DefaultRuntime` | 管理 Worker 生命周期，分配 Worker |
| `DefaultEventLoop` | Mock：wait 时 sleep，reap 返回 null |
| `DefaultWorker` | 持有 event loop + buffer pool + task pool |
| `DefaultBufferPool` | mmap 大页内存池，CAS 原子 acquire/release |
| `DefaultConfig` | 内存 StringHashMap，支持 watch 观察者 |
| `DefaultLogger` | 级别过滤，输出到 stderr |
| `DefaultResourceLimit` | 阈值检查，始终返回 true |
| `DefaultTaskPool` | 无锁 MPSC 有界环形队列 |
| `DefaultMetrics` | 原子 Counter/Gauge，Histogram 为 no-op |
| `DefaultCrypto` | 基于 Zig stdlib 的加密实现 |

### 5.2 Kernel 实现

基于 epoll 的系统调用封装：

| 实现 | 说明 |
|------|------|
| `KernelEventLoop` | 直接 epoll 系统调用，128 事件缓冲区 |
| `KernelBufferPool` | 基于分配器的简单实现，无预分配 |

### 5.3 POSIX 实现

基于 epoll 的非阻塞 TCP socket 实现：

- 线程本地 epoll FD
- 全局监听器注册表（跨 Worker 共享）
- `SO_REUSEPORT` 支持
- futex 同步
- 直接 Linux 系统调用（无 libc 依赖）

### 5.4 zlstack 后端

通过 UDS + 共享内存与 zlstack 守护进程通信：

- **控制面**：Unix Domain Socket (SOCK_SEQPACKET) IPC
- **数据面**：大页共享内存 ring（SPMC RX, MPSC TX）
- **通知**：eventfd
- **零拷贝**：TCP 零拷贝接收（`recvZcTcp`）
- **批量操作**：批量事件收割（`reapOnBatch`）

## 6. 工具模块

| 模块 | 说明 |
|------|------|
| `cpu_affinity.zig` | CPU 亲和性绑定 |
| `shared_state.zig` | 缓存行对齐的全局原子计数器范型 |
| `cache_align.zig` | 缓存行对齐包装器 |
| `ring_buffer.zig` | 无锁 SPSC 环形队列 |
| `conn_pool.zig` | 泛型 TCP 连接池 |
| `session_pool.zig` | 泛型 QUIC 会话池 |
| `file_cache.zig` | mmap 文件缓存 |
| `logger_thread.zig` | 专用日志线程 + SPSC 队列 |
| `mutex.zig` | 自旋锁 |
| `prometheus.zig` | Prometheus 文本格式导出器 |

## 7. 设计模式

### 7.1 RuntimeBuilder

使用 Builder 模式构建运行时：

```zig
var runtime = try RuntimeBuilder.init(allocator)
    .withConfig(cfg)
    .withLogger(logger)
    .withMetrics(metrics)
    .withStackType(.kernel)  // 或 .userspace
    .build();
```

### 7.2 无锁数据结构

- `DefaultTaskPool`：MPSC 有界环形队列，CAS + commit gate
- `DefaultBufferPool`：LIFO 无锁栈，CAS acquire/release
- `SpscRing`：无锁 SPSC 环形队列，无 CAS，仅内存屏障
- `shared_state`：`fetchAdd` 原子操作

### 7.3 缓存行对齐

```zig
pub const CACHE_LINE_SIZE = 64;
pub fn CacheAligned(comptime T: type) type {
    return struct { data: T, _pad: [CACHE_LINE_SIZE - @sizeOf(T) % CACHE_LINE_SIZE]u8 };
}
```

## 8. 协议抽象

### UDP 协议

`protocols/udp.zig` 提供 UDP 协议抽象，委托给 zlstack 后端：

```zig
pub fn open(local_port: u16) !Handle;
pub fn close(handle: Handle) !void;
pub fn sendTo(handle, dst_ip, dst_port, data) !usize;
pub fn recv(handle, out) !RecvResult;
pub fn recvZc(handle) !ZcBuffer;
pub fn releaseZcBuffer(zc_handle) void;
```