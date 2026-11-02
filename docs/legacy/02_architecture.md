# zlcore 架构文档

> 文档状态：CURRENT  
> 适用分支：main / dev  
> 最近更新时间：2026-10-30

> 📖 完整文档导航见 [INDEX.md](INDEX.md)。

## 1. 概述

zlcore 是 z-link-net 项目的通用运行时基座层，采用静态泛型单态化（Monomorphism）消除抽象税，为上层应用提供统一的双后端接口契约。

### 核心设计原则

- **依赖倒置**：上层依赖 traits 契约接口，不依赖具体驱动与协议引擎实现
- **零开销抽象**：弃用运行时 vtable 间接寻址，热路径采用编译期 `comptime if` 内联展开
- **编译期后端选择**：通过 `-Dbackend` 构建选项选择 POSIX 或 zlstack 网络后端
- **纯原生密码栈**：纯 Zig 实现 TLS 1.3 服务端软引擎、国密 SM4/SM3 与后量子 ML-KEM-768，支持零拷贝 BIO（不提供 TLS 客户端与会话票据）
- **缓存行对齐**：热路径数据结构强制 64 字节对齐，彻底消除多核伪共享

## 2. 静态单态化设计（Zero Abstraction Tax）

所有 Socket 交互通过编译期单态化分流：

```zig
// traits/socket.zig 定义 isSocketApi 编译期静态鸭子类型契约
// impl/posix/socket.zig 与 backends/zlstack/socket.zig 提供行为同构实现

pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

## 3. 接口层次

```
zlcore
├── traits/           # 核心契约与抽象定义
│   ├── socket.zig         # 网络套接字（isSocketApi 23 个严格签名）
│   ├── runtime.zig        # 运行时生命周期（含 RuntimeBuilder 默认工厂）
│   ├── event_loop.zig     # 事件循环契约
│   ├── worker.zig         # Worker 单元契约
│   ├── buffer_pool.zig    # 缓冲区池契约
│   ├── task_pool.zig      # 任务池契约
│   ├── config.zig         # 配置管理
│   ├── logger.zig         # 日志
│   ├── resource_limit.zig # 资源限制
│   ├── crypto.zig         # 加密原语（AEAD/哈希/HMAC/HKDF/密钥交换）
│   ├── tls.zig            # TLS 协议契约
│   └── metrics.zig        # 指标采集（Counter/Gauge/Histogram）
├── impl/             # 核心实现
│   ├── posix/             # Linux 内核 POSIX socket 实现 (epoll + 零依赖)
│   ├── tls/               # 纯 Zig 零拷贝 TLS 1.3 服务端软引擎 (RFC 8446 / SM4 / ML-KEM)
│   ├── quic/              # QUIC Crypto / Transport / TlsHandshake Provider 实现
│   ├── default/           # 默认实现（mock/dummy，含 DefaultRuntime）
│   └── kernel/            # epoll 内核包装
├── backends/         # 用户态数据面客户端
│   └── zlstack/           # 基于 UDS IPC + HugePage SPSC Sub-Ring 的极速数据面
└── utils/            # 高性能工具库（CPU亲和性、SPSC环、mmap缓存、Prometheus）
```

## 4. Socket 接口规范（isSocketApi 23 个契约方法）

| 类别 | 方法 | 签名 | 说明 |
| :--- | :--- | :--- | :--- |
| **生命周期** | `initRuntime` | `() void` | 初始化网络运行时状态 |
| | `registerWorker` | `(config: WorkerConfig) !u32` | 注册 Worker 并获取专属队列/Shard ID |
| | `unregisterWorker` | `(queue_id: u32) void` | 注销 Worker 并释放关联资源 |
| | `getWorkersCount` | `(allocator) usize` | 获取当前活跃 Worker 数量 |
| | `getQueueCount` | `(allocator) usize` | 获取当前队列总数 |
| **TCP 数据面** | `listen` | `(port: u16) !u64` | 监听 TCP 端口，返回 listener 句柄 |
| | `accept` | `(listener_id: u64) !u64` | 接受就绪连接，返回 conn_id |
| | `connect` | `(host: []const u8, port: u16) !u64` | 非阻塞发起连接 (支持 IPv4/IPv6) |
| | `send` | `(conn_id: u64, buf: []const u8) !usize` | 发送数据 |
| | `recv` | `(conn_id: u64, out: []u8) !usize` | 接收数据至外部缓冲区 |
| | `close` | `(conn_id: u64) !void` | 关闭连接并清收状态 |
| | `sendBatchMulti` | `(reqs: []const SendRequest) !usize` | 多连接批量平铺发送 |
| **事件驱动** | `waitOn` | `(worker_id: u16, timeout_ms: i32) !usize` | 等待就绪事件 |
| | `driveOnce` | `() !usize` | 非阻塞轮询并驱动事件循环单步 |
| | `driveAndPublish` | `() !usize` | 驱动并发布就绪事件 |
| | `reapOn` | `(worker_id: u16) ?SocketEvent` | 收割单个已就绪事件 |
| **UDP 数据面** | `udpOpen` | `(port: u16) !UdpHandle` | 绑定并打开 UDP 端口 |
| | `udpClose` | `(handle: UdpHandle) !void` | 关闭 UDP 端口 |
| | `udpSendTo` | `(h, dst_ip, dst_port, data) !usize` | 发送 UDP 数据报 |
| | `udpRecv` | `(handle: UdpHandle, out: []u8) !UdpRecv` | 拷贝接收 UDP 数据报 |
| **零拷贝租约** | `recvZc` | `(handle: UdpHandle) !ZcBuffer` | 零拷贝接收 UDP 数据载荷 |
| | `recvUdpZc` | `(handle: UdpHandle) !UdpDatagramView` | 结构化零拷贝接收（含对端 IP/端口/租约/GSO） |
| | `releaseZcBuffer` | `(zc_handle: *anyopaque) void` | 归还零拷贝租约槽位至底层物理池 |

### 4.2 事件类型

```zig
pub const SocketEvent = struct {
    typ: zabi.EventType,       // accept_ready | recv_ready | send_ready | closed | err | connected | udp_recv_ready | reset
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

### 7.4 跨线程可见性约定

| 数据 | 约定 |
|------|------|
| `Connection.state` | 统一 `getState()`/`setState()`（`@atomicLoad`/`@atomicStore`，monotonic）；直接字段访问仅限对象未发布时 |
| IPC 在途命令槽位 | `std.atomic.Value(usize)` + `cmpxchgStrong` 独占；响应经 `has_response` release/acquire 发布 |
| SHM TX/RX 环 | Vyukov SPSC/MPSC + 显式 acquire/release，索引为原子值 |
| 吞错计数 | `utils/swallowed.zig` 的 `std.atomic.Value(u64)`，热路径只做 `fetchAdd` |

**禁则**：跨线程读普通字段（即便 x86 上对齐访问无撕裂）在 Zig 内存模型下属 data race；
确需无锁读取时必须使用原子类型并在注释中说明内存序。

## 8. 协议抽象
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