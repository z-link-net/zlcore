# zlcore Architecture

> Documentation Status: stable  
> Branch: main  
> Last Updated: 2026-10-30

> 📖 Documentation navigation: [INDEX.md](INDEX.md) (Chinese master: [02_architecture.md](02_architecture.md))

## 1. Overview

zlcore is the universal runtime base layer for the z-link-net project, using a dual-mode polymorphism design (dynamic vtable + static generics) to provide unified interface abstractions with multiple backend implementations.

### Core Design Principles

- **Dependency inversion**: Upper layers depend on traits interfaces, not concrete implementations
- **Dual-mode polymorphism**: Dynamic dispatch via vtable at runtime, static dispatch via generics at compile time
- **Compile-time backend selection**: `-Dbackend` build option chooses the network backend
- **Zero-cost abstraction**: vtable indirection can be eliminated through generic inlining on hot paths
- **Cache line alignment**: Hot-path data structures use cache line alignment to prevent false sharing

## 2. Dual-Mode Polymorphism

### 2.1 Dynamic Polymorphism (vtable)

All traits use the `ptr + vtable` pattern:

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

### 2.2 Static Polymorphism (comptime generics)

Concrete implementations are selected at compile time via generics:

```zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

## 3. Interface Hierarchy

```
zlcore
+-- traits/           # Abstract interface definitions
|   +-- socket.zig         # Network socket (11 core methods)
|   +-- runtime.zig        # Runtime lifecycle (6 methods + Builder)
|   +-- event_loop.zig     # Event loop (5 methods)
|   +-- worker.zig         # Worker unit (9 methods)
|   +-- buffer_pool.zig    # Buffer pool (6 methods)
|   +-- task_pool.zig      # Task pool (6 methods)
|   +-- config.zig         # Config management (7 methods + observers)
|   +-- logger.zig         # Logging (6 methods)
|   +-- resource_limit.zig # Resource limits (8 methods)
|   +-- crypto.zig         # Crypto primitives (AEAD/hash/HMAC/HKDF/key exchange)
|   +-- tls.zig            # TLS protocol (TLS 1.2/1.3)
|   +-- metrics.zig        # Metrics collection (Counter/Gauge/Histogram)
+-- impl/             # Interface implementations
|   +-- default/           # Default (mock/dummy) implementations
|   +-- kernel/            # epoll kernel implementations
|   +-- posix/             # POSIX socket implementation
+-- backends/         # Backend implementations
|   +-- zlstack/           # zlstack user-space backend
+-- utils/            # Utility modules
```

## 4. Socket Interface

### 4.1 Core Methods

| Method | Signature | Description |
|--------|-----------|-------------|
| registerWorker | `(config: WorkerConfig) !u32` | Register worker, returns queue ID |
| unregisterWorker | `(queue_id: u32) void` | Unregister worker |
| listen | `(port: u16) !u64` | Create TCP listener |
| accept | `(listener_id: u64) !u64` | Accept connection |
| connect | `(host: []const u8, port: u16) !u64` | Initiate connection |
| send | `(conn_id: u64, buf: []const u8) !usize` | Send data |
| recv | `(conn_id: u64, out: []u8) !usize` | Receive data |
| close | `(conn_id: u64) !void` | Close connection |
| waitOn | `(worker_id: u16, timeout_ms: i32) !usize` | Wait for events |
| driveOnce | `() !usize` | Lightweight drive |
| driveAndPublish | `() !usize` | Drive + publish events |
| reapOn | `(worker_id: u16) ?SocketEvent` | Reap event |
| sendBatchMulti | `(reqs: []const SendRequest) !usize` | Batch send |

### 4.2 Event Types

```zig
pub const SocketEvent = struct {
    typ: zabi.EventType,
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
    data: ?[]const u8 = null,
    data_len: usize = 0,
};
```

## 5. Implementation Layers

### 5.1 Default Implementations

Mock/dummy implementations for testing and prototyping:

| Module | Key Behavior |
|--------|-------------|
| DefaultRuntime | Manages Worker lifecycle, allocates Workers |
| DefaultEventLoop | Mock: sleep on wait, null on reap |
| DefaultWorker | Holds event loop + buffer pool + task pool |
| DefaultBufferPool | mmap hugepage pool, CAS atomic acquire/release |
| DefaultConfig | In-memory StringHashMap, supports watch observers |
| DefaultLogger | Level-filtered, output to stderr |
| DefaultResourceLimit | Threshold check, always returns true |
| DefaultTaskPool | Lock-free MPSC bounded ring queue |
| DefaultMetrics | Atomic Counter/Gauge, histogram is no-op |
| DefaultCrypto | Zig stdlib-based crypto |

### 5.2 Kernel Implementations

epoll-based system call wrappers:

| Module | Description |
|--------|-------------|
| KernelEventLoop | Direct epoll syscalls, 128-event buffer |
| KernelBufferPool | Allocator-based, no pre-allocation |

### 5.3 POSIX Implementation

epoll-based non-blocking TCP socket:

- Thread-local epoll FD
- Global listener registry (shared across workers)
- SO_REUSEPORT support
- futex synchronization
- Direct Linux syscalls (no libc dependency)

### 5.4 zlstack Backend

Communicates with zlstack daemon via UDS + shared memory:

- **Control plane**: Unix Domain Socket (SOCK_SEQPACKET) IPC
- **Data plane**: Hugepage shared memory rings (SPMC RX, MPSC TX)
- **Notification**: eventfd
- **Zero-copy**: TCP zero-copy receive (recvZcTcp)
- **Batch operations**: Batch event reaping (reapOnBatch)

## 6. Utility Modules

| Module | Description |
|--------|-------------|
| cpu_affinity.zig | CPU affinity binding via sched_setaffinity |
| shared_state.zig | Cache-aligned global atomic counter generics |
| cache_align.zig | Cache line alignment wrapper |
| ring_buffer.zig | Lock-free SPSC ring buffer |
| conn_pool.zig | Generic TCP connection pool |
| file_cache.zig | mmap-based file cache |
| logger_thread.zig | Dedicated log thread with SPSC queues |
| mutex.zig | Spin mutex |
| prometheus.zig | Prometheus text format exporter |