# zlcore API Reference

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-07-13

## 1. Traits Interfaces

### 1.1 traits.socket

Network socket operations interface.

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

**Core Methods**:

| Method | Returns | Description |
|--------|---------|-------------|
| registerWorker(config) | !u32 | Register worker, returns queue ID |
| unregisterWorker(queue_id) | void | Unregister worker |
| listen(port) | !u64 | Listen on port |
| accept(listener_id) | !u64 | Accept connection |
| connect(host, port) | !u64 | Connect to remote |
| send(conn_id, buf) | !usize | Send data |
| recv(conn_id, out) | !usize | Receive data |
| close(conn_id) | !void | Close connection |
| waitOn(worker_id, timeout_ms) | !usize | Wait for events |
| driveOnce() | !usize | Lightweight drive |
| driveAndPublish() | !usize | Drive + publish |
| reapOn(worker_id) | ?SocketEvent | Reap event |
| sendBatchMulti(reqs) | !usize | Batch send |

### 1.2 traits.runtime

```zig
pub const Runtime = struct {
    ptr: *anyopaque,
    vtable: *const VTable,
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

### 1.3 traits.event_loop / worker / buffer_pool / task_pool

See Chinese version for full API signatures. All traits follow the ptr+vtable pattern.

### 1.4 traits.config

```zig
pub const Config = struct {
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

### 1.5 traits.crypto

Supports: AES-128/256-GCM, ChaCha20-Poly1305, SHA-256/384/512, HMAC, HKDF, X25519/P256/P384.

### 1.6 traits.tls

Supports TLS 1.2 and 1.3 with configurable cipher suites.

### 1.7 traits.metrics

Supports Counter, Gauge, and Histogram metric types with StatsCollector.

## 2. Socket Implementation

```zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

### zlstack Backend Extensions

```zig
pub fn recvZcTcp(conn_id: u64) !ZcBuffer;
pub fn releaseZcBuffer(handle: *anyopaque) void;
pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize;
pub fn getStateById(conn_id: u64) ConnState;
pub fn getWorkersCount(allocator) usize;
pub fn udpOpen(local_port: u16) !UdpHandle;
pub fn udpSendTo(handle, dst_ip, dst_port, buf) !usize;
```

## 3. Error Codes

```
error.WouldBlock | error.BadFd | error.OutOfMemory |
error.InvalidArgument | error.NotSupported |
error.BackendUnavailable | error.Unknown
```
