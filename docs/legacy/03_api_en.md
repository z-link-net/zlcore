# zlcore API Reference

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-10-30

> 📖 Full contract list (23 `isSocketApi` methods, HandleCodec, error codes) is maintained in [03_api.md](03_api.md); see [INDEX.md](INDEX.md) for navigation.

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

Contract covers AEAD (AES-128/256-GCM, ChaCha20-Poly1305), Hash/HMAC
(SHA-256/384/512), HKDF extract/expand, key exchange and `randomBytes`.
The `DefaultCrypto` implementation covers everything **except** key exchange:
only `x25519` is implemented; `p256`/`p384` return
`error.UnsupportedAlgorithm`. See [07_tls_crypto.md](07_tls_crypto.md) §8.

### 1.6 traits.tls

TLS 1.3 **server-side only** in the software engine
(`impl/tls/sw_engine.zig`): `newClient` returns
`error.TlsClientUnsupported`, session cache methods are explicit no-ops
(no PSK/0-RTT), peer certificates are not parsed. Supported suites:
0x1301/0x1302/0x1303 plus national-crypto `tls_sm4_gcm_sm3` (0x00C6,
record layer only) and post-quantum `tls_mlkem768_x25519_sha256` (0xCCA8).
`TlsVersion.tls_1_2` exists in the contract but defaults are 1.3.
Full details: [07_tls_crypto.md](07_tls_crypto.md).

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

Beyond the 23-method contract (guard calls with `@hasDecl`):

```zig
pub fn recvZcTcp(conn_id: u64) !ZcBuffer;      // zlstack only
pub fn reapOnBatch(worker_id: u16, out: []SocketEvent) usize;
pub fn getStateById(conn_id: u64) ConnState;
pub fn listenOnAllShards(port: u16) !u64;
pub fn acceptBatch(listener_id: u64, max: usize, out: []u64) !usize;
pub fn peerAddr(conn_id: u64) ?PeerAddr;       // posix: real IPv4; zlstack: null (phase 1)
pub fn releaseZcBuffer(handle: *anyopaque) void;
```

`udpOpen/udpSendTo/udpRecv/recvZc/recvUdpZc` are part of the contract itself
(see the full 23-method table in [03_api.md](03_api.md) §1.1).

## 3. Error Codes

Single source of truth is `zabi.Error` from zlstack-abi (`enum(c_int)`,
0 = SUCCESS, negatives never reused, append-only): `WOULD_BLOCK(-1)`,
`BAD_FD(-2)`, `NO_MEMORY(-3)`, `INVALID(-4)`, `NOT_SUPPORTED(-5)`,
`BACKEND_UNAVAILABLE(-6)`, `CONN_RESET(-7)`, `TIMED_OUT(-8)`,
`CONN_REFUSED(-9)`, `ADDR_IN_USE(-10)`, `CLOSED(-11)`, `BUFFER_TOO_SMALL(-12)`,
`UNKNOWN(-99)`. The zlstack backend maps them to Zig errors via `mapIpcError`
(full mapping table in [03_api.md](03_api.md) §4).
