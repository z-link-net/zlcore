# zlcore Usage Guide

> Documentation Status: stable  
> Branch: main  
> Last Updated: 2026-10-30

> 📖 Documentation navigation: [INDEX.md](INDEX.md) (Chinese master: [01_guide.md](01_guide.md))

## Overview

zlcore is the universal runtime base layer for the z-link-net project. It provides a complete set of polymorphic interface abstractions (traits) with multiple implementations. It sits above the zlstack protocol engine, providing a unified runtime abstraction for upper-layer applications (HTTP servers, QUIC protocols, etc.).

### Positioning

- **Not** a protocol engine — protocol processing is handled by zlink
- **Not** a high-performance backend — AF_XDP/DPDK is handled by zlstack
- **Is** an interface abstraction layer — defines Socket, Runtime, EventLoop, Worker, BufferPool, TaskPool, Config, Logger, Crypto, TLS, Metrics, ResourceLimit
- **Is** an implementation collection — provides Default (mock), Kernel (epoll), POSIX socket, and zlstack backend

## Quick Start

### Requirements

- Zig 0.16.0 or newer
- Linux recommended
- Optional: Hugepages

### Build

```bash
cd zlcore
zig build                        # default posix backend
zig build -Dbackend=zlstack     # enable zlstack backend
```

### Run Tests

```bash
zig build test
zig build test -- --test-filter "buffer"
```

## Backend Selection

zlcore supports two network backends via the `-Dbackend` build option:

| Backend | Build Command | Description |
|---------|---------------|-------------|
| posix (default) | `zig build` | epoll-based POSIX socket implementation |
| zlstack | `zig build -Dbackend=zlstack` | User-space netstack via UDS + shared memory |

## Interface Usage Example

### Using Posix Socket

```zig
const std = @import("std");
const zlcore = @import("zlcore");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    const allocator = gpa.allocator();

    const Socket = zlcore.impl.socket;

    const queue_id = try Socket.registerWorker(.{
        .worker_id = 0, .numa_node = 0, .cpu_id = 0,
    });

    const listener_id = try Socket.listen(8080);

    while (true) {
        _ = try Socket.waitOn(0, 100);
        while (Socket.reapOn(0)) |ev| {
            switch (ev.typ) {
                .accept_ready => {
                    const conn = try Socket.accept(ev.listener_id.?);
                    _ = conn;
                },
                .recv_ready => {
                    var buf: [4096]u8 = undefined;
                    const n = try Socket.recv(ev.conn_id.?, &buf);
                    _ = try Socket.send(ev.conn_id.?, buf[0..n]);
                },
                .closed => try Socket.close(ev.conn_id.?),
                else => {},
            }
        }
    }
}
```

### Using Runtime Builder

```zig
const std = @import("std");
const zlcore = @import("zlcore");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    const allocator = gpa.allocator();

    var runtime = try zlcore.traits.runtime.RuntimeBuilder.init(allocator)
        .withStackType(.kernel)
        .build();
    defer runtime.deinit();

    try runtime.start();
    // ... business logic ...
    runtime.stop();
}
```

## Runtime Lifecycle

```
RuntimeBuilder.init(allocator)
  | .withConfig(cfg)
  | .withLogger(logger)
  | .withStackType(.kernel | .userspace)
  | .build()
  v
Runtime.init(config)       // Initialize
Runtime.start()            // Start all workers
Runtime.stop()             // Stop all workers
Runtime.deinit()           // Release resources
```

## Dependency Graph

```
zlcore
+-- zlstack-abi (compile-time dep, v1 ABI contract)
|   +-- Provides: Handle, Error, EventType, Config, Event, ipc types
+-- traits/ (self-contained, no external deps)
+-- impl/ (depends on traits/ + utils/)
+-- backends/zlstack/ (depends on traits/ + zlstack-abi + utils/)
|   +-- extern functions linked from zlstack at link time
+-- utils/ (std only)
+-- protocols/ (depends on backends/zlstack/)
```

## Related Projects

- [zlstack-abi](../../../zlstack-abi/) — v1 ABI contract layer
- [zlstack](../../../zlstack/) — User-space netstack runtime
- [zlink](../../../zlink/) — L2-L4 protocol engine
- [zlquic](../../../zlquic/) — QUIC/HTTP3 protocol
- [zlwebserver](../../../zlwebserver/) — HTTP server