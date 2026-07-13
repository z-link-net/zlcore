# zlcore Backend Implementations

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-07-13

## 1. Backend Selection

```zig
const backend = b.option(enum { posix, zlstack }, "backend", "Network backend type") orelse .posix;
```

## 2. POSIX Socket Backend

epoll-based non-blocking TCP socket using direct Linux syscalls:

- Thread-local epoll FD per worker
- Global listener registry (SO_REUSEPORT)
- futex synchronization

## 3. zlstack Backend

Communicates with zlstack daemon via UDS + shared memory:

- Control plane: UDS SOCK_SEQPACKET IPC
- Data plane: Hugepage shared memory rings (SPMC RX, MPSC TX)
- Notification: eventfd
- Zero-copy RX: recvZcTcp

## 4. Kernel Implementations

- KernelEventLoop: direct epoll syscalls, 128-event buffer
- KernelBufferPool: allocator-based, no pre-allocation

## 5. Default Implementations

Mock implementations for testing: DefaultEventLoop (sleep/noop), DefaultBufferPool (mmap CAS pool), DefaultConfig (in-memory KV), DefaultTaskPool (MPSC ring), DefaultCrypto (Zig stdlib), DefaultMetrics (atomic counters).
