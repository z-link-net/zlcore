# zlcore Backend Implementations

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-10-30

> 📖 Documentation navigation: [INDEX.md](INDEX.md) (Chinese master with full module map: [05_backends.md](05_backends.md))

## 1. Backend Selection

The network backend is chosen at compile time via `-Dbackend`; both candidates
pass the same 23-method `isSocketApi` contract assertion:

```zig
// build.zig
const backend = b.option(enum { posix, zlstack }, "backend", "Network backend type") orelse .posix;

// src/lib.zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

## 2. POSIX Socket Backend

[`src/impl/posix/socket.zig`](../../src/impl/posix/socket.zig) — native Linux
syscalls (epoll + non-blocking sockets), no libc networking dependency:

- Thread-local epoll instance and SPSC ready queue per worker.
- Global listener registry; optional `SO_REUSEPORT` multi-queue balancing
  (`listenOnAllShards`).
- Lock-free event classification: high bit of `epoll_event.data` marks
  listeners, low 32 bits carry the fd.
- Atomic connection state (`getState`/`setState`), no data races on
  cross-thread queries.
- Bounded futex waits: `waitForWorkerCount` uses 100 ms per `FUTEX_WAIT` within
  a 10 s total budget, so a failed worker registration cannot sleep the caller
  forever.
- Handles are `HandleCodec.encodePosixFd(fd)`: 8-bit kind tag in the high byte,
  fd in the low 56 bits; raw fds stay decodable.
- Zig 0.16 address model: `PosixAddress` union (`sockaddr.in`/`in6`) with
  allocation-free `parseIpv4Opt`/`parseIpv6Opt`.
- Beyond the contract: `peerAddr` returns the real IPv4 peer (WAF L3/L4
  identity); `getStateById`, `acceptBatch`, async connect helpers.

## 3. zlstack Backend

[`src/backends/zlstack/socket.zig`](../../src/backends/zlstack/socket.zig) is a
facade re-exporting the layered client runtime for `zlstackd`:

- **Control plane**: UDS `SOCK_SEQPACKET` with `SCM_RIGHTS` fd passing; path
  from `ZLSTACK_IPC_PATH`, default `/var/run/zlstack.sock`. Commands follow
  `zabi.ipc.IpcMsgType` (register_app, bind_port(_all), connect_req,
  accept_conn(_batch), close_conn(_batch), register_worker, bind_udp_port,
  handoff_takeover, share_umem, set_tls_crypto, ...). One in-flight sync
  command slot (atomic CAS, fail-closed with `NotConnected`).
- **Data plane**: HugePage SHM rings — RX SPMC (daemon→app), TX MPSC
  (app→daemon), plus accept/close/udp rings and per-worker `rx_sub_rings`.
  need_wakeup optimization skips `write(eventfd)` when all workers busy-poll.
- **Zero-copy**: `recvZcTcp` lends slices from the SHM RX ring
  (`releaseZcBuffer` returns the cursor); `sendLent`/`enableZeroCopyTx` lend
  UMEM directly for TX. Partial writes return byte counts POSIX-style;
  `sendBatchMulti` is fail-closed with `error.MessageTooBig` (slice requests by
  `maxSendPayload()`).
- **Runtime state machine**: `.failed` (daemon not ready, retryable) vs
  `.session_lost` (daemon died after ready; ids cascade-cleaned daemon-side, so
  recovery means process restart and `initRuntime` fails fast).
- Module map (ipc / shm / transfer / poll / event_queue / pending_rx /
  close_queue / conn / worker_epoll / control_ring / udp / stats / ffi) is in
  the Chinese master §4. `ffi.zig` declares daemon-provided `extern` symbols
  (`zlstack_reap_on`, `zlstack_drive_once`, ...), resolved at link time.

## 4. Kernel Implementations (deprecated, not compiled by default)

Requiring `-Denable_deprecated_direct=true`: KernelEventLoop (raw epoll,
128-event buffer) and KernelBufferPool (allocator-backed, no pre-allocation).
The `direct_socket` adapter is deprecated the same way (accept always
`WouldBlock`, UDP stubbed).

## 5. Default Implementations

Mocks/defaults for tests, `RuntimeBuilder` convergence and prototypes:

| Impl | Behavior |
|------|----------|
| DefaultEventLoop | `wait` sleeps, `reap` returns null, `post` no-op |
| DefaultBufferPool | mmap pool with CAS acquire/release, stats |
| DefaultConfig | in-memory StringHashMap with watch callbacks |
| DefaultLogger | level-filtered stderr output |
| DefaultResourceLimit | threshold checks, always true |
| DefaultTaskPool | lock-free bounded MPSC ring (submit/steal) |
| DefaultMetrics | atomic counter/gauge; histogram is a no-op |
| DefaultCrypto | Zig std.crypto (AEAD/Hash/HMAC/HKDF; KEX x25519 only) |
| DefaultRuntime | lifecycle management + `buildDefault()` builder convergence |
