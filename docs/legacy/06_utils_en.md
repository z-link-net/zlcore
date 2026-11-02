# zlcore Utility Modules Reference

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-10-30

> 📖 Documentation navigation: [INDEX.md](INDEX.md) (Chinese master covering all modules in detail: [06_utils.md](06_utils.md))

All modules live under [`src/utils/`](../../src/utils) and depend only on the Zig
standard library. Export surface is defined in `src/lib.zig` (`zlcore.utils.*`).

## 1. cpu_affinity

Pin the calling thread to a core: `pinThreadToCore(core_id: usize) !void`.

## 2. shared_state

`GenericGlobalState(comptime WorkerType: type) type` — cache-line-aligned
global state. Globally atomic, 64-byte-aligned counters: `active_conns`,
`total_requests`, `rx_bytes`, `tx_bytes`; per-worker fields include
`completion_connected/recv_ready/send_ready/closed/err`, `pipeline_steps`,
`app_send_attempts/wouldblock`, `response_complete/single_send/partial_send`,
`close_completion_closed`.

## 3. cache_align

`CACHE_LINE_SIZE = 64` and `CacheAligned(T) type` wrapper to prevent false
sharing between cores.

## 4. ring_buffer

Lock-free, CAS-free SPSC ring: `SpscRing(comptime T: type, comptime capacity:
usize) type`. Capacity must be a power of two (compile error otherwise) so
indexing uses masking; head/tail pointers sit on separate cache lines.
Methods: `init`, `push` → `bool`, `pop` → `?T`, `count` → `usize`,
`pushBatch(slice) → usize`, `popBatch(out) → usize`.

## 5. conn_pool

Generic TCP connection pool: `TcpConn(T)` slot type and `TcpConnPool(T)` with
`init(allocator, capacity)`, `acquire() ?*C`, `release(conn)` (linear
duplicate-release detection prevents the same slot being pushed twice),
`deinit(allocator)`.

## 6. file_cache

mmap-backed `FileCache` (StringHashMap, lazy `getOrLoad(path)`). Content is
treated as immutable — pick up file changes by rebuilding the instance;
`deinit()` unmaps and frees keys.

## 7. logger_thread

Dedicated logger thread with a per-worker SPSC queue:
`LogQueue = SpscRing(LogMessage, 1024)`; output via Zig 0.16 `std.Io`
(`File.stdout().writer(io, buf)` + `io.sleep`), polling at 1 ms when idle.

## 8. mutex

Spin mutex wrapping `std.atomic.Mutex`: 64 `spinLoopHint()` (CPU pause)
attempts before `std.Thread.yield()` backoff, so a preempted lock holder cannot
burn an entire core; also exposes non-blocking `tryLock()`.

## 9. prometheus

Prometheus text-format exporter over `traits.metrics.MetricFamily`:
- `renderPrometheus(allocator, writer, families) !void` — streams into any
  Zig 0.16 `Writer`, no extra copies; empty `help` skips the `# HELP` line.
- `renderToBuffer(allocator, families) ![]u8` — renders into one contiguous
  buffer with a pre-sized allocation (avoids repeated growth under frequent
  scrapes).
- Counter/gauge/histogram supported (auto `+Inf` bucket, `_sum`, `_count`).

## 10. secure_random

`getRandomBytes(buf: []u8) error{RandomFailed}!void` — Linux `getrandom` with
automatic `EINTR` retry. Callers additionally zero the output and count the
failure via `swallowed.note(.crypto_random)`.

## 11. timer_wheel

Hierarchical timing wheel: 4 levels × 256 slots (`WHEEL_BITS = 8`), O(1)
insert/cancel/expire on logical ticks; already-expired nodes land in the next
slot. `TimerNode` is an intrusive doubly-linked node (`prev` points at the
upstream `next` pointer for O(1) removal) with `isRegistered()` guarding
against double registration. API: `TimerWheel.init(start_tick)`, `add`,
`remove`, `advance(now_tick)` (fires due callbacks).

## 12. swallowed

Central counters for errors that genuinely have no return channel (silent
`catch {}` is banned on hot paths by convention):
`Site = enum(u8) { event_enqueue, ipc_best_effort, zc_enable, sockopt,
epoll_register, crypto_random }` with `note`, `notePrev` (first-only logging),
`count`, `total`. Backing array is 8 atomic slots, overflow caught at compile
time.

## 13. Config Keys

| Key | Description |
|-----|-------------|
| runtime.batch_size | Batch size |
| runtime.worker_count | Worker count |
| buffer.size | Buffer size |
| buffer.pool_size | Pool size |
| log.level | Log level |
| limit.max_conns | Max connections |
| runtime.cpu_affinity | CPU affinity |
| network.stack_type | Stack type |
