# zlcore Utility Modules Reference

> Documentation Status: stable
> Branch: main
> Last Updated: 2026-07-13

## 1. cpu_affinity

Pin thread to CPU core. `pinThreadToCore(core_id) !void`.

## 2. shared_state

Cache-aligned generic global state with atomic counters: active_conns, total_requests, rx_bytes, tx_bytes, pipeline_steps, completion_*, app_send_*, response_*.

## 3. cache_align

CACHE_LINE_SIZE = 64. CacheAligned(T) wrapper to prevent false sharing.

## 4. ring_buffer

Lock-free SPSC ring buffer. Capacity must be power of 2. Methods: push, pop, isEmpty, isFull, len.

## 5. conn_pool / session_pool

Generic TcpConnPool(T) and QuicSessionPool(T). Free-stack allocation.

## 6. file_cache

mmap-based FileCache with StringHashMap and lazy loading.

## 7. logger_thread

Dedicated log thread, per-worker SPSC LogQueue (4096 capacity).

## 8. mutex

Spin mutex with CAS loop + Thread.yield.

## 9. prometheus

Prometheus text format exporter: renderPrometheus(families, writer), renderToBuffer(families, allocator).

## 10. Config Keys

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
