# zlcore 工具模块参考

> 文档状态：CURRENT (2026-10)  
> 适用分支：main  
> 验证门禁：`./scripts/ci_gate.sh`

## 1. cpu_affinity

将线程绑定到指定 CPU 核心。

```zig
pub fn pinThreadToCore(core_id: usize) !void;
```

## 2. shared_state

缓存行对齐的泛型全局状态。计数器：active_conns, total_requests, rx_bytes, tx_bytes, pipeline_steps, completion_* 事件数, app_send_*, response_*。

```zig
pub fn GenericGlobalState(comptime WorkerType: type) type;
```

## 3. cache_align

```zig
pub const CACHE_LINE_SIZE = 64;
pub fn CacheAligned(comptime T: type) type;
```

## 4. ring_buffer

无锁 SPSC 环形队列，容量必须为 2 的幂。

```zig
pub fn SpscRing(comptime T: type, comptime capacity: u32) type;
```

## 5. conn_pool

泛型 TCP 连接池。`TcpConnPool(T)`。

## 6. file_cache

mmap 文件缓存。`FileCache`: StringHashMap，懒加载。

## 7. logger_thread

专用日志线程，每 Worker 独立 SPSC 队列。`LogQueue = SpscRing(LogMessage, 4096)`。

## 8. mutex

自旋锁。CAS 循环 + `std.Thread.yield()`。

## 9. prometheus

Prometheus 文本格式规范导出工具，适配 Zig 0.16 泛型 I/O：
- `renderPrometheus(families: []const MetricFamily, writer: anytype) !void`: 直写目标 `Writer`，避免额外内存拷贝。
- `renderToBuffer(families: []const MetricFamily, allocator: Allocator) ![]u8`: 格式化到连续内存切片。
- 支持 `counter`, `gauge`, `histogram`（自动渲染 `+Inf`、`_sum`、`_count` 与桶标签）。

## 10. 配置键

| 键 | 说明 |
|-----|------|
| runtime.batch_size | 批处理大小 |
| runtime.worker_count | Worker 数量 |
| buffer.size | 缓冲区大小 |
| buffer.pool_size | 缓冲区池大小 |
| log.level | 日志级别 |
| limit.max_conns | 最大连接数 |
| runtime.cpu_affinity | CPU 亲和性 |
| network.stack_type | 网络栈类型 |
