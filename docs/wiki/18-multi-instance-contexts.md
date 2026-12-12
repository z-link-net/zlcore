# 多实例上下文（ZlstackContext）

本文记录 `zlcore` 从进程级单例迁移到显式 `ZlstackContext` 后的边界与决策。

## 1. 入口

```zig
const zlc = zlcore.impl.zlstack_context.ZlstackContext;

var shm_ctx: zlcore.impl.socket.shm.ShmContext = .{};
var ipc_ctx: zlcore.impl.socket.ipc.IpcContext = .{};
var rt_ctx: zlcore.impl.socket.runtime.RuntimeContext = .{};
var worker_ctx: zlcore.impl.socket.worker_epoll.WorkerContext = .{};
var conn_ctx: zlcore.impl.socket.conn.ConnTableContext = .{};
var close_ctx: zlcore.impl.socket.close_queue.CloseQueueContext = .{};
var pending_ctx: zlcore.impl.socket.pending_rx.PendingRxContext = .{};

var ctx = zlc{
    .shm_ctx = &shm_ctx,
    .ipc_ctx = &ipc_ctx,
    .runtime_ctx = &rt_ctx,
    .worker_ctx = &worker_ctx,
    .conn_ctx = &conn_ctx,
    .close_queue_ctx = &close_ctx,
    .pending_rx_ctx = &pending_ctx,
    .socket_path = "/tmp/zlstack-a.sock",
};

try zlcore.impl.socket.initRuntimeWithContext(&ctx);
// listen/accept/send/recv 使用 *WithContext 入口
zlcore.impl.socket.destroyWithContext(&ctx, true);
```

旧入口（`initRuntime` / `send` / `accept` / `waitOn` 等）继续绑定默认实例，行为不变。

## 2. 已按实例隔离的状态

- SHM 池与 UMEM 映射、lend 栈、UDP ownership 表
- 线程本地 buffer magazine（按 `ShmContext` owner 标记，跨实例自动绕过）
- IPC fd、in-flight slot、close mutex、retired primary fd、能力位、accept 轮询/批量锁
- runtime 状态、worker epoll/event 队列、连接表与本地连接缓存（缓存键含表实例）
- UDP 表、UDP lease、pending RX、close queue
- TX eventfd 唤醒集合按 fd 归属上下文
- atfork 注册表按实例登记/注销

## 3. 仍为进程级的状态

- `stats.*` 阶段化计数与 Prometheus 指标
- 测试辅助全局、旧公开入口的兼容包装

## 4. 决策：stats 保持进程级聚合

**决策**：本阶段不把 `stats.*` 拆成每实例原子计数。

理由：

1. 现有观测入口（`SocketStageSnapshot`、Prometheus）是进程级单端点，聚合计数可直接暴露，不需要调用方遍历实例。
2. 计数位于发送/接收热路径；为每个实例复制一套原子计数会增加缓存行与写入成本，而诊断价值主要来自“进程整体是否退化”。
3. 多实例故障归因可以通过连接/实例级事件（error、session_lost、accept 失败）定位，不需要把每个计数器都按实例复制。

约束：

- 新增的**实例相关状态**（如能力位、session 状态、close 原因）必须放入对应 Context，不得再新增进程级可变量。
- 按实例观测通过 `ContextMetrics` 快照实现：`socket.snapshotContextMetrics(&ctx)` 读取已有状态，`socket.aggregateContextMetrics(&contexts)` 在采集侧聚合。
- 快照只读取 per-context gauge/状态（SHM 用量、pending RX、连接数、worker/queue、能力位、session），不为同一事件维护两套热路径原子计数。
- `stats.*` 的语义保持“进程累计”，文档和指标命名不得暗示单实例。

## 5. 端到端验证

双 daemon 验证脚本见 `zlcore/scripts/multi_instance_e2e.sh`，要求：

- root + network namespace + veth + AF_XDP/bpftool
- 两个独立 `ipc_path` 的 zlstackd
- 一个使用两个 `ZlstackContext` 的探针程序

脚本默认不进入 `zig build test`，因为它依赖特权网络环境。

## 6. 性能基线（真实双 daemon）

测量方式：`zlcore/scripts/multi_instance_e2e.sh`，两个独立 zlstackd + 两个 `ZlstackContext`，1 字节应用层 ping-pong，客户端与 daemon 均使用 ReleaseFast。

| 场景 | ops | round trips/s | 平均 RTT |
| :--- | ---: | ---: | ---: |
| 串行 A/B 交替 | 2,000 | ~3.2k | ~309 us |
| 流水线（先发后收） | 2,000 | ~84.7k | ~11.8 us |
| 流水线（先发后收） | 10,000 | ~24.4k | ~40.9 us |

结论与边界：

- 串行数字主要反映应用层一次 `waitOn → send → recv` 的往返成本。
- 流水线 2k 深度可获得约 169k 消息/s（A+B 合计），是当前 harness 下的稳定吞吐点。
- 流水线 5k 资源下曾出现 `RecvTimeout`，说明深度超过约 2k 时需要额外流控/窗口调优，不能直接当作容量结论。
- 这些是端到端联调基线，不是 zlbench 正式容量报告；正式报告应固定 CPU、NUMA、NIC 与 daemon 参数。
