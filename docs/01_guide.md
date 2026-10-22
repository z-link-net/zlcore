# zlcore 使用指南

> 文档状态：CURRENT  
> 适用分支：main / dev  
> 最近更新时间：2026-10-21

## 概述

zlcore 是 z-link-net 项目的通用运行时基座层，提供一套完整的编译期单态化与多态接口抽象（traits）及其高性能实现。它作为双后端抽象门面，为上层应用（如 HTTP 服务器 zlwebserver、QUIC 协议 zlquic）提供统一的运行时基座与零开销契约。

### 定位

- **不是** 协议引擎 — 协议处理由 zlink 负责
- **不是** 底层网卡驱动 — AF_XDP/DPDK 数据面持有由 zlstack 负责
- **是** 核心抽象层与门面 — 定义 Socket、Runtime、EventLoop、Worker、BufferPool、TaskPool、Config、Logger、Crypto、TLS、Metrics、ResourceLimit 等契约
- **是** 高性能实现集合 — 提供 POSIX socket、zlstack backend、纯 Zig TLS 1.3 软引擎、QUIC Providers 与 Default mock 实现

## 快速开始

### 环境要求

- Zig 0.16.0 或更高版本
- Linux 操作系统（推荐）
- 可选：大页内存（Hugepages）

### 构建

```bash
cd zlcore
zig build                     # 默认 posix 后端
zig build -Dbackend=zlstack   # 启用 zlstack 后端
zig build -Doptimize=ReleaseFast  # 生产优化构建
```

### 本地门禁与测试

```bash
./scripts/ci_gate.sh          # 唯一本地 Fail-Closed 门禁（双后端测试 + ReleaseFast 构建 + 边界审计）
zig build test                # 运行全量单元与集成测试 (127 项测试全部绿灯：posix 86 + zlstack 41)
zig build test -- --test-filter "buffer"  # 过滤特定测试
```

## 后端选择

zlcore 支持两种网络后端，通过 `-Dbackend` 构建选项选择：

| 后端 | 构建命令 | 说明 |
|------|----------|------|
| posix（默认） | `zig build` | 基于 epoll 的 POSIX socket 实现 |
| zlstack | `zig build -Dbackend=zlstack` | 用户态网络栈，通过 UDS + 共享内存通信 |

编译期通过 `build_options.enable_zlstack` 判断当前后端。

## 模块架构

```
zlcore
├── traits/        # 抽象接口（虚表多态）
│   ├── socket.zig       # 网络套接字操作
│   ├── runtime.zig      # 运行时生命周期
│   ├── event_loop.zig   # 事件循环
│   ├── worker.zig       # Worker 单元
│   ├── buffer_pool.zig  # 缓冲区池
│   ├── task_pool.zig    # 任务池
│   ├── config.zig       # 配置管理
│   ├── logger.zig       # 日志
│   ├── resource_limit.zig  # 资源限制
│   ├── crypto.zig       # 加密原语
│   ├── tls.zig          # TLS 协议
│   └── metrics.zig      # 指标采集
├── impl/          # 接口实现
│   ├── default/         # 默认实现（mock/dummy）
│   ├── kernel/          # epoll 内核实现
│   └── posix/           # POSIX socket 实现
├── backends/      # 后端实现
│   └── zlstack/         # zlstack 用户态后端
├── utils/         # 工具模块
│   ├── cpu_affinity.zig    # CPU 亲和性
│   ├── shared_state.zig    # 原子全局状态
│   ├── cache_align.zig     # 缓存行对齐
│   ├── ring_buffer.zig     # SPSC 环形队列
│   ├── conn_pool.zig       # TCP 连接池
│   ├── file_cache.zig      # 文件缓存
│   ├── logger_thread.zig   # 日志线程
│   ├── mutex.zig           # 自旋锁
│   └── prometheus.zig      # Prometheus 导出
└── protocols/     # 协议抽象
    └── udp.zig             # UDP 协议
```

## 接口使用示例

### 使用 Posix Socket

```zig
const std = @import("std");
const zlcore = @import("zlcore");

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    const allocator = gpa.allocator();

    // 获取 socket 实现（由构建选项决定）
    const Socket = zlcore.impl.socket;

    // 注册 Worker
    const queue_id = try Socket.registerWorker(.{
        .worker_id = 0,
        .numa_node = 0,
        .cpu_id = 0,
    });

    // 监听端口
    const listener_id = try Socket.listen(8080);

    // 事件循环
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

### 使用 Runtime 构建器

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
    // ... 业务逻辑 ...
    runtime.stop();
}
```

## 运行时生命周期

```
RuntimeBuilder.init(allocator)
  │ .withConfig(cfg)
  │ .withLogger(logger)
  │ .withStackType(.kernel | .userspace)
  │ .build()
  ▼
Runtime.init(config)       // 初始化
Runtime.start()            // 启动所有 Worker
Runtime.stop()             // 停止所有 Worker
Runtime.deinit()           // 释放资源
```

## 编译期与运行时双模多态

zlcore 支持两种多态模式：

1. **动态多态（vtable）**：traits 包中的接口类型通过 `ptr + vtable` 实现
2. **静态多态（comptime duck-typing）**：impl/backends 中的具体类型通过泛型实现

`impl.socket` 在编译时根据 `-Dbackend` 条件选择：
```zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")
else
    @import("impl/posix/socket.zig");
```

## 依赖关系

```
zlcore
├── zlstack-abi（编译时依赖，v1 ABI 契约）
│   └── 提供：Handle, Error, EventType, Config, Event, ipc 类型
├── traits/（自包含，无项目依赖）
├── impl/（依赖 traits/ + utils/）
├── backends/zlstack/（依赖 traits/ + zlstack-abi + utils/）
│   └── extern 函数在链接时由 zlstack 提供
├── utils/（仅依赖 std）
└── protocols/（依赖 backends/zlstack/）
```

## 相关项目

- [zlstack-abi](../zlstack-abi/) — v1 ABI 契约层
- [zlstack](../zlstack/) — 用户态网络栈运行时
- [zlink](../zlink/) — L2-L4 协议引擎
- [zlquic](../zlquic/) — QUIC/HTTP3 协议
- [zlwebserver](../zlwebserver/) — HTTP 服务器