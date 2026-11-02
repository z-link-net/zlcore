# zlcore 使用指南

> 文档状态：CURRENT  
> 适用分支：main / dev  
> 最近更新时间：2026-10-30

> 📖 完整文档导航见 [INDEX.md](INDEX.md)（架构 / API / 协议与 QUIC / 后端 / 工具模块）。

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
zig build test                # 运行全量单元与集成测试（posix 与 zlstack 双后端分别统计，以 --summary all 输出为准）
zig build test --summary all  # 汇总输出每套件测试数与总通过数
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

    // init 接受一个 Config：若设置了 runtime.worker_count 会同步进内部配置
    var cfg = zlcore.impl.default_config.DefaultConfig.init(allocator);
    try runtime.init(cfg.config());

    try runtime.start(); // 幂等：重复 start 直接返回，按配置创建 Worker
    // ... 业务逻辑 ...
    runtime.stop();
}
```

### TLS 服务端（纯 Zig 软引擎）

能力边界：仅服务端；`newClient` 返回 `error.TlsClientUnsupported`，无 PSK/0-RTT。
`cert_file`/`key_file` 必须成对配置（fail-closed），未配置时回退内置自签证书（仅联调）：

```zig
const zlcore = @import("zlcore");
const tls_traits = zlcore.traits.tls;

var dc = try zlcore.impl.default_crypto.DefaultCrypto.create(allocator);
const crypto = dc.crypto();

var sw = try zlcore.impl.default_tls.SoftwareTls.create(allocator);
defer sw.destroy();

try sw.tls().init(.{
    .crypto = crypto,
    .cert_file = "server.crt",
    .key_file = "server.key",
});

var server = try sw.tls().newServer();
var in_buf: [16384]u8 = undefined;
var out_buf: [16384]u8 = undefined;

// 喂入 ClientHello，产出服务端飞行（ServerHello…Finished）
const n = try zlcore.impl.socket.recv(conn_id, &in_buf);
_ = try server.handshake(in_buf[0..n], &out_buf); // .completed 后进入 wait_client_finished
// 喂入客户端 Finished：校验通过才允许读应用数据（之前 read 返回 error.NotConnected）
const m = try zlcore.impl.socket.recv(conn_id, &in_buf);
_ = try server.handshake(in_buf[0..m], &out_buf);
const plain = try server.read(&in_buf); // established 后解密应用数据
_ = try server.write("HTTP/1.1 200 OK\r\n\r\n"); // wait_client_finished 阶段即可 0.5-RTT 写出
server.close();
// 内部细节：连接对象由 SoftwareTls.server_pool 跟踪，宿主侧通过
// releaseServer(conn) 回收（密钥材料先清零再销毁，不可复用）；
// 对外契约持有 traits.TlsServer 接口时以 close() 为终止点。
```

更多细节（套件 code、状态机、硬件卸载衔接）见 [07_tls_crypto.md](07_tls_crypto.md)。

### UDP 零拷贝门面（protocols.udp）

上层统一走 `zlcore.protocols.udp`，不直接碰 `impl`/`backends`；租约必须显式归还：

```zig
const udp = zlcore.protocols.udp;

const h = try udp.open(8443);
defer udp.close(h) catch {};

var view = try udp.recvDatagramZc(h); // UdpDatagramView：data + remote_ip/port + gso_size
handle_datagram(view.data, view.remote_ip, view.remote_port);
view.release(); // 归还 SHM/threadlocal 租约，否则泄漏

_ = try udp.sendTo(h, dst_ip, dst_port, response); // 返回实际发送字节数
```

## 运行时生命周期

```
RuntimeBuilder.init(allocator)
  │ .withConfig(cfg)
  │ .withLogger(logger)
  │ .withStackType(.kernel | .userspace)
  │ .build()
  ▼
Runtime.init(config)       // 初始化（同步外部 Config 的 worker_count）
Runtime.start()            // 启动：按配置创建 Worker（幂等，重复调用直接返回）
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
├── zlstack-abi（编译时依赖，v1 ABI 契约，build.zig.zon 本地路径 ../zlstack-abi）
│   └── 提供：Handle, Error, EventType, Config, ipc/shm_pool 布局类型
├── zlquic（编译时依赖，依赖方向反转：本地路径 ../zlquic，engine=hybrid）
│   └── zlcore 实现其 CryptoProvider / TransportProvider / TlsHandshakeProvider 并注入
├── traits/（自包含，仅依赖 zlstack-abi 类型）
├── impl/（依赖 traits/ + utils/）
├── backends/zlstack/（依赖 traits/ + zlstack-abi + utils/）
│   └── extern 函数在链接时由 zlstack 提供
├── utils/（仅依赖 std）
└── protocols/（编译期 re-export posix 或 zlstack 后端）
```

## 相关项目

- [zlstack-abi](../../../zlstack-abi/) — v1 ABI 契约层
- [zlstack](../../../zlstack/) — 用户态网络栈运行时
- [zlink](../../../zlink/) — L2-L4 协议引擎
- [zlquic](../../../zlquic/) — QUIC/HTTP3 协议
- [zlwebserver](../../../zlwebserver/) — HTTP 服务器