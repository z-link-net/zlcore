# 03 · 架构总览

## 三层结构

```
上层应用（zlwebserver 等）
        │ 应用只依赖 zlcore 暴露的门面命名空间（impl.socket / protocols.udp / zabi / quic）
        │ zlquic 不是 zlcore 的使用方；其 Provider 由 zlcore 实现并注入
        ▼
┌─ traits/ ───────────────── 契约层：12 项接口定义，接口面唯一真相源 ─┐
│  socket runtime event_loop worker buffer_pool task_pool      │
│  config logger resource_limit crypto tls metrics             │
└──────────────┬───────────────────────────────┬───────────────┘
               ▼                               ▼
┌─ 实现层 ────────────────────────────────────────────────────┐
│ impl/posix      epoll + 原生系统调用后端（默认）              │
│ backends/zlstack  UDS 控制面 + HugePage SHM 数据面后端        │
│ impl/tls        纯 Zig TLS 1.3 软引擎（RFC 8446/国密/后量子） │
│ impl/quic       QUIC 三大 Provider 适配层                     │
│ impl/default    mock/dummy 实现（测试与原型）                 │
│ impl/kernel     epoll 虚表实验（已废弃，默认不编译）          │
│ protocols/udp   UDP 协议门面（re-export + inline 转发）       │
│ utils/          无锁环、时间轮、亲和性、Prometheus 等         │
└──────────────┬───────────────────────────────────────────────┘
               ▼
┌─ 外部契约面 ────────────────────────────────────────────────┐
│ zlstack-abi（v1 ABI：Handle/Error/EventType/IPC/SHM 布局）    │
│ zlquic（默认 engine=native，hybrid 可选；依赖方向反转，Provider 由 zlcore 注入）│
└──────────────────────────────────────────────────────────────┘
```

## 目录地图（src/）

```
src/
├── lib.zig                 # 根导出面：traits/impl/protocols/utils/zabi/quic 命名空间
├── traits/                 # 12 契约（详见 05/06 页）
├── impl/
│   ├── posix/socket.zig    # POSIX 后端（23 项契约 + 契约外能力）
│   ├── tls/                # sw_engine / tls_handshake / tls_record / tls_cert / sm_crypto / custom_bio
│   ├── quic/               # quic_crypto / quic_transport / quic_tls_handshake
│   ├── default/            # DefaultRuntime/EventLoop/Worker/BufferPool/TaskPool/Config/Logger/
│   │                       #   ResourceLimit/Metrics/Crypto（default_crypto.zig）
│   └── kernel/             # KernelEventLoop/KernelBufferPool（已废弃）
├── backends/zlstack/       # 16 个子模块（详见 09 页模块地图）
├── protocols/udp.zig       # UDP 门面（详见 11 页）
├── utils/                  # 12 个工具模块（详见 12 页）
└── zlstack_backend_tests.zig # 传输契约测试根（fake provider + SHM fixture）
```

## 依赖拓扑

```
zlcore
├── zlstack-abi（编译时依赖，build.zig.zon 本地路径 ../zlstack-abi）
│   └── 提供：Handle, Error, EventType, Config, ipc/shm_pool 布局类型, TlsCryptoInfo
├── zlquic（编译时依赖，本地路径 ../zlquic，engine 默认 native、hybrid 可选）
│   └── zlcore 实现其 CryptoProvider / TransportProvider / TlsHandshakeProvider 并注入
├── traits/（自包含，仅依赖 zlstack-abi 类型）
├── impl/（依赖 traits/ + utils/）
├── backends/zlstack/（依赖 traits/ + zlstack-abi + utils/；extern 符号链接时由 zlstack 提供）
├── utils/（仅依赖 std）
└── protocols/（编译期 re-export posix 或 zlstack 后端）
```

**边界禁则**（ci_gate Step 2 静态审计强制）：zlcore 禁止 `@import("zlink")`——
基座层不依赖协议引擎，方向永远向下。

## lib.zig 导出面

| 命名空间 | 内容 |
|----------|------|
| `zlcore.traits.*` | 12 契约模块 |
| `zlcore.impl.socket` | **编译期后端路由**：`if (build_options.enable_zlstack) zlstack/socket else posix/socket` |
| `zlcore.impl.*` | default/posix/tls/quic 具体实现模块 |
| `zlcore.protocols.udp` | UDP 门面（上层推荐入口） |
| `zlcore.utils.*` | 工具模块 |
| `zlcore.zabi` | zlstack-abi 转出口——上层经 zlcore 间接访问 ABI 类型，保持 zlcore 为唯一外部契约面 |
| `zlcore.quic` | 三大 Provider + `zlcore.quic.zlquic`（转出引擎本身，上层无需单独声明 zlquic 依赖） |

## 事件类型：唯一真相源

zlcore 内部**不再定义独立镜像枚举**——`traits.socket.SocketEvent.typ` 与
`traits.event_loop.EventType` 均直接使用 `zabi.EventType`
（`accept_ready` / `recv_ready` / `send_ready` / `connected` / `closed` / `err` /
`udp_recv_ready` / `reset` 共 8 变体）。详见 [07 v1 ABI 速查](07-abi-v1.md)。

```zig
pub const SocketEvent = struct {
    typ: zabi.EventType,
    conn_id: ?u64 = null,
    listener_id: ?u64 = null,
    data: ?[]const u8 = null,
    data_len: usize = 0,
};
```

## 兄弟项目分工

| 项目 | 职责 | 与 zlcore 的关系 |
|------|------|------------------|
| [zlstack](../../../zlstack/) | 用户态网络栈 daemon（AF_XDP/DPDK） | zlstack 后端的对端进程；`ffi.zig` 的 extern 符号由其提供 |
| [zlstack-abi](../../../zlstack-abi/) | v1 ABI 契约层 | 编译时依赖，类型唯一真相源 |
| [zlquic](../../../zlquic/) | QUIC/HTTP3 协议逻辑 | 依赖方向反转：zlcore 引用并注入 Provider |
| [zlink](../../../zlink/) | L2-L4 协议引擎 | 禁止依赖（门禁审计） |
| [zlwebserver](../../../zlwebserver/) | HTTP 服务器 | zlcore 的上层消费者示例 |

---
> 编写依据：`src/lib.zig`、`build.zig`、`build.zig.zon`、`src/traits/socket.zig`、`scripts/ci_gate.sh` 源码核查 · 更新时间：2026-10-30
