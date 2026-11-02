# zlcore 协议抽象层与 QUIC 集成

> 文档状态：CURRENT
> 适用分支：main / dev
> 最近更新时间：2026-10-30
> 编写依据：`src/protocols/udp.zig`、`src/impl/quic/`、`src/lib.zig`、`build.zig`、`build.zig.zon` 源码核查

## 1. 设计目标：协议门面与实现解耦

zlcore 在 `impl` 之上再设一层 `protocols` 协议门面，让上层应用
（zlquic / zlwebserver）统一使用 `zlcore.protocols.*` 而不是直接触达
`zlcore.impl.*` 或 `zlcore.backends.*`，未来替换实现不影响调用方。
该约定来自 `src/lib.zig` 中 `protocols` 命名空间的注释契约。

## 2. protocols.udp — UDP 零拷贝数据报门面

[`src/protocols/udp.zig`](../../src/protocols/udp.zig) **只做类型 re-export 与接口转发，
不含任何业务逻辑**；收发实现由编译期选定的后端提供：

```zig
const backend_socket = if (build_options.enable_zlstack)
    @import("../backends/zlstack/socket.zig")
else
    @import("../impl/posix/socket.zig");
```

### 2.1 导出类型

| 类型 | 来源 | 说明 |
|------|------|------|
| `Handle` | `backend_socket.UdpHandle` | UDP 句柄；POSIX 与 zlstack 后端均为 `u64`，`0` 为无效哨兵 |
| `RecvResult` | `backend_socket.UdpRecv` | 接收结果（`n` 字节数 + `conn_id` 发送方标识 + `remote_ip`/`remote_port`） |
| `BufferView` / `ZcBuffer` | `traits.socket` / 后端 | 零拷贝缓冲视图（`ZcBuffer` 是 `BufferView` 的兼容别名） |
| `PacketBuf` | 后端（若存在）否则回退 `ZcBuffer` | 用 `@hasDecl` 探测，保持双后端可选能力 |
| `UdpDatagramView` | `traits.socket` | 结构化数据报视图：`data` + `remote_ip`/`remote_port`/`local_port` + `lease_handle` + `gso_size` |

### 2.2 转发函数（全部 `inline`，零开销）

| 函数 | 签名 | v1 契约 |
|------|------|---------|
| `open` | `(local_port: u16) !Handle` | `0` 表示失败 |
| `close` | `(handle: Handle) !void` | — |
| `sendTo` | `(handle, dst_ip: u32, dst_port: u16, data) !usize` | 返回实际发送字节数 |
| `recv` | `(handle, out: []u8) !RecvResult` | `n` = 接收字节数 |
| `recvZc` | `(handle) !ZcBuffer` | 调用方必须 `releaseZcBuffer`，否则租约泄漏 |
| `recvDatagramZc` | `(handle) !UdpDatagramView` | P1 结构化零拷贝接收（携带对端元数据） |
| `releaseZcBuffer` | `(zc_handle: *anyopaque) void` | 归还零拷贝租约 |

### 2.3 边界约束（门禁强制）

- 禁止 `@import("zlink")`：由 [`scripts/ci_gate.sh`](../../scripts/ci_gate.sh) Step 2 静态审计，违规即门禁失败。
- 模块文件头注释明确：本模块自身不含收发实现。

## 3. QUIC 集成 — 依赖方向反转与 Provider 注入

### 3.1 依赖拓扑

依赖方向是**反转**的：zlcore 引用 zlquic（见
[`build.zig.zon`](../../build.zig.zon) 的 `.zlquic = .{ .path = "../zlquic" }`），
zlquic 不感知 zlcore 的存在。角色分工：

```
zlcore ──引用──▶ zlquic（只实现 QUIC 协议逻辑：帧/流/拥塞/连接状态机）
   │
   ├── 实现 CryptoProvider 接口    ──▶ 注入加密原语（基于 traits.crypto）
   ├── 实现 TransportProvider 接口 ──▶ 注入 UDP 传输（基于 protocols.udp）
   └── 实现 TlsHandshakeProvider   ──▶ 注入 TLS 握手（复用 impl/tls 握手栈）
```

zlquic 以 `engine = "hybrid"` 参数被引入（`build.zig` 中
`b.dependency("zlquic", .{ .engine = "hybrid" })`）。

### 3.2 三个 Provider 适配层

| 适配层 | 源文件 | 实现接口 | 底层依赖 |
|--------|--------|----------|----------|
| `zlcore.quic.crypto_provider` | [`src/impl/quic/quic_crypto.zig`](../../src/impl/quic/quic_crypto.zig) | `zlquic.crypto_provider.CryptoProvider` | `zlcore.traits.crypto`（AEAD/Hash/HMAC/HKDF） |
| `zlcore.quic.transport_provider` | [`src/impl/quic/quic_transport.zig`](../../src/impl/quic/quic_transport.zig) | `zlquic.transport_provider.TransportProvider` | `zlcore.protocols.udp` |
| `zlcore.quic.tls_handshake_provider` | [`src/impl/quic/quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) | `zlquic` 的 `TlsHandshakeProvider` | `src/impl/tls/` 握手栈 |

三者均为虚表（VTable）模式：适配结构提供 `create/destroy/provider()`，
由 zlquic 引擎初始化时注入。zlquic 通过 provider 获取能力，
不直接接触任何加密库或 socket 实现。

### 3.3 lib.zig 导出面

`zlcore.quic` 命名空间（`src/lib.zig`）额外直接转出 `@import("zlquic")`
引擎模块本身，上层可经 `zlcore.quic.zlquic` 访问协议引擎，
无需单独声明 zlquic 依赖。

### 3.4 链接防御：ngtcp2 日志回调

zlquic hybrid 引擎以 `engine=hybrid` 时无条件编入 `log_helper.c`，
该 C 文件回调 engine 侧 `pub export` 符号 `zlquic_ngtcp2_log_sink`。
Zig 懒分析下若编译单元内没有任何代码解析该导出，链接期会报
undefined symbol，因此 `src/lib.zig` 在 `test` 块与 `comptime` 块中以
`@hasDecl` 守卫显式引用一次（兼容尚无该回调的旧版 zlquic）。

## 4. zabi — v1 ABI 共享类型层的转出口

`src/lib.zig` 将 zlstack-abi 以 `zlcore.zabi` 转出：上层应用通过 zlcore
间接访问 ABI 类型（handle 编码、`EventType`、`Error`、ipc/shm_pool 结构布局），
保持 zlcore 作为唯一外部契约面，避免上层直接依赖 zlstack-abi。
zlcore 内部事件类型已不再定义独立镜像枚举——`traits.socket.SocketEvent.typ`
与 `traits.event_loop.EventType` 均直接使用 `zabi.EventType`（唯一真相源，
含 `accept_ready`…`udp_recv_ready` 与 `reset` 共 8 个变体）。
