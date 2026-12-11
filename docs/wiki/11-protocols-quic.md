# 11 · 协议门面与 QUIC 集成

## 1. protocols 层设计目标

zlcore 在 `impl` 之上再设一层 `protocols` 协议门面：上层应用
（如 zlwebserver）统一使用 `zlcore.protocols.*`，不直接触达
`zlcore.impl.*` 或 `zlcore.backends.*`。**zlquic 不依赖 zlcore**；它只实现协议逻辑，
UDP 传输等能力由 zlcore 通过 `TransportProvider` 注入。
该约定来自 [`src/lib.zig`](../../src/lib.zig) 中 `protocols` 命名空间的注释契约。

## 2. protocols.udp — UDP 零拷贝数据报门面

[`src/protocols/udp.zig`](../../src/protocols/udp.zig) **只做类型 re-export 与
接口转发，不含任何业务逻辑**；收发实现由编译期选定的后端提供：

```zig
const backend_socket = if (build_options.enable_zlstack)
    @import("../backends/zlstack/socket.zig")
else
    @import("../impl/posix/socket.zig");
```

### 2.1 导出类型

| 类型 | 来源 | 说明 |
|------|------|------|
| `Handle` | `backend_socket.UdpHandle` | UDP 句柄；双后端均 `u64`，`0` 为无效哨兵 |
| `RecvResult` | `backend_socket.UdpRecv` | 接收结果（`n` + `conn_id` + `remote_ip`/`remote_port`） |
| `BufferView` / `ZcBuffer` | `traits.socket` / 后端 | 零拷贝缓冲视图（`ZcBuffer` 为兼容别名） |
| `PacketBuf` | 后端（若存在），否则回退 `ZcBuffer` | `@hasDecl` 探测，保持双后端可选能力 |
| `UdpDatagramView` | `traits.socket` | 结构化视图：`data` + 对端/本端地址 + `lease_handle` + `gso_size` |

### 2.2 转发函数（全部 `inline`，零开销）

| 函数 | 签名 | 契约 |
|------|------|------|
| `open` | `(local_port: u16) !Handle` | `0` 表示失败 |
| `close` | `(handle: Handle) !void` | — |
| `sendTo` | `(handle, dst_ip: u32, dst_port: u16, data) !usize` | 返回实际发送字节数 |
| `recv` | `(handle, out: []u8) !RecvResult` | `n` = 接收字节数 |
| `recvZc` | `(handle) !ZcBuffer` | 必须 `releaseZcBuffer`，否则租约泄漏 |
| `recvDatagramZc` | `(handle) !UdpDatagramView` | P1 结构化零拷贝接收 |
| `sendTransmitBatch` | `(handle, dgrams) usize` | 返回已提交的数据报**前缀条数**，未提交的后缀归调用方 |
| `releaseZcBuffer` | `(zc_handle: *anyopaque) void` | 归还零拷贝租约 |

### 2.3 POSIX UDP GRO / GSO（2026-12）

POSIX 后端在 `src/impl/posix/` 下新增两个辅助模块，均**自动启用、无需配置**：

| 能力 | 源文件 | 行为 |
|------|--------|------|
| UDP GRO 接收 | [`udp_gro.zig`](../../src/impl/posix/udp_gro.zig) | `udpOpen`（门面 `open`）建 socket 时 `setsockopt(UDP_GRO)`；`udpRecv` 走 `recvmsg` 解析 `UDP_GRO` cmsg，输出 `UdpRecv.gso_size`（0 表示未合包）。内核不支持时 `setsockopt` 静默失败，语义回退逐包 |
| UDP GSO 发送 | [`udp_gso.zig`](../../src/impl/posix/udp_gso.zig) | `sendTransmitBatch` 先尝试 `UDP_SEGMENT`：仅对**同一目标地址、等长**的前导连续报文合批，最多 64 段、总载荷保守限制在 64KB 内；成功返回前缀条数，不适用或内核不支持（`EINVAL`/`EOPNOTSUPP`/`ENOPROTOOPT`/`EAFNOSUPPORT`）时置内部禁用标志并回退 `sendmmsg` 路径 |

注意事项：

- GRO 会改变接收边界（一次 `recv` 可能拿到多段拼接数据），消费方需按 `gso_size`
  切分；`protocols/udp.zig` 的批量测试已接受「合并或分段」两种结果。
- zlstack 后端不参与这两条路径（其批量为 SHM 环语义）。
- 段长由首报文长度决定；混合长度或混合目的地址的批次不做 GSO。

### 2.4 边界约束（门禁强制）

- 禁止 `@import("zlink")`：[`scripts/ci_gate.sh`](../../scripts/ci_gate.sh) Step 2
  静态审计，违规即门禁失败。
- 模块文件头注释明确：本模块自身不含收发实现。

## 3. QUIC 集成 — 依赖方向反转与 Provider 注入

### 3.1 依赖拓扑

依赖方向是**反转**的：zlcore 引用 zlquic
（[`build.zig.zon`](../../build.zig.zon) 的 `.zlquic = .{ .path = "../zlquic" }`），
zlquic 不感知 zlcore 的存在。zlquic 只实现 QUIC 协议逻辑
（帧/流/拥塞/连接状态机），能力全部由 zlcore 注入：

```
zlcore ──引用──▶ zlquic（engine 默认 native，hybrid 可选；build.zig 透传）
   │
   ├── 实现 CryptoProvider        ──▶ 注入加密原语（基于 traits.crypto）
   ├── 实现 TransportProvider     ──▶ 注入 UDP 传输（基于 protocols.udp）
   └── 实现 TlsHandshakeProvider  ──▶ 注入 TLS 握手（复用 impl/tls 握手栈）
```

### 3.2 三个 Provider 适配层

| 导出名 | 源文件 | 实现接口 | 底层依赖 |
|--------|--------|----------|----------|
| `zlcore.quic.crypto_provider` | [`src/impl/quic/quic_crypto.zig`](../../src/impl/quic/quic_crypto.zig) | `zlquic.crypto_provider.CryptoProvider` | `traits.crypto`（AEAD/Hash/HMAC/HKDF） |
| `zlcore.quic.transport_provider` | [`src/impl/quic/quic_transport.zig`](../../src/impl/quic/quic_transport.zig) | `zlquic.transport_provider.TransportProvider` | `protocols.udp` |
| `zlcore.quic.tls_handshake_provider` | [`src/impl/quic/quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) | `zlquic.TlsHandshakeProvider` | `src/impl/tls/` 握手栈 |

三者均为虚表（VTable）模式：适配结构提供 `create/destroy/provider()`，
由 zlquic 引擎初始化时注入；zlquic 经 provider 获取能力，
不直接接触任何加密库或 socket 实现。

QUIC 形态握手与 TLS over TCP 引擎的差异（裸握手消息、`quic key/iv/hp` 标签等）
见 [10 页](10-tls-crypto.md) §9。

### 3.3 lib.zig 导出面

`zlcore.quic` 命名空间额外直接转出 `@import("zlquic")` 引擎模块本身：
上层可经 `zlcore.quic.zlquic` 访问协议引擎，无需单独声明 zlquic 依赖。

### 3.4 链接防御：ngtcp2 日志回调

zlquic hybrid 引擎无条件编入 `log_helper.c`，该 C 文件回调 engine 侧
`pub export` 符号 `zlquic_ngtcp2_log_sink`。Zig 懒分析下若编译单元内没有
任何代码解析该导出，链接期报 undefined symbol——因此 `src/lib.zig` 在
`test` 块与 `comptime` 块中以 `@hasDecl` 守卫显式引用一次
（兼容尚无该回调的旧版 zlquic）。

## 4. zabi 转出口

`src/lib.zig` 将 zlstack-abi 以 `zlcore.zabi` 转出：上层经 zlcore 间接访问
ABI 类型（handle 编码、`EventType`、`Error`、ipc/shm_pool 布局），
zlcore 保持唯一外部契约面，避免上层直接依赖 zlstack-abi。详见 [07 页](07-abi-v1.md)。

---
> 编写依据：`src/protocols/udp.zig`、`src/impl/posix/udp_gro.zig`、`src/impl/posix/udp_gso.zig`、
> `src/impl/quic/`、`src/lib.zig`、`build.zig`、`build.zig.zon` 源码核查 · 状态：CURRENT（2026-12-11 源码核查）
