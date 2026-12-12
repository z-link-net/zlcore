# 13 · 扩展指南

## 1. 新增一个 Socket 后端

zlcore 的后端是**编译期单态化**的模块（非虚表），接入新后端的最小清单：

1. **实现 23 项契约**：新建 `src/backends/<name>/socket.zig`，逐一对齐
   [`traits/socket.zig`](../../src/traits/socket.zig) 的签名——
   清单见 [05 页](05-socket-api.md) §2。注意两个弹性点：
   - `initRuntime` 允许 `() void` 或 `() !void`（恒成功后端选 `void`）；
   - `udpRecv` 的返回 payload 类型（`UdpRecv`）由后端自定义，
     契约只锁参数 `(UdpHandle, []u8)` 与可失败性。
2. **通过编译期断言**：`isSocketApi(T)` 逐参数比对类型与返回形态，
   helper 为 `hasFn`/`hasFallibleFn`/`hasFallibleAny`/`hasVoidOrFallibleVoid`——
   同名不同签名会直接编译失败。
3. **接入路由**：`build.zig` 增加 `-Dbackend` 枚举值与 `build_options` 开关，
   `src/lib.zig` 的 `impl.socket` 路由与 `src/protocols/udp.zig` 的
   `backend_socket` 选择各加一个分支。
4. **可选能力显式声明**：`getStateById`/`peerAddr`/`reapOnBatch` 等契约外
   能力按需实现；调用方一律 `@hasDecl` 守卫，后端可以不提供。
5. **补测试**：仿 `socket_test.zig` 写后端单测；若涉及跨进程共享结构，
   **必须**写 ABI layout 字段偏移断言测试（仿 `abi_layout_test.zig`）。

## 2. 新增 TLS / Crypto Provider

- **替换密码原语**：实现 `traits.crypto.Crypto` 虚表
  （AEAD/Hash/HMAC/HKDF/KeyExchange/randomBytes），在 `TlsConfig.crypto`
  注入即可——`sw_engine` 全部密码操作经该契约走，参考
  [`default_crypto.zig`](../../src/impl/default/default_crypto.zig) 的
  union 上下文封装（零额外分配）。
  注意当前覆盖度基线：KeyExchange 仅 x25519（见 [10 页](10-tls-crypto.md) §8）。
- **替换 TLS 引擎**：实现 `traits.tls.Tls`/`TlsServer` 虚表
  （`init/newServer/handshake/read/write/close`），保持握手状态机语义
  （Finished 校验前只写不读，0.5-RTT 边界见 [10 页](10-tls-crypto.md) §3）。
- **新增密码套件**需同时改动三处：`traits.tls.CipherSuite`（枚举）、
  `tls_record.CipherSuite`（u16 code + 密钥长度 + 哈希路由
  `hashKindFor`）、`sm_crypto`/`default_crypto` 的原语实现；
  如需硬件卸载，还要扩展 `NegotiatedKeys.toAbiCryptoInfo` 的
  `zabi.TlsCryptoInfo` cipher_type 映射（ABI 侧只 append）。

## 3. 为 zlquic 注入自定义 Provider

zlquic 的能力全部经虚表 Provider 注入（[11 页](11-protocols-quic.md) §3）。
替换任一能力时，实现对应接口（`create/destroy/provider()`）并在引擎初始化时
注入即可，不需要修改 zlquic；三件套：
`CryptoProvider`（基于 traits.crypto）、`TransportProvider`（基于 protocols.udp）、
`TlsHandshakeProvider`（QUIC 形态握手：裸消息 + `quic key/iv/hp` 标签）。

## 4. 必须遵守的工程红线（门禁拦截或评审打回）

| 红线 | 强制手段 |
|------|----------|
| 禁止 `@import("zlink")`（基座不依赖协议引擎） | ci_gate Step 2 静态审计 |
| 热路径禁止 `catch {}` 静默吞错 | 规范 + `utils/swallowed.note` 留痕 |
| 跨线程读写普通字段（data race） | 规范：必须原子类型 + 内存序注释 |
| 新增/改动文件格式漂移 | ci_gate Step 1 `zig fmt --check` |
| 双后端任一测试或 ReleaseFast 构建失败 | ci_gate Step 3-5 fail-closed |
| 把 ABI 枚举值改了又删 / 复用旧值 | zlstack-abi "只 append、值永不复用"约定 |
| 敏感材料（密钥/nonce）不清零直接释放 | volatile 逐字节 wipe（仿 `Sm4Gcm.Ctx.wipe`） |

## 5. 文档同步义务

改动契约面（traits / ABI / 后端能力表）时同步更新本 Wiki 对应页：
[05](05-socket-api.md)（契约与句柄）/ [06](06-trait-catalog.md)（trait 全集）/
[07](07-abi-v1.md)（ABI 表）/ [08](08-backend-posix.md)、[09](09-backend-zlstack.md)
（后端差异）/ [10](10-tls-crypto.md)（套件表）。
文档规范：基于源码核查撰写、链接指向真实文件、数字（方法数/变体数/容量）与
代码一致、不硬编码会漂移的测试计数。

---
> 编写依据：`src/traits/socket.zig`（isSocketApi helper 与断言逻辑）、`build.zig`、
> `scripts/ci_gate.sh`、`src/impl/tls/`、`src/impl/quic/` 源码核查 · 更新时间：2026-10-30
