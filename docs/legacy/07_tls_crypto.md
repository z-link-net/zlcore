# zlcore TLS 与密码学子系统

> 文档状态：CURRENT
> 适用分支：main / dev
> 最近更新时间：2026-10-30
> 编写依据：`src/impl/tls/`、`src/impl/default/default_crypto.zig`、`src/traits/crypto.zig`、`src/traits/tls.zig`、`src/impl/quic/quic_tls_handshake.zig` 源码核查

## 1. 总览

zlcore 内置**纯 Zig std.crypto 软件密码栈**，不依赖 OpenSSL/BoringSSL：

| 源文件 | 职责 |
|--------|------|
| [`src/traits/crypto.zig`](../../src/traits/crypto.zig) | 密码原语契约（AEAD / Hash / HMAC / HKDF / KeyExchange / Random，虚表模式） |
| [`src/traits/tls.zig`](../../src/traits/tls.zig) | TLS 协议契约（Tls / TlsServer / TlsClient / TlsConfig / CipherSuite） |
| [`src/impl/default/default_crypto.zig`](../../src/impl/default/default_crypto.zig) | 契约的默认实现（Zig std.crypto 封装，union 上下文池） |
| [`src/impl/tls/sw_engine.zig`](../../src/impl/tls/sw_engine.zig) | 零拷贝 TLS 1.3 **服务端**软引擎（落地 traits.tls 全套虚表） |
| [`src/impl/tls/tls_handshake.zig`](../../src/impl/tls/tls_handshake.zig) | RFC 8446 握手状态机：ClientHello 解析、ServerHello 飞行构造、Finished 校验 |
| [`src/impl/tls/tls_record.zig`](../../src/impl/tls/tls_record.zig) | Record 层加解密（nonce 掩码、AAD、内层 content_type） |
| [`src/impl/tls/tls_cert.zig`](../../src/impl/tls/tls_cert.zig) | 证书/凭据域：PEM/DER 解析、内置自签名 ECDSA P-256 证书 |
| [`src/impl/tls/sm_crypto.zig`](../../src/impl/tls/sm_crypto.zig) | 国密 SM3 / SM4 / SM4-GCM / SM3-HKDF 与后量子 ML-KEM-768 辅助 |
| [`src/impl/tls/custom_bio.zig`](../../src/impl/tls/custom_bio.zig) | 零拷贝内存 BIO（输入/输出），杜绝中间堆内存中转 |
| [`src/impl/quic/quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) | QUIC 形态握手（复用握手原语，产出裸握手消息） |

## 2. 支持的密码套件与哈希选择

记录层套件定义于 `tls_record.CipherSuite`（u16 code），与 `traits.tls.CipherSuite` 一一对应：

| 套件 | Code | KDF/Transcript | AEAD 密钥长度 |
|------|------|----------------|---------------|
| TLS_AES_128_GCM_SHA256 | 0x1301 | SHA-256 | 16 |
| TLS_AES_256_GCM_SHA384 | 0x1302 | **全链路 SHA-384**（HKDF/HMAC/Transcript，Finished 48 字节） | 32 |
| TLS_CHACHA20_POLY1305_SHA256 | 0x1303 | SHA-256 | 32 |
| TLS_SM4_GCM_SM3（国密） | 0x00C6 | 沿用 SHA-256（见 §4 能力边界） | 16 |
| TLS_MLKEM768_X25519_SHA256（后量子） | 0xCCA8 | SHA-256 | 16 |

哈希/KDF 路由由 `tls_handshake.hashKindFor(suite)` 决定（`HashKind = sha256 | sha384`）。

## 3. 握手状态机（sw_engine）

`SoftwareServerConn` 状态流转（`HandshakeState`）：

```
initial → (processClientHello + buildServerHelloResponseWithCreds 成功)
        → wait_client_finished → (verifyClientFinished 通过)
        → established → closed
```

关键契约（源码逐一核实）：

- **服务端飞行**：`processClientHello` → `buildServerHelloResponseWithCreds`
  产出 ServerHello / EncryptedExtensions / Certificate / CertificateVerify / Finished
  （RFC 8446 §4.4.1，CertificateVerify 为 ECDSA-P256 over 握手摘要）。
- **Client Finished 强制校验**：飞行产出后进入 `wait_client_finished`，握手密钥快照
  保存在 `hs_keys`；校验通过前 `serverRead` 一律返回 `error.NotConnected`——
  **只允许 0.5-RTT 写出**（`serverWrite` 接受 `established` 或 `wait_client_finished`
  两态，RFC 8446 §4.4.4），不允许读取应用数据。Finished 之后的剩余字节作为首批
  1-RTT 应用数据交给 read 路径解密。
- **握手超时**：`wait_client_finished` 阶段超过 **30 秒**（monotonic 时钟）返回
  `error.HandshakeTimeout` 并置 `closed`。
- **ClientHello 识别**：接受标准 Record 封装（`0x16` + ≥5 字节）或裸握手包（`0x01`）。
- **证书注入 fail-closed**：`tlsInit` 中 `cert_file`/`key_file` 必须成对出现
  （缺一返回 `error.MissingCertFile` / `error.MissingKeyFile`），加载失败即失败，
  **不静默回退内置证书**；两者都未配置时才使用内置自签名 ECDSA P-256 证书
  （`tls_cert.DEFAULT_CERT_PEM`，CN=127.0.0.1，仅供联调）。
- **能力边界（刻意为之）**：`newClient` 恒返回 `error.TlsClientUnsupported`；
  `getSession` 恒 `null`、`saveSession`/`clearSessions` 为显式 no-op（无 PSK
  会话票据缓存、无 0-RTT）；不解析对端证书，`getPeerCertificate` 恒 `null`。
- **连接对象生命周期**：`SoftwareTls.server_pool` 跟踪分配的连接；`close()` 后
  必须调用 `releaseServer()` 回收——密钥材料（`NegotiatedKeys`/`HandshakeKeys`）
  先整体清零再销毁；TLS 连接状态（nonce/seq）**不可安全复用**，对象销毁不复用。
- **Debug 桩路径**：非标准握手报文（测试桩 `"TLS13_SERVER_HELLO_OK"` 简化握手）
  **仅在 `builtin.mode == .Debug` 时可达**，Release 构建直接 `error.InvalidHandshake`。

## 4. 国密与后量子（sm_crypto）

纯 Zig 实现、无外部依赖，S-Box 经 GmSSL 交叉验证：

| 原语 | 标准 | 结构 |
|------|------|------|
| SM3 杂凑 | GB/T 32905-2016 | `Sm3.State`（update/final，digest 32B） |
| SM4 分组密码 | GB/T 33009-2016 | 单块加密/解密（逆序轮密钥） |
| SM4-GCM AEAD | GB/T 32907 | `Sm4Gcm`：key 16B / nonce 12B / tag 16B |
| SM3-HKDF | TLS 1.3 key schedule 变体 | `sm3HkdfExtract/Expand/ExpandLabel` |
| ML-KEM-768 | 后量子 KEM（封装 std.crypto `MLKem768`） | pk 1184 / sk 2400 / ct 1088 / ss 32 |

**国密能力边界（GM 定性，源码注释明示）**：`tls_sm4_gcm_sm3` 仅**记录层**
SM4-GCM 符合国密；握手签名仍为 ECDSA P-256（非 SM2）、KDF/摘要沿用 SHA-256
（非 SM3），与严格按 GB/T 38636-2020 实现的对端**无法互操作**，仅限内部闭环。

**敏感材料清零**：`Sm4Gcm.Ctx.wipe()` 等采用 volatile 指针逐字节写入，阻止编译器
将 memset 当死存储优化掉（避免轮密钥/H 残留在已释放栈帧）。

## 5. Record 层（tls_record）

严格对齐 RFC 8446 §5.1/§5.2：

- `buildNonce(iv, seq)`：12 字节 IV 与 8 字节大端序列号 XOR 掩码（`nonce[4..12] ^= seq`）。
- `encryptTls13Record` / `decryptTls13Record`：外层 `opaque_type = 0x17`、
  legacy version `0x0303`，5 字节记录头作为 AEAD AAD；密文载荷 =
  `plaintext || content_type`（内层类型还原真实语义）。
- 记录约束：最大明文 `MAX_RECORD_PAYLOAD = 16384`；过小返回
  `error.RecordTooShort` / `error.InvalidRecordHeader`，超内层缓冲返回
  `error.RecordPayloadTooLarge`，输出不足返回 `error.BufferTooSmall`。
- **P2-7 线程局部复用缓冲**：~16KB 内层缓冲为 `threadlocal`，避免每次加解密栈上
  分配；前提是每连接单 worker 的调用模型（无跨线程竞争）。

## 6. Custom Memory BIO 零拷贝

[`custom_bio.zig`](../../src/impl/tls/custom_bio.zig) 将密文读写绑定到网络层
借出的内存切片（如 zlstack SHM 环 `PacketBuf`），杜绝中转堆分配与二次拷贝：

- `ZeroCopyInputBio`：外部原始密文只读切片 + 消费游标；
- `ZeroCopyOutputBio`：输出侧对应抽象，供 `serverWrite` 直接写出记录。

## 7. 硬件 Inline TLS 卸载衔接点

`sw_engine.NegotiatedKeys` 保存协商后的对称密钥材料（write key/iv/salt +
rx/tx 序列号），`toAbiCryptoInfo(direction)` 将其转换为 zlstack-abi 的
`zabi.TlsCryptoInfo`（cipher_type 覆盖 aes_gcm_128/256、chacha20_poly1305、
sm4_gcm、mlkem768_x25519），供上层经 IPC `set_tls_crypto` 命令下发给 daemon，
开启网卡硬件 Inline TLS 卸载（见 [05_backends.md](05_backends.md) §3.3 命令表）。
`SoftwareServerConn.is_hw_offloaded` 标记卸载状态。

## 8. traits.crypto 默认实现覆盖度

`DefaultCrypto` 落地情况（虚表封装 Zig std.crypto）：

| 能力 | 覆盖 |
|------|------|
| AEAD | aes_128_gcm / aes_256_gcm / chacha20_poly1305 全实现 |
| Hash / HMAC | sha256 / sha384 / sha512 全实现（union 上下文，零额外分配） |
| HKDF | extract/expand 三哈希齐备；`HkdfSha384` 由 `Hkdf(HmacSha384)` 组合实现（std 无别名，兼容性注释在源码） |
| KeyExchange | **仅 x25519**；p256/p384 返回 `error.UnsupportedAlgorithm` |
| randomBytes | 走 `utils/secure_random`（getrandom） |

## 9. QUIC 形态握手差异

[`quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) 与 TLS over TCP
引擎共用 ClientHello 解析与 ECDHE/HKDF 原语，差异（源码文件头契约）：

- 产出 **裸握手消息**：无 TLS 记录层封装、无 ChangeCipherSpec；
- 密钥标签使用 QUIC 规范：`"quic key"` / `"quic iv"` / `"quic hp"`（含 hp 密钥）；
- Finished 校验错误面：`FinishedTooShort` / `NotFinishedMsg` / `FinishedBadLength` /
  `ClientVerifyDataMismatch`；非 ClientHello 入口返回 `error.NotClientHello`；
- 作为 `zlquic.TlsHandshakeProvider` 虚表在引擎初始化时注入（见
  [04_protocols.md](04_protocols.md) §3.2）。

## 10. 测试与验证入口

| 测试文件 | 覆盖面 |
|----------|--------|
| [`src/impl/tls/tls_test.zig`](../../src/impl/tls/tls_test.zig) | 软引擎端到端：握手飞行、Finished 校验、0.5-RTT 写限制、加解密回环 |
| [`src/impl/tls/tls_handshake.zig`](../../src/impl/tls/tls_handshake.zig) 内嵌 | 握手消息构造/解析单测 |
| [`src/impl/tls/tls_record.zig`](../../src/impl/tls/tls_record.zig) 内嵌 | Record nonce/AAD/边界错误单测 |
| [`src/impl/tls/sm_crypto.zig`](../../src/impl/tls/sm_crypto.zig) 内嵌 | SM3/SM4/SM4-GCM 标准向量、ML-KEM 封装解封装回环 |

运行：`zig build test -- --test-filter "tls"` / `"sm"`；完整门禁见
[`scripts/ci_gate.sh`](../../scripts/ci_gate.sh)。
