# 10 · TLS 与密码学子系统

zlcore 内置**纯 Zig std.crypto 软件密码栈**，不依赖 OpenSSL/BoringSSL：
TLS 1.3 服务端软引擎 + 国密 SM3/SM4/SM4-GCM + 后量子 ML-KEM-768，
并预留硬件 Inline TLS 卸载衔接点。

## 1. 模块分工

| 源文件 | 职责 |
|--------|------|
| [`src/traits/crypto.zig`](../../src/traits/crypto.zig) | 密码原语契约（AEAD/Hash/HMAC/HKDF/KeyExchange/Random，虚表） |
| [`src/traits/tls.zig`](../../src/traits/tls.zig) | TLS 协议契约（Tls/TlsServer/TlsClient/TlsConfig/CipherSuite） |
| [`src/impl/default/default_crypto.zig`](../../src/impl/default/default_crypto.zig) | 契约默认实现（std.crypto 封装，union 上下文池） |
| [`src/impl/tls/sw_engine.zig`](../../src/impl/tls/sw_engine.zig) | TLS 1.3 **服务端**软引擎（落地 traits.tls 虚表） |
| [`src/impl/tls/tls_handshake.zig`](../../src/impl/tls/tls_handshake.zig) | RFC 8446 握手状态机：ClientHello 解析、服务端飞行、Finished 校验 |
| [`src/impl/tls/tls_record.zig`](../../src/impl/tls/tls_record.zig) | Record 层加解密（nonce 掩码、AAD、内层 content_type） |
| [`src/impl/tls/tls_cert.zig`](../../src/impl/tls/tls_cert.zig) | PEM/DER 解析、内置自签 ECDSA P-256 证书、ML-DSA-65 凭据 |
| [`src/impl/tls/tls_tcp_client.zig`](../../src/impl/tls/tls_tcp_client.zig) | TLS 1.3 over TCP 客户端（阻塞式；复用 zlquic 握手，支持 ML-DSA/mTLS 客户端证书策略） |
| [`src/impl/tls/tls_tcp_client_async.zig`](../../src/impl/tls/tls_tcp_client_async.zig) | 缓冲驱动非阻塞 TLS 1.3 over TCP 客户端（`feed`/`pump`/`drain`，面向事件循环） |
| [`src/impl/tls/tls_sni.zig`](../../src/impl/tls/tls_sni.zig) | ClientHello SNI 解析（返回输入缓冲内 host_name 切片） |
| [`src/impl/tls/tls_client_auth.zig`](../../src/impl/tls/tls_client_auth.zig) | mTLS 服务端原语：`CertificateRequest` 构造与 `verifyClientAuthAndFinished`（客户端证书/证书验证/Finished 校验） |
| [`src/impl/tls/sm_crypto.zig`](../../src/impl/tls/sm_crypto.zig) | 国密 SM3/SM4/SM4-GCM/SM3-HKDF 与 ML-KEM-768 辅助 |
| [`src/impl/tls/custom_bio.zig`](../../src/impl/tls/custom_bio.zig) | 零拷贝内存 BIO |
| [`src/impl/quic/quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) | QUIC 形态握手（裸握手消息） |

## 2. 密码套件与哈希选择

记录层套件定义于 `tls_record.CipherSuite`（u16 code），与 `traits.tls.CipherSuite` 一一对应：

| 套件 | Code | KDF/Transcript | AEAD 密钥 |
|------|------|----------------|-----------|
| TLS_AES_128_GCM_SHA256 | 0x1301 | SHA-256 | 16 |
| TLS_AES_256_GCM_SHA384 | 0x1302 | **全链路 SHA-384**（HKDF/HMAC/Transcript，Finished 48B） | 32 |
| TLS_CHACHA20_POLY1305_SHA256 | 0x1303 | SHA-256 | 32 |
| TLS_SM4_GCM_SM3（国密） | 0x00C6 | 沿用 SHA-256（§4 能力边界） | 16 |
| TLS_MLKEM768_X25519_SHA256（后量子） | 0xCCA8 | SHA-256 | 16 |

哈希/KDF 路由由 `tls_handshake.hashKindFor(suite)` 决定（`HashKind = sha256 | sha384`）。

## 3. 握手状态机（sw_engine）

```
initial → (processClientHello + buildServerHelloResponseWithCreds 成功)
        → wait_client_finished → (verifyClientFinished 通过)
        → established → closed
```

逐条源码核实的契约：

- **服务端飞行**：产出 ServerHello / EncryptedExtensions / Certificate /
  CertificateVerify / Finished（RFC 8446 §4.4.1；CertificateVerify 由
  `CertificateCredentials` 选择 ECDSA P-256 或 ML-DSA-65 over 握手摘要）。
- **ML-DSA 能力边界**：支持单张自签、自签 CA 链、叶+中间 CA+根 CA 链；
  支持 OCSP staple 加载/发送/校验（含 delegated responder）、CRL 吊销校验与
  OCSPRequest 构建/校验；真实/公共 CA 根、CT 与在线 OCSP 传输未实现；
  `notBefore`/`notAfter` 已校验。
- **Client Finished 强制校验**：飞行产出后进入 `wait_client_finished`，
  握手密钥快照存 `hs_keys`；校验通过前 `serverRead` 一律 `error.NotConnected`——
  **只允许 0.5-RTT 写出**（`serverWrite` 接受 `established` 或
  `wait_client_finished` 两态，RFC 8446 §4.4.4），不允许读应用数据。
  Finished 后剩余字节作为首批 1-RTT 应用数据交给 read 路径解密。
- **握手超时**：`wait_client_finished` 超 **30 秒**（monotonic 时钟）返回
  `error.HandshakeTimeout` 并置 `closed`。
- **ClientHello 识别**：接受标准 Record 封装（`0x16` + ≥5 字节）或裸握手包（`0x01`）。
- **证书注入 fail-closed**：`cert_file`/`key_file` 必须成对（缺一返回
  `error.MissingCertFile`/`error.MissingKeyFile`），加载失败即失败，**不静默回退**；
  两者都不配置才用内置自签 ECDSA P-256 证书（`tls_cert.DEFAULT_CERT_PEM`，
  CN=127.0.0.1，仅联调）。
- **客户端能力**：`traits.tls.newClient` 由 `impl.tls_client` 提供阻塞式客户端，
  `connect(host, port, out)` 在内部完成 TCP 连接与完整 TLS 1.3 握手，返回 `completed`；
  支持 `ca_file`、`verify_tls`、ALPN 与 `allow_mldsa`/`require_ocsp`/`crl_file` 证书策略；
  OCSP 支持 issuer 直签与 delegated responder。**mTLS/SNI 能力边界（2026-12-31 核查）**：
  客户端侧支持 `ClientAuth` 证书响应；服务端原语 `tls_client_auth.appendCertificateRequest` /
  `verifyClientAuthAndFinished` 已由 zlwebserver TLS 引擎消费
  （`zlwebserver/src/protocol/tls/tls_engine_handshake.zig` 在 `client_auth_required` 时
  追加 CertificateRequest 并校验客户端 Certificate/CertificateVerify/Finished），
  QUIC 握手亦有对应 `verifyClientAuthFlight` 路径；SNI 由 `tls_sni.zig` 解析写入
  `HandshakeKeys.sni`，zlwebserver TCP/TLS 与 QUIC provider 按 SNI 选择证书
  （`acquireCredentialsForHost` / `quic_cert_provider`）。**zlcore 独立 `sw_engine`
  （SoftwareTls 服务端）仍未接入 mTLS 校验与 SNI 证书选择**（仅调用
  `verifyClientFinished`），使用该内置服务端时不能视为端到端 mTLS/SNI 已完成。
  仍不支持 PSK/0-RTT 与会话票据缓存；`getSession` 恒 `null`、
  `saveSession`/`clearSessions` 显式 no-op。服务端 `getPeerCertificate` 恒 `null`。
- **连接对象生命周期**：`SoftwareTls.server_pool` 跟踪；`close()` 后须
  `releaseServer()` 回收——密钥材料（`NegotiatedKeys`/`HandshakeKeys`）先整体
  清零再销毁；nonce/seq 状态不可安全复用，对象销毁不复用。
- **测试桩显式门控**：非标准握手报文（简化握手 `"TLS13_SERVER_HELLO_OK"`）与
  Record 层无 AAD 兜底路径均由构建选项 `-Denable_tls_test_stub`（默认 **false**，
  fail-closed）门控，**与优化模式（Debug/Release*）完全解耦**：未显式开启时
  返回 `error.InvalidHandshake` / `error.InvalidOffset` / `error.DecryptFailed`，
  任何模式的产物都不会编入桩路径；`zig build test` 内部用专用编译单元强制开启，
  测试覆盖率不受影响。生产环境严禁开启。

## 4. 国密与后量子（sm_crypto）

纯 Zig 实现、无外部依赖，S-Box 经 GmSSL 交叉验证：

| 原语 | 标准 | 结构 |
|------|------|------|
| SM3 杂凑 | GB/T 32905-2016 | `Sm3.State`（update/final，digest 32B） |
| SM4 分组密码 | GB/T 33009-2016 | 单块加密/解密（逆序轮密钥） |
| SM4-GCM AEAD | GB/T 32907 | `Sm4Gcm`：key 16B / nonce 12B / tag 16B |
| SM3-HKDF | TLS 1.3 key schedule 变体 | `sm3HkdfExtract/Expand/ExpandLabel` |
| ML-KEM-768 | 后量子 KEM（封装 std.crypto `MLKem768`） | pk 1184 / sk 2400 / ct 1088 / ss 32 |

**X25519MLKEM768 共享密钥（2026-12 变更）**：按 RFC 10024 §4.3，混合套件 0xCCA8
的共享密钥是 **64B 直接拼接 `mlkem_ss || x25519_ss`**，作为 HKDF-Extract 的 IKM；
不再先对拼接结果做 SHA-256（旧做法导致与 OpenSSL/Go 无法互通）。纯 X25519 路径仍为
32B。`HandshakeKeys.shared_secret` 定长 64B、`shared_secret_len` 记录实际长度，
服务端在 `tls_handshake.processClientHello` 中拼接，客户端拼接位于 zlquic
`src/client_tls.zig`（TLS-over-TCP 客户端复用该路径），两侧顺序一致；
`tls_handshake.zig` 内嵌测试对服务端与模拟客户端的 64B 结果做等值断言。
源码位置：`src/impl/tls/tls_handshake.zig`、`../zlquic/src/client_tls.zig`。

**国密能力边界（源码注释明示）**：`tls_sm4_gcm_sm3` 仅**记录层** SM4-GCM
符合国密；握手签名仍为 ECDSA P-256（非 SM2）、KDF/摘要沿用 SHA-256（非 SM3），
与严格按 GB/T 38636-2020 实现的对端**无法互操作**，仅限内部闭环。

**敏感材料清零**：`Sm4Gcm.Ctx.wipe()` 等用 volatile 指针逐字节写入，
阻止编译器将 memset 当死存储优化掉。

## 5. Record 层（tls_record）

严格对齐 RFC 8446 §5.1/§5.2：

- `buildNonce(iv, seq)`：12B IV 与 8B 大端序列号 XOR 掩码（`nonce[4..12] ^= seq`）。
- `encryptTls13Record`/`decryptTls13Record`：外层 `opaque_type = 0x17`、
  legacy version `0x0303`，5 字节记录头作 AEAD AAD；密文载荷 =
  `plaintext || content_type`（内层类型还原真实语义）。
- 边界：最大明文 `MAX_RECORD_PAYLOAD = 16384`；过小返回
  `error.RecordTooShort`/`error.InvalidRecordHeader`，超内层缓冲返回
  `error.RecordPayloadTooLarge`，输出不足返回 `error.BufferTooSmall`。
- **线程局部复用缓冲**：~16KB 内层缓冲为 `threadlocal`，避免每次加解密栈上分配；
  前提是每连接单 worker 的调用模型。
- **AES-GCM 密钥上下文缓存（2026-12-31）**：`TlsThreadCache` 从单槽改为 **4 路组相联 × 64 组**
  （256 项/线程，约 200 KiB/线程）有界缓存，按密钥内容查找；同请求加解密与连接切换不再
  反复失效导致重复密钥扩展；同时提供连接级 `AesGcmKeyCtx` 入口（`key_ctx_in`）供持有
  连接的调用方复用。

## 6. Custom Memory BIO 零拷贝

[`custom_bio.zig`](../../src/impl/tls/custom_bio.zig) 把密文读写绑定到网络层
借出的内存切片（如 zlstack SHM 环 `PacketBuf`），避免中转堆分配与二次拷贝：
`ZeroCopyInputBio`（外部密文只读切片 + 消费游标）与 `ZeroCopyOutputBio`
（供 `serverWrite` 直接写出记录）。

## 7. 硬件 Inline TLS 卸载衔接点

`sw_engine.NegotiatedKeys` 保存协商后的对称密钥材料（write key/iv/salt +
rx/tx 序列号）；`toAbiCryptoInfo(direction)` 转换为 zlstack-abi 的
`zabi.TlsCryptoInfo`，供上层经 IPC `set_tls_crypto` 下发 daemon，
开启网卡硬件 Inline TLS 卸载（见 [07 页](07-abi-v1.md) §3/§6）。
`SoftwareServerConn.is_hw_offloaded` 标记卸载状态。

## 8. DefaultCrypto 覆盖度

| 能力 | 覆盖 |
|------|------|
| AEAD | aes_128_gcm / aes_256_gcm / chacha20_poly1305 全实现 |
| Hash / HMAC | sha256 / sha384 / sha512 全实现（union 上下文，零额外分配） |
| HKDF | extract/expand 三哈希齐备；`HkdfSha384` 由 `Hkdf(HmacSha384)` 组合（std 无别名） |
| KeyExchange | **仅 x25519**；p256/p384 返回 `error.UnsupportedAlgorithm` |
| randomBytes | 走 `utils/secure_random`（getrandom） |

## 9. QUIC 形态握手差异

[`quic_tls_handshake.zig`](../../src/impl/quic/quic_tls_handshake.zig) 与 TLS over TCP
引擎共用 ClientHello 解析与 ECDHE/HKDF 原语，差异：

- 产出**裸握手消息**：无记录层封装、无 ChangeCipherSpec；
- 密钥标签用 QUIC 规范：`"quic key"` / `"quic iv"` / `"quic hp"`（含 hp 密钥）；
- Finished 校验错误面：`FinishedTooShort`/`NotFinishedMsg`/`FinishedBadLength`/
  `ClientVerifyDataMismatch`；非 ClientHello 入口返回 `error.NotClientHello`；
- 作为 `zlquic.TlsHandshakeProvider` 虚表在引擎初始化时注入（[11 页](11-protocols-quic.md)）；
- [`tls_tcp_client.zig`](../../src/impl/tls/tls_tcp_client.zig) 反向复用
  `zlquic.client_tls` 的 ClientHello/ServerHello/证书校验与 KDF 状态，外接
  `tls_record` 记录层，形成不依赖 OpenSSL 的 TLS-over-TCP 客户端。

## 10. 测试入口

| 测试 | 覆盖面 |
|------|--------|
| [`src/impl/tls/tls_test.zig`](../../src/impl/tls/tls_test.zig) | 软引擎端到端：握手飞行、Finished 校验、0.5-RTT 写限制、加解密回环 |
| `tls_handshake.zig` / `tls_record.zig` 内嵌 | 握手消息构造解析、Record nonce/AAD/边界错误单测 |
| `tls_tcp_client.zig`（编译） | 由 `zig build test` 编译；DoT/DoH 与 ML-DSA 端到端验收在 zldns `zig build e2e` |
| `sw_engine.zig` / `tls_test.zig` 内嵌 | `newClient` 装配、空 host 拒绝、literal/localhost 解析 |
| `sm_crypto.zig` 内嵌 | SM3/SM4/SM4-GCM 标准向量、ML-KEM 封装解封装回环 |

```bash
zig build test -- --test-filter "tls"
zig build test -- --test-filter "sm"
```

---
> 编写依据：`src/impl/tls/`（sw_engine/tls_handshake/tls_record/tls_cert/sm_crypto/custom_bio）、
> `src/impl/default/default_crypto.zig`、`src/traits/crypto.zig`、`src/traits/tls.zig`、
> `src/impl/quic/quic_tls_handshake.zig` 源码核查 · 状态：CURRENT（2026-12-31 源码核查）
