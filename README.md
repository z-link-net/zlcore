# zlcore

**zlcore** 是 Z-Link-Net 生态的基础核心抽象与通用运行时框架。它为上层网络应用（如 `zlwebserver`）提供统一契约面，并实现、注入 `zlquic` 所需的 Provider；底层对接协议栈 / ABI（`zlstack`、`zlstack-abi`）。

> 状态：（CURRENT，2026-12-31 源码核查）`src/` 99 个 `.zig`、33,774 行；顶层测试 285 项命名 + 3 项匿名（静态声明数）。Repo Wiki 共 19 页，入口 [docs/wiki/index.md](docs/wiki/index.md)。

> 📖 **文档导航**：Repo Wiki 入口见 [docs/wiki/index.md](docs/wiki/index.md)（快速上手 / 架构 / API 契约 / 双后端 / TLS 与密码学 / 工具模块 / 扩展指南）；旧版编号文档已归档至 [docs/legacy/](docs/legacy/README.md)。
> 🖼 **架构图**：[docs/archify/zlcore-architecture.html](docs/archify/zlcore-architecture.html)

---

## 🎯 核心架构

`zlcore` 采用面向接口与零成本抽象（Zero-Cost Abstractions）设计，主体划分为三层：

```
┌────────────────────────────────────────────────────────┐
│  应用层 (zlwebserver / 用户自研应用)                   │
└───────────────────────────┬────────────────────────────┘
                            │
┌────────────────────────────────────────────────────────┐
│  zlcore                                                │
│  ├── traits/    Socket (23 项签名校验契约)、Runtime、TLS、Crypto │
│  ├── impl/      POSIX Socket、纯 Zig TLS 1.3、QUIC Provider│
│  ├── backends/  zlstack UDS IPC + HugePage SPSC 数据面客户端 │
│  ├── protocols/ UDP 零拷贝数据报抽象 (UdpDatagramView)    │
│  └── utils/     SPSC 环形缓冲、CPU 亲和性、Prometheus 导出器 │
└───────────────────────────┬────────────────────────────┘
                            │
┌───────────────────────────▼────────────────────────────┐
│  底层平台与数据面 (zlstack-abi / zlstack / Linux 内核)  │
└────────────────────────────────────────────────────────┘
```

> 依赖方向：`zlcore ──引用──▶ zlquic`（Provider 由 zlcore 注入）；`zlwebserver` 只依赖 `zlcore`，
> 经 `zlcore.quic` 间接使用 QUIC 类型与引擎，不声明也不链接 `zlquic`。

### 1. 契约层 (`traits`)

- **`socket`**：统一网络套接字操作契约（`isSocketApi` 在编译期逐参数比对 23 项方法签名与返回类型，后端签名漂移即 `@compileError`；零开销静态单态化）。
- **`runtime` & `worker`**：工作线程生命周期、CPU 亲和性绑核与任务调度抽象。
- **`buffer_pool`**：零拷贝内存池抽象，支持预分配与 HugePage 大页管理。
- **`tls` & `crypto`**：传输层安全与密码原语契约（AES-GCM、ChaCha20-Poly1305、国密 SM4/SM3、ML-KEM-768）；混合套件共享密钥按 RFC 10024 拼接 `mlkem_ss || x25519_ss`（64B，不再做 SHA-256），提升与 OpenSSL/Go 互通。

### 2. 实现层 (`impl`)

- **`posix`**：基于 epoll 的零依赖 Linux 内核网络后端（支持 IPv4/IPv6 双栈）；
  UDP 侧支持 GRO 接收（`UDP_GRO` cmsg，输出 `gso_size`）与 GSO 发送（`UDP_SEGMENT`，
  同目标等长报文合批、最多 64 段，内核不支持时静默禁用）；TCP 侧支持 io_uring
  跨 fd 批量发送，不可用时回退逐 fd `send` 并保持「成功前缀」计数契约。
- **`tls`**：纯 Zig TLS 1.3 软引擎（服务端 + TLS-over-TCP 客户端），结合 Custom Memory BIO 消除堆分配。如下能力边界是刻意保留的：
  - 支持 RFC 8446 握手（ServerHello / EncryptedExtensions / Certificate / CertificateVerify / Finished）与客户端 Finished 校验；
  - 0x1301/0x1303/0xCCA8 使用 SHA-256 KDF，**0x1302 (AES-256-GCM-SHA384) 全链路使用 SHA-384 KDF 与 48 字节 Finished**；国密套件 0x00C6（SM4-GCM）仅记录层落地；AES-GCM 记录层密钥上下文采用 4 路组相联 × 64 组（256 项/线程）有界缓存，并提供连接级 `AesGcmKeyCtx` 入口避免重复密钥扩展；
  - 服务端证书凭据支持 ECDSA P-256 与 ML-DSA-65（`CertificateCredentials`），TLS 与 QUIC 两条 CertificateVerify 路径共用 `creds.sign()`；ML-DSA 路径校验自签/链式签名、公私钥匹配与 notBefore/notAfter，支持单张自签、叶+CA、叶+中间 CA+根 CA 链，可加载/发送/校验 OCSP staple（含 delegated responder）、CRL，以及 OCSPRequest 构建/校验；不支持真实/公共 CA 根、CT 与在线 OCSP 传输；
  - TLS-over-TCP 客户端由 `impl.tls_client` 提供，并通过 `traits.tls.newClient` 暴露（阻塞式 `connect` 完成 TCP 连接与完整握手，基于全局单线程 Io）；复用 zlquic 的 ClientHello/证书校验与 zlcore 记录层，支持 DoT/DoH 与 `allow_mldsa` 策略；另有缓冲驱动非阻塞版 `tls_tcp_client_async.zig`；提供 SNI 解析（`tls_sni.zig`，解析结果写入 `HandshakeKeys.sni`）与 mTLS 服务端构造/校验原语（`tls_client_auth.zig`；由 zlwebserver TLS 引擎与 QUIC provider 消费，zlcore 独立 `sw_engine` 服务端尚未接入 mTLS/SNI 选择）；仍不支持 PSK/0-RTT 与会话票据缓存；
  - 服务端不提供会话票据缓存（PSK/0-RTT），`getPeerCertificate` 恒 `null`；
  - `cert_file`/`key_file` 可通过 `TlsConfig` 注入；未配置时使用内置自签名 ECDSA P-256 证书（仅用于联调）。
- **`tls` 前置条件**：服务端在收到并校验 Client Finished 之前处于 `wait_client_finished`，只允许 0.5-RTT 写出，不允许读取应用数据。
- **`quic`**：为 `zlquic` 注入原生 `CryptoProvider`、`TransportProvider` 与 `TlsHandshakeProvider`。
- **`default`**：默认运行时、内存池与任务池实现。

### 3. 数据面后端与协议层 (`backends` / `protocols`)

- **`backends/zlstack`**：与 `zlstackd` 协同的客户端运行时（UDS 控制面 + App SHM 池 v7 + **Shard-Direct `ZLSD` v1 region 唯一 TX 数据面**；注册要求 `requested_abi_version=5`，缺失 `NEG_CAP_SHARD_DIRECT` 直接失败；`shard_direct_tx.zig` 负责 copy/lent 提交与 futex 唤醒）。
- **`protocols/udp`**：UDP 数据报视图与地址类型的共享定义（posix/zlstack 两端共用，自身不含收发实现）。

---

## 🛠️ 构建与测试

### 环境要求

- [Zig](https://ziglang.org/) `0.16.0`

### 本地门禁（改动必跑）

```bash
./scripts/ci_gate.sh          # 唯一本地 Fail-Closed 门禁（双后端测试 + ReleaseFast 构建 + 边界审计）
```

### 常规构建

```bash
zig build                     # 默认 POSIX 后端
zig build -Dbackend=zlstack   # 启用 zlstack 后端
zig build -Doptimize=ReleaseFast  # 生产优化构建
zig build -Denable_deprecated_direct=true  # 仅在需要兼容 direct/kernel 遗留面时启用
```

### 单元测试

```bash
zig build test                # 运行全量单元与集成测试（posix 与 zlstack 双后端分别统计，以 `--summary all` 输出为准）
```

---

## 📚 Repo Wiki（docs/wiki/）

入口：[docs/wiki/index.md](docs/wiki/index.md)

| 页面                                                       | 内容                                   |
| ---------------------------------------------------------- | -------------------------------------- |
| [01 快速上手](docs/wiki/01-quickstart.md)                  | 环境、后端选择、端到端示例             |
| [02 构建·测试·门禁](docs/wiki/02-build-test-ci.md)         | 构建选项、测试入口、ci_gate 五步       |
| [03 架构总览](docs/wiki/03-architecture.md)                | 三层结构、依赖拓扑、导出面             |
| [04 设计原则](docs/wiki/04-design-principles.md)           | 零开销抽象、并发约定、错误哲学         |
| [05 Socket API 契约](docs/wiki/05-socket-api.md)           | 23 项契约、HandleCodec、零拷贝租约     |
| [06 Trait 全集](docs/wiki/06-trait-catalog.md)             | 其余 11 项契约与 Default 实现          |
| [07 v1 ABI 速查](docs/wiki/07-abi-v1.md)                   | 错误码 / 事件类型 / IPC 命令           |
| [08 后端：POSIX](docs/wiki/08-backend-posix.md)            | epoll 后端深度                         |
| [09 后端：zlstack](docs/wiki/09-backend-zlstack.md)        | UDS 控制面 + SHM 数据面                |
| [10 TLS 与密码学](docs/wiki/10-tls-crypto.md)              | TLS 1.3 软引擎、国密、后量子、硬件卸载 |
| [11 协议门面与 QUIC](docs/wiki/11-protocols-quic.md)       | UDP 门面、Provider 注入                |
| [12 工具模块](docs/wiki/12-utils.md)                       | 无锁环、时间轮、Prometheus 等          |
| [13 扩展指南](docs/wiki/13-extending.md)                   | 新增后端 / Provider / 工程红线         |
| [14 FAQ](docs/wiki/14-faq.md)                              | 常见问题与解答                         |
| [15 性能调优](docs/wiki/15-performance.md)                 | 缓存对齐、busy-poll、批量聚合等        |
| [16 错误排查](docs/wiki/16-troubleshooting.md)             | 错误码全景、故障排查、吞错解读         |
| [17 配置参考](docs/wiki/17-config-reference.md)            | 构建选项、环境变量、配置键、依赖       |
| [18 多实例上下文](docs/wiki/18-multi-instance-contexts.md) | ZlstackContext 显式上下文边界          |

---

## 📄 许可证

本项目采用 [Apache 2.0 许可证](LICENSE)。
