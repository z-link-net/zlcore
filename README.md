# zlcore

[![Zig](https://img.shields.io/badge/Zig-0.16.0--dev-orange)](https://ziglang.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

**zlcore** 是 Z-Link-Net 生态的基础核心抽象与通用运行时框架。它为上层网络应用（如 `zlwebserver`、`zlquic`）与底层协议栈 / ABI（`zlstack`、`zlstack-abi`）之间提供高度解耦的统一契约面与高性能构件。

---

## 🎯 核心架构

`zlcore` 采用面向接口与零成本抽象（Zero-Cost Abstractions）设计，主体划分为三层：

```
┌────────────────────────────────────────────────────────┐
│  应用层 (zlwebserver / zlquic / 用户自研应用)          │
└───────────────────────────┬────────────────────────────┘
                            │
┌────────────────────────────────────────────────────────┐
│  zlcore                                                │
│  ├── traits/    Socket (23 API 契约)、Runtime、TLS、Crypto │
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

### 1. 契约层 (`traits`)
- **`socket`**：统一网络套接字操作契约（`isSocketApi` 编译期校验 23 个严格方法，零开销静态单态化）。
- **`runtime` & `worker`**：工作线程生命周期、CPU 亲和性绑核与任务调度抽象。
- **`buffer_pool`**：零拷贝内存池抽象，支持预分配与 HugePage 大页管理。
- **`tls` & `crypto`**：现代传输层安全与密码原语契约（AES-GCM、ChaCha20-Poly1305、国密 SM4/SM3、ML-KEM-768）。

### 2. 实现层 (`impl`)
- **`posix`**：基于 epoll 的零依赖 Linux 内核网络后端（支持 IPv4/IPv6 双栈）。
- **`tls`**：严格遵循 RFC 8446 标准的纯 Zig TLS 1.3 软引擎，结合 Custom Memory BIO 消除堆分配。
- **`quic`**：为 `zlquic` 注入原生 `CryptoProvider`、`TransportProvider` 与 `TlsHandshakeProvider`。
- **`default`**：开箱即用的默认运行时、内存池与任务池实现。

### 3. 数据面后端与协议层 (`backends` / `protocols`)
- **`backends/zlstack`**：与 `zlstackd` 协同的极速客户端运行时（UDS 控制面 + HugePage 共享内存 SPSC 环）。
- **`protocols/udp`**：双后端透明解耦的 UDP 协议抽象与结构化零拷贝数据报视图。

---

## 🛠️ 构建与测试

### 环境要求
- [Zig](https://ziglang.org/) `0.16.0`

### 本地严苛门禁（改动必跑）
```bash
./scripts/ci_gate.sh          # 唯一本地 Fail-Closed 门禁（双后端测试 + ReleaseFast 构建 + 边界审计）
```

### 常规构建
```bash
zig build                     # 默认 POSIX 后端
zig build -Dbackend=zlstack   # 启用 zlstack 后端
zig build -Doptimize=ReleaseFast  # 生产优化构建
```

### 单元测试
```bash
zig build test                # 运行全量单元与集成测试 (100 项测试全部绿灯)
```

---

## 📄 许可证

本项目采用 [Apache 2.0 许可证](LICENSE)。
