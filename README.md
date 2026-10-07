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
┌───────────────────────────▼────────────────────────────┐
│  zlcore                                                │
│  ├── traits/    运行时、Worker、事件循环、缓冲池、Socket、TLS 契约 │
│  ├── impl/      HugePage 缓冲池、任务窃取池、标准 TLS 1.3 软引擎 │
│  ├── protocols/ HTTP/1.1 零拷贝解析器与高性能路由器      │
│  └── utils/     SPSC 无锁环形缓冲区、时间轮、硬件哈希工具 │
└───────────────────────────┬────────────────────────────┘
                            │
┌───────────────────────────▼────────────────────────────┐
│  底层平台与数据面 (zlstack-abi / zlstack / Linux 内核)  │
└────────────────────────────────────────────────────────┘
```

### 1. 契约层 (`traits`)
- **`runtime` & `worker`**：工作线程生命周期、CPU 亲和性绑核与任务调度抽象。
- **`event_loop`**：统一事件驱动循环抽象（支持标准 epoll 与用户态轮询引擎）。
- **`buffer_pool`**：零拷贝内存池抽象，支持预分配与 HugePage 大页管理。
- **`socket`**：统一网络套接字操作契约（非阻塞 I/O、事件收割、零拷贝借出）。
- **`tls` & `crypto`**：传输层安全与现代对称/非对称加密原语抽象（AES-GCM、ChaCha20-Poly1305、X25519、HKDF）。

### 2. 实现层 (`impl`)
- **`default_buffer_pool`**：支持 2MB/1GB HugePage 的无碎片化定长内存池。
- **`default_task_pool`**：支持任务提交与高并发并发调度的任务池。
- **`tls/sw_engine`**：严格遵循 RFC 8446 标准的软件 TLS 1.3 Record 层收发引擎。

### 3. 协议层 (`protocols`)
- **`http`**：基于状态机与编译期（Comptime）优化的 HTTP/1.1 零拷贝解析与路由引擎。

---

## 🛠️ 构建与测试

### 环境要求
- [Zig](https://ziglang.org/) `0.16.0-dev`

### 构建
```bash
zig build
```

### 单元测试
```bash
zig build test
```

---

## 📄 许可证

本项目采用 [Apache 2.0 许可证](LICENSE)。
