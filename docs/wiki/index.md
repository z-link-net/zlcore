# zlcore Wiki 首页

> 状态：CURRENT（2026-12-31 源码核查）。`src/` 99 个 `.zig` 文件、33,774 行；
> 顶层测试 285 项命名 + 3 项匿名（静态声明数）；本 Wiki 共 19 页，入口即本页。

> zlcore 是 z-link-net 项目的**通用运行时基座层**：一套编译期单态化的契约（traits）
> 与其实现（POSIX / zlstack 双后端、纯 Zig TLS 1.3 软引擎、QUIC Providers）。

> 本 Wiki 基于当期源码撰写，按主题组织；每页底部标注编写依据。历史文档见 [docs/legacy/](../legacy/README.md)。

## 项目定位

- **不是**协议引擎 —— 协议处理由 [zlink](../../../zlink/) 负责
- **不是**网卡驱动 —— AF_XDP/DPDK 数据面由 [zlstack](../../../zlstack/) 负责
- **是**核心抽象层与门面 —— 定义 Socket / Runtime / EventLoop / Worker / BufferPool /
  TaskPool / Config / Logger / Crypto / TLS / Metrics / ResourceLimit 共 12 项契约
- **是**高性能实现集合 —— POSIX socket、zlstack backend、纯 Zig TLS 1.3 软引擎、
  QUIC Providers 与 Default mock 实现

## 我该读哪一页？

| 我想…… | 去读 |
|--------|------|
| 五分钟跑通第一个 zlcore 程序 | [01 快速上手](01-quickstart.md) |
| 了解构建选项、测试与 CI 门禁 | [02 构建·测试·门禁](02-build-test-ci.md) |
| 理解整体分层与依赖关系 | [03 架构总览](03-architecture.md) |
| 了解为什么这样设计（零开销抽象等） | [04 设计原则](04-design-principles.md) |
| 查 Socket 接口怎么调、有哪些方法 | [05 Socket API 契约](05-socket-api.md) |
| 查其余 11 项 trait 接口 | [06 Trait 全集](06-trait-catalog.md) |
| 查错误码 / 事件类型 / IPC 命令定义 | [07 v1 ABI 速查](07-abi-v1.md) |
| 深入 POSIX epoll 后端实现 | [08 后端：POSIX](08-backend-posix.md) |
| 深入 zlstack UDS+SHM 后端实现 | [09 后端：zlstack](09-backend-zlstack.md) |
| 了解 TLS 1.3 / 国密 / 后量子实现 | [10 TLS 与密码学](10-tls-crypto.md) |
| 了解 UDP 门面与 QUIC 集成方式 | [11 协议门面与 QUIC](11-protocols-quic.md) |
| 查工具模块（环、时间轮、Prometheus…） | [12 工具模块](12-utils.md) |
| 给 zlcore 增加新后端 / 新能力 | [13 扩展指南](13-extending.md) |
| 查常见问题与解答 | [14 FAQ](14-faq.md) |
| 了解性能调优与压测经验 | [15 性能调优](15-performance.md) |
| 排查运行时错误 / 门禁失败 | [16 错误排查](16-troubleshooting.md) |
| 查构建选项 / 配置键 / 环境变量 | [17 配置参考](17-config-reference.md) |
| 了解多实例上下文（ZlstackContext）的边界 | [18 多实例上下文](18-multi-instance-contexts.md) |

## 5 分钟速览

```zig
const zlcore = @import("zlcore"); // 依赖 b.dependency("zlcore", ...)，模块名 "zlcore"

const Socket = zlcore.impl.socket; // 编译期由 -Dbackend 路由到 posix 或 zlstack 实现

const queue_id = try Socket.registerWorker(.{ .worker_id = 0, .numa_node = 0, .cpu_id = 0 });
const listener_id = try Socket.listen(8080);
_ = try Socket.waitOn(queue_id, 100);
while (Socket.reapOn(queue_id)) |ev| { /* accept_ready / recv_ready / closed ... */ }
```

- 全部 23 项契约方法由 `traits.socket.isSocketApi(T)` 编译期逐项签名校验，双后端行为同构，可按配置切换（具体差异见后端页）。
- 零拷贝接收（`recvZc` / `recvUdpZc` / `recvZcTcp`）返回的是**租约视图**：数据只在下一次
  同线程接收前有效，zlstack 后端必须 `releaseZcBuffer` 归还。
- TLS 软引擎提供服务端与阻塞式 TLS-over-TCP 客户端（`newClient` 由 `impl.tls_client` 提供）；
  Finished 校验通过前只允许 0.5-RTT 写出。

## 2026-12 能力现状

| 能力 | 位置 | 要点 |
|------|------|------|
| POSIX UDP GRO / GSO | `src/impl/posix/udp_gro.zig`、`udp_gso.zig` | GRO 用 `UDP_GRO` cmsg 输出 `gso_size`；GSO 用 `UDP_SEGMENT` 合并同目标等长报文，最多 64 段，内核不支持时静默禁用 |
| io_uring 跨 fd 批量发送 | `src/impl/posix/send_batch.zig` | 多连接 SEND 合并进一次 enter；不可用时回退逐 fd send，保持「成功前缀」计数契约 |
| X25519MLKEM768 | `src/impl/tls/tls_handshake.zig` | 共享密钥按 RFC 10024 拼接 `mlkem_ss \|\| x25519_ss`（64B），不再做 SHA-256，改善与 OpenSSL/Go 互通 |
| TLS-over-TCP 客户端 | `src/impl/tls/tls_tcp_client.zig` | 纯 Zig 客户端，复用 zlquic 握手；支持 DoT/DoH 与 ML-DSA 策略 |
| ML-DSA-65 证书/握手 | `src/impl/tls/tls_cert.zig` | 自签/链式校验、OCSP staple、CRL；不覆盖公共 CA 根与 CT |
| 超时扫描快照 | `src/utils/shared_state.zig` | seqlock 快照避免与写入方互斥 |
| Socket 阶段统计 | `src/backends/zlstack/stats.zig` | `SocketStageSnapshot` 六个阶段耗时；被删除能力对应字段保留为 0，兼容旧 ABI 观测 |
| 能力位协商兼容 | `src/backends/zlstack/ipc_client.zig` | 只检查自身使用的位（`NEG_CAP_DNS_CONFIG`/`NEG_CAP_UDP_AUTO`），其余未知位忽略 |
| 文件缓存失效检测 | `src/utils/file_cache.zig` | 基于 `statx` 比较 inode / size / mtime / ctime 判断是否复用既有 mmap；旧映射退役但不立即 `munmap` |
| Shard-Direct 唯一 TX 数据面 | `src/backends/zlstack/shard_direct_tx.zig`、`ipc_client.zig`、`transfer.zig`、`udp.zig` | 注册请求 v5 + `NEG_CAP_SHARD_DIRECT`；缺失能力位直接 `NotSupported`（旧数据面已移除）；`pushCopy/pushLent` 写 `app_tx_submit` lane；`wakeShardIfSleeping` 仅在睡眠时 futex WAKE |
| per-worker 睡眠槽 / 嵌套 epoll 补拉 | `src/backends/zlstack/shm.zig`、`poll.zig` | v7 睡眠槽只写自身槽位；POSIX 嵌套 epoll 默认只在 `EPOLL_POSIX_TAG` 时零超时补拉（`ZLSTACK_POSIX_WAIT_ON_ZERO*` 可调） |
| TLS AES-GCM 密钥缓存 | `src/impl/tls/tls_record.zig` | 4 路组相联 × 64 组（256 项/线程）有界缓存 + 连接级 `AesGcmKeyCtx` |
| TLS SNI / mTLS 原语 / 非阻塞客户端 | `tls_sni.zig`、`tls_client_auth.zig`、`tls_tcp_client_async.zig` | SNI 解析入 `HandshakeKeys.sni`（zlwebserver TCP/TLS 与 QUIC provider 用于证书选择）；`CertificateRequest`/`verifyClientAuthAndFinished` 由 zlwebserver TLS 引擎消费（QUIC 另有 `verifyClientAuthFlight`）；zlcore 独立 `sw_engine` 未接入 mTLS/SNI 选择；异步 TLS-over-TCP 客户端缓冲驱动 |

## 代码地图（src/）

| 目录 | 内容 | 详见 |
|------|------|------|
| `src/traits/` | 12 项契约定义（接口面唯一真相源） | [05](05-socket-api.md) / [06](06-trait-catalog.md) |
| `src/impl/posix/` | epoll + 原生系统调用后端 | [08](08-backend-posix.md) |
| `src/backends/zlstack/` | UDS 控制面 + SHM 数据面后端 | [09](09-backend-zlstack.md) |
| `src/impl/tls/` | 纯 Zig TLS 1.3 软引擎 / 国密 / 后量子 | [10](10-tls-crypto.md) |
| `src/impl/quic/` | QUIC 三大 Provider 适配层 | [11](11-protocols-quic.md) |
| `src/impl/default/` | mock/dummy 实现（含 DefaultCrypto） | [06](06-trait-catalog.md) / [10](10-tls-crypto.md) |
| `src/impl/kernel/` | epoll 虚表实验实现（已废弃，默认不编译） | [09](09-backend-zlstack.md) |
| `src/protocols/` | UDP 协议门面（re-export + 转发） | [11](11-protocols-quic.md) |
| `src/utils/` | 无锁环 / 时间轮 / 亲和性 / Prometheus 等 12 个模块 | [12](12-utils.md) |

## 外部依赖

```
zlcore
├── zlstack-abi（本地路径 ../zlstack-abi，v1 ABI：Handle/Error/EventType/ipc 布局）→ [07](07-abi-v1.md)
└── zlquic（本地路径 ../zlquic，默认 engine=native，hybrid 可选；依赖方向反转：zlcore 实现其 Provider 并注入）→ [11](11-protocols-quic.md)
```

## Wiki 页面总览（19 页，含本页）

| 编号 | 标题 | 内容概述 |
|------|------|----------|
| 01 | [快速上手](01-quickstart.md) | 环境、后端选择、端到端示例 |
| 02 | [构建·测试·门禁](02-build-test-ci.md) | 构建选项、测试入口、ci_gate 五步 |
| 03 | [架构总览](03-architecture.md) | 三层结构、依赖拓扑、导出面 |
| 04 | [设计原则](04-design-principles.md) | 零开销抽象、并发约定、错误哲学 |
| 05 | [Socket API 契约](05-socket-api.md) | 23 项契约、HandleCodec、零拷贝租约 |
| 06 | [Trait 全集](06-trait-catalog.md) | 其余 11 项契约与 Default 实现 |
| 07 | [v1 ABI 速查](07-abi-v1.md) | 错误码 / 事件类型 / IPC 命令 |
| 08 | [后端：POSIX](08-backend-posix.md) | epoll 后端深度 |
| 09 | [后端：zlstack](09-backend-zlstack.md) | UDS 控制面 + SHM 数据面 |
| 10 | [TLS 与密码学](10-tls-crypto.md) | TLS 1.3 软引擎、国密、后量子、硬件卸载 |
| 11 | [协议门面与 QUIC](11-protocols-quic.md) | UDP 门面、Provider 注入 |
| 12 | [工具模块](12-utils.md) | 无锁环、时间轮、Prometheus 等 |
| 13 | [扩展指南](13-extending.md) | 新增后端 / Provider / 工程红线 |
| 14 | [FAQ](14-faq.md) | 常见问题与解答 |
| 15 | [性能调优](15-performance.md) | 缓存对齐、busy-poll、批量聚合等 |
| 16 | [错误排查](16-troubleshooting.md) | 错误码全景、故障排查、吞错解读 |
| 17 | [配置参考](17-config-reference.md) | 构建选项、环境变量、配置键、依赖 |
| 18 | [多实例上下文](18-multi-instance-contexts.md) | ZlstackContext 显式上下文与进程级单例的差异 |

---
> 编写依据：`src/lib.zig`、`src/impl/posix/`、`src/backends/zlstack/`、`build.zig`、`build.zig.zon`
> 源码核查 · 状态：CURRENT（2026-12-31 源码核查）
