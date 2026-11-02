# zlcore Repo Wiki 文档索引

> 文档状态：CURRENT
> 适用分支：main / dev
> 最近更新时间：2026-10-30
> 编写依据：全部结论均对照 `src/` 与 `build.zig` / `build.zig.zon` 当期源码核查产出

zlcore 是 Z-Link-Net 生态的基础核心抽象与通用运行时框架，位于上层应用
（zlwebserver / zlquic）与底层协议栈 / ABI（zlstack / zlstack-abi）之间。

## 文档目录

| 编号 | 文档 | 内容 |
|------|------|------|
| — | [../README.md](../../README.md) | 项目总览、核心架构分层、构建与测试速览 |
| 01 | [01_guide.md](01_guide.md) / [EN](01_guide_en.md) | 使用指南：环境要求、构建、门禁、快速上手 |
| 02 | [02_architecture.md](02_architecture.md) / [EN](02_architecture_en.md) | 架构设计：静态单态化、契约层、依赖治理 |
| 03 | [03_api.md](03_api.md) / [EN](03_api_en.md) | API 参考：traits 契约、impl 实现、错误码 |
| 04 | [04_protocols.md](04_protocols.md) / [EN](04_protocols_en.md) | 协议抽象层与 QUIC 集成：`protocols/udp`、Provider 注入、依赖方向 |
| 05 | [05_backends.md](05_backends.md) / [EN](05_backends_en.md) | 后端实现：POSIX epoll 后端、zlstack UDS+SHM 后端、zlstack 模块地图、Default/Kernel 实现 |
| 06 | [06_utils.md](06_utils.md) / [EN](06_utils_en.md) | 工具模块：SPSC 环、时间轮、Prometheus 导出器、吞错计数等 12 个模块 |
| 07 | [07_tls_crypto.md](07_tls_crypto.md) | TLS 与密码学子系统：纯 Zig TLS 1.3 软引擎、握手状态机、Record 层、国密/后量子、硬件卸载衔接 |

## 源码模块地图

以 `src/lib.zig` 为唯一出口，五个顶层命名空间（文件路径均相对项目根）：

| 命名空间 | 源码目录 | 职责 |
|----------|----------|------|
| `zlcore.traits.*` | `src/traits/` | 12 个抽象契约：socket、runtime、event_loop、worker、buffer_pool、task_pool、config、logger、resource_limit、crypto、tls、metrics |
| `zlcore.impl.*` | `src/impl/` | posix（epoll 后端）、default（默认运行时实现集）、tls（纯 Zig TLS 1.3 软引擎 + 国密/后量子，见 07 章）、quic（QUIC Provider 适配）、kernel（已废弃虚表实验） |
| `zlcore.backends.zlstack` | `src/backends/zlstack/` | zlstack 数据面客户端：UDS 控制面 + HugePage SHM 数据面（仅 `-Dbackend=zlstack` 编入） |
| `zlcore.protocols.udp` | `src/protocols/udp.zig` | UDP 协议门面，编译期转发至当期后端 |
| `zlcore.utils.*` | `src/utils/` | SPSC 环、缓存行对齐、CPU 亲和性、时间轮、连接池、文件缓存、日志线程、自旋锁、Prometheus、安全随机、吞错计数 |
| `zlcore.quic.*` | `src/impl/quic/` + `@import("zlquic")` | QUIC 引擎引用与三大 Provider 注入（见 04 章） |
| `zlcore.zabi` | 外部依赖 `../zlstack-abi` | v1 ABI 共享类型层（handle 编码、事件类型、错误码），上层经 zlcore 间接访问 |

## 构建与验证入口

- 唯一本地 Fail-Closed 门禁：[`scripts/ci_gate.sh`](../../scripts/ci_gate.sh)
  （zig fmt 检查 → `@import("zlink")` 边界审计 → POSIX 全量测试 → zlstack 全量测试 → ReleaseFast 构建）
- 构建选项：`-Dbackend=posix|zlstack`、`-Doptimize=ReleaseFast`、`-Denable_deprecated_direct=true`（仅遗留面）
- 测试过滤：`zig build test -- --test-filter "<name>"`

## 相关外部契约文档

- zlcore 作为 zlstack 双后端契约面的角色说明：[../../docs/p0-zlcore-dual-backend-contract.md](../../../docs/p0-zlcore-dual-backend-contract.md)
- 跨项目对齐说明：[../../docs/cross-project-alignment.md](../../../docs/cross-project-alignment.md)
