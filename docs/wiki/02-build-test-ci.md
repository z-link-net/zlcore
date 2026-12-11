# 02 · 构建 · 测试 · 门禁

## 构建选项全表（build.zig）

| 选项 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `-Dbackend` | `posix \| zlstack` | `posix` | 网络后端，折叠为 `build_options.enable_zlstack` |
| `-Doptimize` | 标准优化模式 | Debug | 生产用 `ReleaseFast`（门禁会单独验证其可构建） |
| `-Denable_deprecated_direct` | bool | `false` | 显式打开才编入**已废弃面**：direct in-process 适配层（`direct_socket.zig`，accept 恒 `WouldBlock`、UDP 全 stub）与 kernel 虚表实验实现 |
| `-Denable_tls_test_stub` | bool | `false` | TLS 简化握手/无 AAD 记录**测试桩**的显式开关（fail-closed，与优化模式解耦；仅供单测，生产严禁开启；`zig build test` 内部自动强制为 true） |
| `--test-filter <name>` | 参数 | — | 转发给两组测试步骤，按名称过滤 |

产物与导出：

- `b.addLibrary("zlcore")` — 静态库 artifact（`link_libc = true`）
- `b.addModule("zlcore")` — 供上层 `b.dependency("zlcore", ...).module("zlcore")` 引入
- 内部自动注入两个本地路径依赖：`zlstack-abi`（v1 ABI 类型）与
  `zlquic`（`engine` 默认 `native`、可选 `hybrid`；依赖方向反转，见 [11](11-protocols-quic.md)）

> 历史遗留的 `"backends_zlstack"` 命名模块已删除——后端选择只驱动
> `build_options.enable_zlstack`，具体实现在模块内以相对路径 `@import` 选择，
> 避免同一份源码在编译图里被重复实例化。

## 测试入口

`zig build test` 依次运行**两组**测试步骤（均接受 `--test-filter`）：

| 步骤 | 根模块 | 覆盖面 |
|------|--------|--------|
| 主测试 | `src/lib.zig`（专用测试编译单元，`enable_tls_test_stub=true`） | traits 契约断言、posix/zlstack 后端单测（`socket_test.zig`）、TLS/国密单测（`tls_test.zig`）、default 实现单测、ABI layout 测试 |
| 后端契约测试 | `src/zlstack_backend_tests.zig` | 传输契约测试（本地 fake provider + SHM fixture），posix 与 zlstack 双后端下都发现这些用例 |

```bash
zig build test                          # 全量（双后端分别统计，以 --summary all 输出为准）
zig build test --summary all            # 汇总每套件测试数与通过数
zig build test -- --test-filter "tls"   # 只跑 TLS 相关
zig build test -- --test-filter "sm"    # 只跑国密原语
zig build test -Dbackend=zlstack        # zlstack 后端视角
```

测试文件分布（`src/` 内嵌 `test {}` 块 + 独立 `_test.zig`）：

- `src/impl/posix/socket_test.zig`、`src/backends/zlstack/socket_test.zig`、
  `src/backends/zlstack/abi_layout_test.zig`、`src/impl/default/default_traits_test.zig`、
  `src/impl/tls/tls_test.zig`
- `tls_handshake.zig` / `tls_record.zig` / `sm_crypto.zig` 内嵌单测
  （握手消息构造解析、Record nonce/AAD 边界、SM3/SM4 标准向量、ML-KEM 回环）

## 本地门禁：scripts/ci_gate.sh（唯一 fail-closed 入口）

```bash
./scripts/ci_gate.sh
```

五步全部通过才算绿，任何一步失败立即退出：

| 步骤 | 内容 | 失败典型原因 |
|------|------|--------------|
| 1/5 | `zig fmt --check src build.zig` | 新增/改动文件未格式化（先 `zig fmt src build.zig`） |
| 2/5 | 静态依赖边界审计：禁止 `@import("zlink")` | 破坏架构解耦（zlcore 不得依赖协议引擎） |
| 3/5 | POSIX 后端全量测试 | 契约/实现回归 |
| 4/5 | zlstack 后端全量测试（`-Dbackend=zlstack`） | 后端专属回归 |
| 5/5 | ReleaseFast 构建完整性 | 优化模式下编译失败（如 align/comptime 问题） |

## 运行时环境变量

| 变量 | 默认 | 说明 |
|------|------|------|
| `ZLSTACK_IPC_PATH` | `/var/run/zlstack.sock` | zlstack 控制面 UDS 路径；空串视为未设置，回退默认值（`backends/zlstack/ipc_client.zig` 的 `ipcSocketPath()`） |

---
> 编写依据：`build.zig`、`scripts/ci_gate.sh`、`src/zlstack_backend_tests.zig` 及各 `_test.zig` 源码核查 · 更新时间：2026-10-30
