# 14 · 常见问题（FAQ）

## 构建 & 依赖

### Q1: `zig build` 报 "unable to find zlstack_abi" 或 "zlquic"

zlcore 通过 `build.zig.zon` 以**本地路径**依赖 `zlstack-abi` 和 `zlquic`，三者必须 checkout 到同一父目录：

```
parent/
├── zlcore/        ← 本项目
├── zlstack-abi/   ← v1 ABI 类型层
└── zlquic/        ← QUIC 协议引擎
```

GitHub Actions CI 在 `.github/workflows/ci.yml` 中自动 checkout 这三个仓库到同级目录。
本地开发时需手动 `git clone` 兄弟仓库。

### Q2: 构建时报 ngtcp2 链接错误（undefined symbol）

zlquic **仅 hybrid 路径**依赖 `libngtcp2`；默认 `-Dengine=native` 不链接 ngtcp2。CI 中自动安装 `libngtcp2-dev`（或从源码构建）；
本地环境需手动安装：

```bash
sudo apt-get install -y libngtcp2-dev
# 若发行版无该包，从源码构建：
git clone --depth 1 https://github.com/ngtcp2/ngtcp2 /tmp/ngtcp2
cd /tmp/ngtcp2 && ./autogen.sh && ./configure --enable-lib-only && make -j$(nproc) install
```

### Q3: `-Dbackend=zlstack` 和默认 `posix` 后端有什么区别？

| 维度 | posix（默认） | zlstack |
|------|-------------|---------|
| 传输模型 | 内核 epoll + 非阻塞 socket | UDS 控制面 + HugePage SHM 数据面 |
| 运行依赖 | 无外部进程 | 需要 `zlstackd` daemon 在线 |
| `initRuntime` | `void`（恒成功） | `!void`（需连接 daemon） |
| 零拷贝接收 | threadlocal 缓冲 | SHM 借出 chunk，**必须** `releaseZcBuffer` |
| 单条 send 上限 | 内核 socket buffer | SHM 单 buffer（默认 2048B） |
| `peerAddr` | 返回真实 IPv4/IPv6 | IPv4/IPv6 经 daemon peer passthrough v2 返回；旧 daemon 为 `null` |

两者均通过 `isSocketApi` 编译期 23 项契约断言，调用方代码**完全相同**。

### Q4: `-Denable_deprecated_direct` 和 `-Denable_tls_test_stub` 分别是什么？

- **`enable_deprecated_direct`**（默认 `false`）：打开才编入已废弃面——direct in-process 适配层
  （accept 恒 `WouldBlock`、UDP 全 stub）与 kernel 虚表实验实现。生产路径**不需要**开启。
- **`enable_tls_test_stub`**（默认 `false`，fail-closed）：TLS 简化握手/无 AAD 记录测试桩开关。
  与优化模式（Debug/ReleaseFast）完全解耦；`zig build test` 内部自动强制 `true` 以保留覆盖率。
  **生产环境严禁开启**。

## 设计 & 架构

### Q5: 为什么 zlcore 禁止 `@import("zlink")`？

zlcore 是基座层，方向永远**向下**：它为上层协议引擎（zlink）提供抽象与实现，
但不反向依赖协议引擎。`scripts/ci_gate.sh` Step 2 静态审计强制执行此边界——
发现 `@import("zlink")` 即门禁失败。

### Q6: zlcore 的 TLS 客户端是什么形态？

`newClient` 现由 `impl.tls_client` 提供阻塞式客户端：

- `connect(host, port, out)` 内部完成 TCP 连接与完整 TLS 1.3 握手，返回 `completed`；
- 支持 `ca_file`、`verify_tls`、ALPN 与 `allow_mldsa` 证书策略；
- TLS-over-TCP 仍不支持 PSK/0-RTT 与会话票据缓存，`getSession` 恒 `null`；0-RTT 代码路径目前只在 QUIC/TLS 服务端与 QUIC 客户端；服务端 mTLS 原语由 zlwebserver TLS 引擎与 QUIC provider 消费（zlcore 独立 `sw_engine` 服务端未接入 mTLS/SNI 选择，见 [10 TLS](10-tls-crypto.md) §3）；
- 上层如 DoT/DoH 客户端可直接复用，不需要各自实现 TLS 记录层。

### Q7: 零拷贝视图（ZcBuffer / UdpDatagramView）的生命周期是怎样的？

**核心规则**：`data` 只在**下一次同线程 `recvZc`/`recvUdpZc` 之前**有效。

- **posix 后端**：复用 threadlocal 接收缓冲，`releaseZcBuffer` 是空操作（但仍建议调用以保持双后端代码统一）。
- **zlstack 后端**：由 SHM 借出 chunk 承载，**必须**调用 `releaseZcBuffer`（或 `view.release()`）归还环形游标，否则泄漏借出槽位。
- 跨调用或跨线程保留数据必须**显式拷贝**。

```zig
var view = try udp.recvDatagramZc(h);
// 使用 view.data...
view.release(); // 归还租约——zlstack 后端必须调用
```

### Q8: 双后端的 `conn_id` 编码方式一样吗？

不一样，但调用方不需要关心：

- **posix**：`conn_id` = `HandleCodec.encodePosixFd(fd)`，高 8 位打 `posix_fd` tag（`1`），低 56 位存 fd。
- **zlstack**：`conn_id` = `zabi.Handle` 分片编码（`SHARD_SHIFT` 等），由 zlstack-abi 负责。

`HandleCodec` 只承担 POSIX fd 的编码；zlstack 句柄编解码由 ABI 层负责。
`HandleCodec.decodePosixFd` 兼容未打 tag 的裸 fd（向后兼容）。

### Q9: 为什么事件类型不自己定义枚举？

`zabi.EventType`（8 变体）是 v1 ABI **唯一真相源**——zlcore 内部不再定义独立镜像枚举。
`traits.socket.SocketEvent.typ` 与 `traits.event_loop.EventType` 均直接使用 `zabi.EventType`，
避免类型不一致导致的映射 bug。

## 运行 & 调试

### Q10: zlstack 后端 `initRuntime` 失败怎么办？

检查以下条件：
1. `zlstackd` daemon 是否在运行？
2. UDS 路径是否正确？环境变量 `ZLSTACK_IPC_PATH`（默认 `/var/run/zlstack.sock`）。
3. daemon 是否已就绪？首次连接失败的 `InitState.failed` 允许重试。
4. 如果曾连接成功后 daemon 断开，状态变为 `.session_lost`——**恢复语义 = 进程重启**，
   盲重连会产生半失效会话。`initRuntime` 对此状态直接失败。

### Q11: `sendBatchMulti` 返回 `error.MessageTooBig` 怎么办？

批量发送接口无法表达部分写。单条数据超过 SHM 单 buffer（默认 2048B）时，
fail-closed 返回 `error.MessageTooBig` 并累加 `tx_truncated` 计数器。

**修复**：调用方先用 `Socket.maxSendPayload()` 获取上限，按容量切片后发送。

### Q12: 如何选择合适的构建优化模式？

| 模式 | 适用 | 注意 |
|------|------|------|
| Debug（默认） | 开发/调试 | 代码体积大，运行慢 |
| ReleaseFast | 生产部署 | 门禁 Step 5 验证此模式可构建 |
| ReleaseSafe | 不推荐 | zlcore 未在此模式上做持续验证 |

```bash
zig build -Doptimize=ReleaseFast          # 生产构建
zig build test -Doptimize=ReleaseFast     # ReleaseFast 下测试
```

### Q13: 热路径日志太多怎么抑制？

zlcore 作为共享库编译时，`lib.zig` 已设置 `std_options.log_level = .err`，
抑制 info/debug 日志。上层应用也可自行设置：

```zig
pub const std_options: std.Options = .{
    .log_level = .err,
};
```

热路径中禁止 `catch {}` 静默吞错——必须至少 `utils/swallowed.note(site)` 留痕。

### Q14: 如何查看 zlstack 后端的运行时统计？

zlstack 后端 `stats.zig` 提供阶段化埋点：

- `SocketStageSnapshot`：poll/ctrl_mutex/send/enqueue/runtime/ipc_close 等阶段耗时统计。
- `StageStats`：rx/tx 包数与字节数、app pipeline 阶段计数。
- `ipcDiagStats`：IPC 诊断统计。

通过 `globalStageStats()` / `getXdpDebugInfo()` 获取快照。

---
> 编写依据：`build.zig`、`build.zig.zon`、`scripts/ci_gate.sh`、`src/lib.zig`、
> `src/traits/socket.zig`、`src/backends/zlstack/runtime.zig`、`.github/workflows/ci.yml` 源码核查 · 更新时间：2026-10-30
