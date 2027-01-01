# 16 · 错误排查指南

## 1. 错误码全景

zlcore 的错误码体系由两层构成：

```
zabi.Error (v1 ABI, enum(c_int))  ──mapIpcError──▶  Zig error set
     14 变体（0=SUCCESS, 负数）                      各后端自定义错误集
```

### 1.1 ABI 错误码与 Zig 错误映射

| `zabi.Error` | 值 | Zig error | 含义 | 常见原因 |
|-------------|-----|-----------|------|----------|
| `SUCCESS` | 0 | —（unreachable） | 成功 | — |
| `WOULD_BLOCK` | -1 | `error.WouldBlock` | 非阻塞操作无就绪 | EAGAIN/EWOULDBLOCK |
| `BAD_FD` | -2 | `error.BadFd` | 无效句柄 | 连接已关闭/不存在 |
| `NO_MEMORY` | -3 | `error.OutOfMemory` | 内存不足 | 分配失败 |
| `INVALID` | -4 | `error.InvalidArgument` | 参数无效 | 非法配置/地址 |
| `NOT_SUPPORTED` | -5 | `error.NotSupported` | 操作不支持 | 后端能力缺失 |
| `BACKEND_UNAVAILABLE` | -6 | `error.BackendUnavailable` | 后端不可用 | daemon 未运行 |
| `CONN_RESET` | -7 | `error.ConnectionReset` | 连接被重置 | RST/对端崩溃 |
| `TIMED_OUT` | -8 | `error.TimedOut` | 操作超时 | 网络超时/握手超时 |
| `CONN_REFUSED` | -9 | `error.ConnectionRefused` | 连接被拒绝 | 对端拒绝/端口未监听 |
| `ADDR_IN_USE` | -10 | `error.AddressInUse` | 地址被占用 | 端口已绑定 |
| `CLOSED` | -11 | `error.Closed` | 已关闭 | 操作已关闭对象 |
| `BUFFER_TOO_SMALL` | -12 | `error.BufferTooSmall` | 缓冲区过小 | 输出空间不足 |
| `UNKNOWN` | -99 | `error.Unknown` | 未知错误 | 未分类故障 |

映射实现：`src/backends/zlstack/ipc_client_conn.zig` 的 `mapIpcError(status: i32) anyerror`。

### 1.2 TLS 专属错误

| 错误 | 含义 | 排查方向 |
|------|------|----------|
| `TlsConfigRequired` | `newClient` 前未初始化 `TlsConfig` | 先调用 `tls.init(config)` |
| `NotConnected` | 客户端未 connect 或服务端握手未完成 | 先完成 connect/handshake |
| `MissingCertFile` / `MissingKeyFile` | 证书/密钥缺失 | 两者必须成对配置 |
| `InvalidHandshake` | 握手消息非法 | 非 ClientHello 入口 / 测试桩未开启 |
| `HandshakeTimeout` | 握手超时（30s） | 客户端未发 Finished / 网络中断 |
| `DecryptFailed` | 解密失败 | 密钥不匹配 / 记录损坏 / 序列号错乱 |

### 1.3 zlstack 运行时状态错误

| `InitState` | 含义 | 恢复方式 |
|-------------|------|----------|
| `.uninit` | 未初始化 | 调用 `initRuntime` |
| `.initing` | 初始化中 | 等待完成 |
| `.ready` | 正常运行 | — |
| `.failed` | 首次握手失败 | **允许重试** `initRuntime` |
| `.session_lost` | daemon 断开 | **进程重启**（盲重连会产生半失效会话） |

## 2. 常见故障排查

### 2.1 `initRuntime` 失败（zlstack 后端）

**症状**：`error.BackendUnavailable` 或 `error.ConnectionRefused`

**排查步骤**：
1. 检查 `zlstackd` daemon 是否在运行：`ps aux | grep zlstackd`
2. 检查 UDS 路径：`ls -la /var/run/zlstack.sock`（或 `$ZLSTACK_IPC_PATH`）
3. 检查 daemon 就绪状态：daemon 需完成 EAL 初始化和端口绑定
4. 首次失败后状态为 `.failed`，允许重试——但 `.session_lost` 需进程重启

### 2.2 `error.WouldBlock` 频繁出现

**症状**：大量 `WouldBlock` 错误

**原因分析**：
- **正常流控**：非阻塞 socket 在无就绪数据时返回 `WouldBlock`，事件循环应在 `waitOn` 后继续尝试
- **TX 满载**：Shard-Direct `app_tx_submit` lane 满时 `pushCopy/pushLent` 返回失败并回滚 buffer，`send` 返回 `WouldBlock`；应检查 AppShard 消费速率与 `tx_submit_budget*` 预算（旧 SHM TX ring 已不在生产路径）
- **资源耗尽**：SHM buffer 池耗尽，检查 `stats.g_tx_partial_writes` 是否持续增长

**排查**：检查 `stats.ipc_tx_push_fail` 计数——持续增长说明 TX 环满载。

### 2.3 `error.BadFd` 错误

**症状**：操作已关闭或不存在的连接

**原因分析**：
- 连接已被 `close` 后再操作
- daemon 侧级联清理后本地句柄失效（`session_lost`）
- 连接代际不匹配（conn_id 被复用）

**排查**：检查 `stats.ipc_send_badfd` 计数。若为 `session_lost` 引起，需进程重启。

### 2.4 `error.MessageTooBig`（sendBatchMulti）

**症状**：批量发送返回 `MessageTooBig`

**原因**：单条数据超过 SHM 单 buffer（默认 2048B）

**修复**：
```zig
const max = Socket.maxSendPayload();
// 将每条 SendRequest.buf 按 max 切片
for (reqs) |r| {
    if (r.buf.len > max) return error.MessageTooBig; // 或切片后逐条发送
}
_ = try Socket.sendBatchMulti(reqs);
```

### 2.5 TLS 握手失败

**症状**：`error.InvalidHandshake` 或 `error.HandshakeTimeout`

**排查**：
1. **证书配置**：`cert_file` / `key_file` 必须成对（缺一报 `MissingCertFile`/`MissingKeyFile`）
2. **证书格式**：必须为 PEM/DER 格式
3. **ClientHello 格式**：接受标准 Record 封装（`0x16` + ≥5B）或裸握手包（`0x01`）
4. **套件匹配**：客户端与服务器必须至少有一个公共套件
5. **握手超时**：`wait_client_finished` 状态超 30s 返回 `HandshakeTimeout`
6. **测试桩**：非标准握手报文需 `-Denable_tls_test_stub=true`（仅测试用）

### 2.6 `error.AddressInUse`

**症状**：`listen` 或 `bind` 失败

**排查**：
- 端口已被其他进程占用：`ss -tlnp | grep <port>`
- 前一进程未正确释放：检查 `SO_REUSEPORT` 是否生效
- zlstack 后端：需通过 IPC `bind_port` 命令，不是直接 `bind`

### 2.7 内存泄漏

**症状**：RSS 持续增长

**排查**：
1. **零拷贝租约泄漏**：zlstack 后端必须 `releaseZcBuffer` 归还 `recvZc`/`recvUdpZc` 的租约
2. **连接对象泄漏**：检查 `close` 是否被调用；zlstack 后端 `close()` 后须 `releaseServer()`（TLS）
3. **Pending RX 积压**：检查 `stats.g_pending_rx_count` 是否持续增长
4. **测试**：`zig build test` 在 Debug 模式下有 GeneralPurposeAllocator 泄漏检测

## 3. 门禁失败排查

### 3.1 `ci_gate.sh` Step 1（格式检查）失败

```bash
zig fmt src build.zig  # 自动修复
```

### 3.2 `ci_gate.sh` Step 2（边界审计）失败

检测到 `@import("zlink")`：违反架构解耦原则，zlcore 不得依赖协议引擎。
移除该 import 或通过 traits/protocols 门面间接交互。

### 3.3 `ci_gate.sh` Step 3/4（测试）失败

```bash
zig build test --summary all           # POSIX 后端
zig build test -Dbackend=zlstack --summary all  # zlstack 后端
zig build test -- --test-filter "<name>"  # 过滤特定测试
```

### 3.4 `ci_gate.sh` Step 5（ReleaseFast 构建）失败

仅在 ReleaseFast 下暴露的问题：
- `@memset` 被优化掉（敏感材料清零用 volatile 写入）
- align/comptime 问题
- Debug-only 代码路径

## 4. 吞错计数（swallowed）解读

`utils/swallowed.zig` 提供 6 类吞错原子计数：

| Site | 含义 | 健康阈值 |
|------|------|----------|
| `event_enqueue` | 本地事件入队 OOM | 应为 0；增长表示内存压力 |
| `ipc_best_effort` | IPC best-effort 操作失败 | 偶发可接受 |
| `zc_enable` | 零拷贝启用失败 | 应为 0 |
| `sockopt` | socket option 设置失败 | 偶发可接受 |
| `epoll_register` | epoll 注册失败 | 应为 0；增长导致事件永久不可达 |
| `crypto_random` | CSPRNG 失败 | **必须为 0**；非 0 表示系统熵池异常 |

```zig
const swallowed = zlcore.utils.swallowed;
std.log.info("event_enqueue drops: {d}", .{swallowed.count(.event_enqueue)});
std.log.info("total swallowed: {d}", .{swallowed.total()});
```

## 5. zlstack 后端诊断统计快照

```zig
// 获取 SocketStageSnapshot
const snap = zlcore.impl.socket.getXdpDebugInfo();

// 关键指标
snap.poll_sys_time_max_ns      // epoll_wait 最大耗时
snap.ctrl_mutex_lock_max_ns    // 控制锁最大等待
snap.tx_partial_writes         // 部分写次数（正常流控）
snap.tx_truncated              // 批量截断次数（fail-closed）
snap.ipc_close_lost            // close 请求丢失（**需告警**）
snap.ipc_session_lost          // daemon 断开次数
snap.pending_rx_mismatch       // RX 计数失配
```

---
> 编写依据：`src/backends/zlstack/ipc_client_conn.zig`、`src/backends/zlstack/runtime.zig`、
> `src/backends/zlstack/stats.zig`、`src/impl/tls/sw_engine.zig`、`src/utils/swallowed.zig`、
> `scripts/ci_gate.sh` 源码核查 · 更新时间：2026-10-30
