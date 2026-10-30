# 07 · v1 ABI 速查（zlstack-abi）

v1 ABI 契约由兄弟项目 [zlstack-abi](../../../zlstack-abi/) 持有唯一真相源，
zlcore 经 `build.zig.zon` 本地路径依赖（`.zlstack_abi = .{ .path = "../zlstack-abi" }`）
并以 `zlcore.zabi` 转出口提供给上层。

## 1. 错误码 `zabi.Error`（enum(c_int)）

约定：`0` 为 SUCCESS、负数为错误码；**值永不复用、只 append**。共 14 变体：

| 变体 | 值 | Zig 错误（mapIpcError） |
|------|-----|------------------------|
| `SUCCESS` | 0 | —（unreachable） |
| `WOULD_BLOCK` | -1 | `error.WouldBlock` |
| `BAD_FD` | -2 | `error.BadFd` |
| `NO_MEMORY` | -3 | `error.OutOfMemory` |
| `INVALID` | -4 | `error.InvalidArgument` |
| `NOT_SUPPORTED` | -5 | `error.NotSupported` |
| `BACKEND_UNAVAILABLE` | -6 | `error.BackendUnavailable` |
| `CONN_RESET` | -7 | `error.ConnectionReset` |
| `TIMED_OUT` | -8 | `error.TimedOut` |
| `CONN_REFUSED` | -9 | `error.ConnectionRefused` |
| `ADDR_IN_USE` | -10 | `error.AddressInUse` |
| `CLOSED` | -11 | `error.Closed` |
| `BUFFER_TOO_SMALL` | -12 | `error.BufferTooSmall` |
| `UNKNOWN` | -99 | `error.Unknown` |

映射实现：[`src/backends/zlstack/ipc_client_conn.zig`](../../src/backends/zlstack/ipc_client_conn.zig)
的 `mapIpcError(status: i32) anyerror`。

## 2. 事件类型 `zabi.EventType`（8 变体）

`accept_ready`、`recv_ready`、`send_ready`、`connected`、`closed`、`err`、
`udp_recv_ready`、`reset`。

zlcore 的 `traits.socket.SocketEvent.typ` 与 `traits.event_loop.EventType`
**直接使用该枚举**，不再有镜像定义。

## 3. IPC 命令 `zabi.ipc.IpcMsgType`（只 append 不修改）

| msg_type | 命令 | 说明 |
|----------|------|------|
| 1 | `register_app` | 注册应用进程（携带 pid、worker_count） |
| 2 | `bind_port` | 绑定监听端口 |
| 3 | `connect_req` | 发起出站连接 |
| 4 | `accept_conn` | 接受连接 |
| 5 | `close_conn` | 关闭连接 |
| 7 | `register_async` | `register_app` 后再次 connect，建立纯 async_event 通道 |
| 8 | `bind_port_all` | 广播到所有 processing shards 的端口绑定 |
| 9 | `register_worker` | 注册 worker 并分配 AF_XDP 队列 |
| 10 | `bind_udp_port` | 绑定 UDP 端口 |
| 11 | `handoff_takeover` | 零停机连接迁移与热接管 |
| 12 | `accept_conn_batch` | 批量 accept：一次 IPC 往返接受多个连接 |
| 13 | `close_conn_batch` | 批量 close：单条 IPC 携带至多 `CLOSE_BATCH_MAX` 个连接，根除 FIN 洪峰下的 UDS 拥塞 |
| 14 | `share_umem` | daemon 共享 UMEM memfd 给 app（直接 UMEM 借出零拷贝 TX） |
| 15 | `set_tls_crypto` | 下发对称密钥，开启网卡硬件 Inline TLS 卸载 |

> 6 号位在命令表中未出现——按 ABI "值永不复用"约定，空缺编号不复用。

## 4. Handle 编码分工

| 层 | 承担者 | 编码 |
|----|--------|------|
| zlcore `HandleCodec` | `src/traits/socket.zig` | 仅 POSIX fd：高 8 位 `HandleKind` tag（`posix_fd=1`），低 56 位载荷（`KIND_SHIFT=56`） |
| zabi `Handle` | zlstack-abi | zlstack `conn_id`/`listener_id` 分片编码（`SHARD_SHIFT` 等） |

## 5. SHM 布局类型

`zabi` 提供 `ShmPoolHeader` 等共享内存布局结构，zlstack 后端
[`shm.zig`](../../src/backends/zlstack/shm.zig) 直接复用——**仅 size 相等不能证明
字段偏移一致**，由 `src/backends/zlstack/abi_layout_test.zig` 做字段偏移断言测试守护。

## 6. TlsCryptoInfo（硬件 Inline TLS 卸载）

`zabi.TlsCryptoInfo` 描述协商后的对称密钥材料（cipher_type 覆盖
aes_gcm_128/256、chacha20_poly1305、sm4_gcm、mlkem768_x25519），
由 zlcore `sw_engine.NegotiatedKeys.toAbiCryptoInfo(direction)` 生成，
经 IPC `set_tls_crypto`（15）下发 daemon。见 [10 页](10-tls-crypto.md) §7。

---
> 编写依据：`src/backends/zlstack/ipc_client_conn.zig`、`src/traits/socket.zig`、
> `src/backends/zlstack/shm.zig`、zlstack-abi `src/`（error/event/ipc）交叉核查 · 更新时间：2026-10-30
