# 01 · 快速上手

## 环境要求

- Zig **0.16.0** 或更高（`build.zig.zon` 的 `minimum_zig_version` 强制）
- Linux（POSIX 后端直接走内核系统调用；zlstack 后端需要本机运行 zlstack daemon）
- 可选：大页内存（Hugepages，zlstack SHM 数据面性能所需）

## 选择后端并构建

```bash
cd zlcore
zig build                          # 默认 posix 后端
zig build -Dbackend=zlstack        # zlstack 用户态后端（UDS + SHM）
zig build -Doptimize=ReleaseFast   # 生产优化构建
```

后端在**编译期**固定：`build.zig` 把 `-Dbackend` 折叠成
`build_options.enable_zlstack`，`src/lib.zig` 据此路由 `impl.socket`：

```zig
pub const socket = if (build_options.enable_zlstack)
    @import("backends/zlstack/socket.zig")   // zlstack 后端
else
    @import("impl/posix/socket.zig");        // POSIX 后端
```

两后端均通过 `isSocketApi` 编译期断言（23 项契约），调用方代码完全相同。

## 作为依赖引入（上层项目视角）

`build.zig.zon` 以本地路径暴露依赖；上层项目（如 zlwebserver；zlquic 由 zlcore 引用，不是 zlcore 的使用方）：

```zig
// 你的 build.zig
const zlcore_dep = b.dependency("zlcore", .{ .target = target, .optimize = optimize });
your_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
```

```zig
// 你的 build.zig.zon（本地路径依赖，与 zlcore 自身引用 zlstack-abi 的方式一致）
.dependencies = .{
    .zlcore = .{ .path = "../zlcore" },
},
```

zlcore 内部会自行引入 `zlstack-abi`（v1 ABI 类型）与 `zlquic`（默认 engine=native，hybrid 可选），
上层无需重复声明。

## 最小可运行示例（TCP 回显，posix 后端）

```zig
const std = @import("std");
const zlcore = @import("zlcore");

pub fn main() !void {
    const Socket = zlcore.impl.socket;

    // 1. 初始化运行时状态（posix 后端为 void；zlstack 后端为 !void，需 daemon 在线）
    Socket.initRuntime();

    // 2. 注册 Worker，获得队列 ID
    const queue_id = try Socket.registerWorker(.{ .worker_id = 0, .numa_node = 0, .cpu_id = 0 });

    // 3. 监听
    const listener_id = try Socket.listen(8080);

    // 4. 事件循环
    while (true) {
        _ = try Socket.waitOn(queue_id, 100); // 最多等待 100ms
        while (Socket.reapOn(queue_id)) |ev| {
            switch (ev.typ) {
                .accept_ready => _ = try Socket.accept(ev.listener_id.?),
                .recv_ready => {
                    var buf: [4096]u8 = undefined;
                    const n = try Socket.recv(ev.conn_id.?, &buf);
                    _ = try Socket.send(ev.conn_id.?, buf[0..n]);
                },
                .closed => try Socket.close(ev.conn_id.?),
                else => {},
            }
        }
    }
}
```

## 使用 Runtime 构建器（生命周期托管）

```zig
var runtime = try zlcore.traits.runtime.RuntimeBuilder.init(allocator)
    .withStackType(.kernel) // 或 .userspace；未指定自定义 buildFn 时收敛到 DefaultRuntime.buildDefault()
    .build();
defer runtime.deinit();

var cfg = zlcore.impl.default_config.DefaultConfig.init(allocator);
try runtime.init(cfg.config()); // 若配置了 runtime.worker_count 会同步进内部配置
try runtime.start();            // 幂等：重复 start 直接返回
// ... 业务逻辑 ...
runtime.stop();
```

生命周期：`init(config)` → `start()`（按配置创建 Worker）→ `stop()` → `deinit()`。

## TLS 服务端与客户端（纯 Zig 软引擎）

能力边界：`SoftwareTls` 提供 TLS 1.3 基础服务端；`newClient` 由 `impl.tls_client` 提供阻塞式客户端（`connect` 完成完整握手）；无 PSK/0-RTT、无会话票据缓存。`SoftwareTls` 独立服务端未接入 mTLS/SNI 证书选择（mTLS/SNI 由 zlwebserver TLS 引擎与 QUIC provider 消费 zlcore 原语实现，见 [10](10-tls-crypto.md) §3）；`tls_tcp_client` 支持客户端证书（回源 mTLS）。
`cert_file`/`key_file` 必须成对配置（fail-closed，缺一即报错），都不配才回退内置自签证书（仅联调）：

```zig
var dc = try zlcore.impl.default_crypto.DefaultCrypto.create(allocator);
var sw = try zlcore.impl.default_tls.SoftwareTls.create(allocator);
defer sw.destroy();

try sw.tls().init(.{ .crypto = dc.crypto(), .cert_file = "server.crt", .key_file = "server.key" });
var server = try sw.tls().newServer();

var in_buf: [16384]u8 = undefined;
var out_buf: [16384]u8 = undefined;
const n = try zlcore.impl.socket.recv(conn_id, &in_buf);   // 喂入 ClientHello
_ = try server.handshake(in_buf[0..n], &out_buf);          // 产出服务端飞行 → wait_client_finished
const m = try zlcore.impl.socket.recv(conn_id, &in_buf);   // 喂入客户端 Finished
_ = try server.handshake(in_buf[0..m], &out_buf);          // 校验通过 → established
const plain = try server.read(&in_buf);                    // established 后才能读应用数据
_ = try server.write("HTTP/1.1 200 OK\r\n\r\n");           // wait_client_finished 阶段即可 0.5-RTT 写出
server.close();
```

细节（套件 code、状态机、硬件卸载衔接）见 [10 TLS 与密码学](10-tls-crypto.md)。

## UDP 零拷贝门面

上层统一走 `zlcore.protocols.udp`，不直接碰 `impl`/`backends`；租约必须显式归还：

```zig
const udp = zlcore.protocols.udp;

const h = try udp.open(8443);
defer udp.close(h) catch {};

var view = try udp.recvDatagramZc(h); // UdpDatagramView：data + remote_ip/port + gso_size
handle_datagram(view.data, view.remote_ip, view.remote_port);
view.release(); // 归还 SHM/threadlocal 租约，否则泄漏

_ = try udp.sendTo(h, dst_ip, dst_port, response); // 返回实际发送字节数
```

更多见 [11 协议门面与 QUIC](11-protocols-quic.md)。

## 下一步

- 测试与门禁怎么跑 → [02 构建·测试·门禁](02-build-test-ci.md)
- 接口全集 → [05 Socket API 契约](05-socket-api.md) / [06 Trait 全集](06-trait-catalog.md)

---
> 编写依据：`build.zig`、`build.zig.zon`、`src/lib.zig`、`src/impl/posix/socket.zig`、`src/impl/tls/sw_engine.zig`、`src/protocols/udp.zig` 源码核查 · 更新时间：2026-10-30
