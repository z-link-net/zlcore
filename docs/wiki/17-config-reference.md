# 17 · 配置参考手册

## 1. 构建选项（build.zig）

| 选项 | 类型 | 默认 | 说明 |
|------|------|------|------|
| `-Dbackend` | `posix \| zlstack` | `posix` | 网络后端选择，折叠为 `build_options.enable_zlstack` |
| `-Doptimize` | `Debug \| ReleaseSafe \| ReleaseFast \| ReleaseSmall` | `Debug` | 优化模式，生产用 `ReleaseFast` |
| `-Denable_deprecated_direct` | `bool` | `false` | 编入已废弃面（direct 适配层 + kernel 虚表实验），生产不开启 |
| `-Denable_tls_test_stub` | `bool` | `false` | TLS 测试桩开关（fail-closed，与优化模式解耦；`zig build test` 内部自动置 true） |
| `--test-filter <name>` | 参数 | — | 测试名称过滤 |

### 用法示例

```bash
# 默认 POSIX 后端 Debug 构建
zig build

# zlstack 后端 ReleaseFast 生产构建
zig build -Dbackend=zlstack -Doptimize=ReleaseFast

# 全量测试（双后端分别统计）
zig build test --summary all

# 过滤测试
zig build test -- --test-filter "tls"
zig build test -- --test-filter "sm"
```

### 产物

- `zig-out/lib/libzlcore.a` — 静态库（`link_libc = true`）
- 模块 `"zlcore"` — 供上层 `b.dependency("zlcore", ...).module("zlcore")` 引入

## 2. 运行时环境变量

| 变量 | 默认 | 说明 | 来源 |
|------|------|------|------|
| `ZLSTACK_IPC_PATH` | `/var/run/zlstack.sock` | zlstack 控制面 UDS 路径；空串视为未设置，回退默认 | `backends/zlstack/ipc_client.zig` |
| `ZLSTACK_CONFIG_FILE` | — | zlstack 配置文件路径（可选，用于读取 worker/queue 数量） | `backends/zlstack/runtime.zig` |
| `ZL_POSIX_URING` | 未设置（启用） | 取值为 `0` 时禁用 POSIX TCP 跨连接 io_uring 批量发送，强制逐 fd `send` | `impl/posix/send_batch.zig` |
| `ZLSTACK_POSIX_WAIT_ON_ZERO` | 未设置（启用） | `false` 时关闭 POSIX 嵌套 epoll 在 `EPOLL_POSIX_TAG` 上的零超时补拉 | `backends/zlstack/poll.zig` |
| `ZLSTACK_POSIX_WAIT_ON_ZERO_ONLY_READY` | 未设置 | `false` 时保留每轮补拉，用于未挂载嵌套 epoll 的旧集成 | `backends/zlstack/poll.zig` |
| `ZLSTACK_WORKERS` / `ZLSTACK_AF_XDP_QUEUE_COUNT` / `ZLSTACK_CONFIG_FILE` | — | zlstack 后端运行时/队列配置（探测与覆盖优先级见 `backends/zlstack/runtime.zig`） | `backends/zlstack/runtime.zig` |

> UDP GRO / GSO 无开关：POSIX 后端在 `udpOpen` 时自动尝试开启，内核不支持时静默回退，
> 不需要也不会读取任何环境变量（见 [11 页](11-protocols-quic.md) §2.3）。

### `ZLSTACK_IPC_PATH` 使用

```bash
# 自定义 UDS 路径
export ZLSTACK_IPC_PATH=/tmp/zlstack_custom.sock
zig build -Dbackend=zlstack && ./your_app

# 空串视为未设置，回退默认值
ZLSTACK_IPC_PATH= ./your_app  # 使用 /var/run/zlstack.sock
```

## 3. 配置键（traits.config）

`traits/config.zig` 定义标准配置键常量（`Config.keys`）：

| 键 | 说明 | 类型 | 使用方 |
|----|------|------|--------|
| `runtime.batch_size` | 批处理大小 | int | 事件批处理 |
| `runtime.worker_count` | Worker 数量 | int | Runtime 初始化 |
| `runtime.cpu_affinity` | CPU 亲和性 | string | Worker 绑核 |
| `buffer.size` | 缓冲区大小 | int | BufferPool |
| `buffer.pool_size` | 缓冲区池大小 | int | BufferPool |
| `log.level` | 日志级别 | string | Logger |
| `limit.max_conns` | 最大连接数 | int | ResourceLimit |
| `network.stack_type` | 网络栈类型 | string | Runtime |

### 配置访问

```zig
var cfg = zlcore.impl.default_config.DefaultConfig.init(allocator);
defer cfg.deinit();

// 类型化便捷方法
const workers = cfg.config().getInt("runtime.worker_count", 4);
const debug = cfg.config().getBool("log.debug", false);
const timeout = cfg.config().getDurationNs("request.timeout_ns", 30_000_000_000);

// 通用读写
try cfg.config().set("runtime.worker_count", "8");
const val = cfg.config().get("runtime.worker_count"); // ?[]const u8

// 热重载
try cfg.config().reload();

// 变更监听
cfg.config().watch("runtime.worker_count", .{
    .ptr = &ctx,
    .onUpdate = onWorkerCountChanged,
});
```

## 4. TLS 配置（TlsConfig）

```zig
pub const TlsConfig = struct {
    crypto: crypto.Crypto,                    // 密码原语提供者
    cert_file: ?[]const u8 = null,            // 服务端证书路径
    key_file: ?[]const u8 = null,             // 私钥路径
    ca_file: ?[]const u8 = null,              // CA 证书路径
    min_version: TlsVersion = .tls_1_3,       // 最低 TLS 版本
    max_version: TlsVersion = .tls_1_3,       // 最高 TLS 版本
    cipher_suites: []const CipherSuite = &.{  // 支持的套件列表
        .tls_mlkem768_x25519_sha256,          // 默认后量子混合套件
        .tls_aes_128_gcm_sha256,
        .tls_aes_256_gcm_sha384,
        .tls_chacha20_poly1305_sha256,
        .tls_sm4_gcm_sm3,
        .tls_mlkem768_x25519_sha256,
    },
    alpn_protocols: ?[]const []const u8 = null, // ALPN 协议列表
    session_timeout: u32 = 86400,             // 会话超时（秒），默认 24h
    max_sessions: usize = 10000,              // 最大会话缓存
    verify_tls: bool = true,                  // 客户端校验服务端证书链/主机名
    allow_mldsa: bool = false,                // 实验性 ML-DSA 证书
    require_ocsp: bool = false,
    crl_file: ?[]const u8 = null,
    min_rsa_bits: u16 = 2048,
    allow_rsa: bool = true,
    allow_ecdsa: bool = true,
    allow_ed25519: bool = true,
    enable_0rtt: bool = true,                 // 0-RTT 默认开启（票据单次消费防重放）
    max_early_data: u32 = 0,                  // 最大早期数据大小
};
```

### 证书配置规则

| `cert_file` | `key_file` | 行为 |
|-------------|------------|------|
| 均配置 | 均配置 | 从文件加载证书/密钥（fail-closed，加载失败即失败） |
| 配置一个 | 缺另一个 | `error.MissingCertFile` / `error.MissingKeyFile` |
| 均不配置 | 均不配置 | 使用内置自签 ECDSA P-256 证书（CN=127.0.0.1，**仅联调**） |

### 密码套件

| 套件 | Code | KDF | 密钥长度 | 说明 |
|------|------|-----|----------|------|
| `tls_aes_128_gcm_sha256` | 0x1301 | SHA-256 | 16 | 标准 |
| `tls_aes_256_gcm_sha384` | 0x1302 | SHA-384 | 32 | 全链路 SHA-384 |
| `tls_chacha20_poly1305_sha256` | 0x1303 | SHA-256 | 32 | 标准 |
| `tls_sm4_gcm_sm3` | 0x00C6 | SHA-256* | 16 | 国密（仅记录层 SM4-GCM） |
| `tls_mlkem768_x25519_sha256` | 0xCCA8 | SHA-256 | 16 | 后量子混合 |

> *SM4-GCM 套件的 KDF/摘要沿用 SHA-256（非 SM3），与严格 GB/T 38636 实现无法互操作。

## 5. Runtime 构建器配置

```zig
var runtime = try zlcore.traits.runtime.RuntimeBuilder.init(allocator)
    .withConfig(cfg)           // 设置配置
    .withLogger(logger)        // 设置日志
    .withMetrics(metrics)      // 设置监控
    .withStackType(.kernel)    // 或 .userspace（默认）
    .build();
defer runtime.deinit();
```

| `StackType` | 说明 | 后端 |
|-------------|------|------|
| `.kernel` | 内核协议栈 | POSIX epoll |
| `.userspace` | 用户态协议栈 | zlstack UDS + SHM |

未指定自定义 `buildFn` 时，默认收敛调用 `DefaultRuntime.buildDefault()`。

## 6. Worker 配置

```zig
pub const WorkerConfig = struct {
    worker_id: u16,   // Worker ID
    numa_node: u32,   // NUMA 节点号
    cpu_id: u32,      // CPU 核心号
};
```

注册 Worker 后返回队列 ID（`u32`），后续 `waitOn`/`reapOn` 用该 ID 操作。

## 7. zlstack 后端内部常量

以下常量在 zlstack 后端源码中定义，不可配置但影响行为：

| 常量 | 值 | 说明 | 来源 |
|------|-----|------|------|
| `MAX_IPC_CONNECTIONS` | 4 | 进程内最多 IPC 连接数 | `ipc_client.zig` |
| `TX_NOTIFY_BATCH_THRESHOLD` | 64 | TX eventfd 批量聚合阈值 | `transfer.zig` |
| `PENDING_RX_SHARDS` | 8 | pending_rx 分片锁数量 | `pending_rx.zig` |
| `ACCEPT_BATCH_MAX` | 64 | 批量 accept 上限（zlstack-abi 合约） | `contract/zlstack-contract.json` |
| `CLOSE_BATCH_MAX` | — | 批量 close 上限 | zlstack-abi |
| `RING_ENTRIES` / `URING_MIN_BATCH` | 256 / 16 | io_uring 环条目数 / 启用批量的最小请求数 | `impl/posix/send_batch.zig` |
| `MAX_GSO_DGRAMS` | 64 | UDP GSO 单次最多合并段数 | `impl/posix/udp_gso.zig` |
| SHM 单 buffer | 2048B（默认） | 单条 send 最大载荷 | `shm.g_buffer_size` |
| 握手超时 | 30s | TLS 握手超时 | `sw_engine.zig` |
| wait futex 超时 | 100ms × 10s | worker 注册等待预算 | `posix/socket.zig` |
| TX notify 去重窗口 | 50µs | eventfd 写去重 | `conn.zig` |

## 8. 依赖配置（build.zig.zon）

```zig
.{
    .name = .zlcore,
    .version = "0.1.0",
    .minimum_zig_version = "0.16.0",
    .dependencies = .{
        .zlstack_abi = .{ .path = "../zlstack-abi" },  // v1 ABI 类型层
        .zlquic = .{ .path = "../zlquic" },            // QUIC 引擎（依赖方向反转）
    },
    .paths = .{ "build.zig", "build.zig.zon", "src" },
}
```

### 作为依赖引入

上层项目（如 zlwebserver；zlquic 由 zlcore 拉入，不反向依赖 zlcore）：

```zig
// build.zig
const zlcore_dep = b.dependency("zlcore", .{
    .target = target,
    .optimize = optimize,
    // 可选：传递后端选择
    // .backend = "zlstack",
});
your_mod.addImport("zlcore", zlcore_dep.module("zlcore"));
```

```zig
// build.zig.zon
.dependencies = .{
    .zlcore = .{ .path = "../zlcore" },
},
```

zlcore 内部自动引入 `zlstack-abi` 和 `zlquic`，上层无需重复声明。

## 9. CI 配置（.github/workflows/ci.yml）

| 配置项 | 值 |
|--------|-----|
| 触发 | `push`（dev/main）+ `pull_request` + `workflow_dispatch` |
| Runner | `ubuntu-24.04` |
| Zig 版本 | `0.16.0` |
| 超时 | 60 分钟 |
| 并发控制 | `cancel-in-progress: true`（同 ref 新推送取消旧运行） |
| 依赖 | checkout zlcore + zlstack-abi + zlquic 到同级目录 |
| 系统包 | `libc6-dev` + `libngtcp2-dev`（或源码构建） |
| 门禁 | `./scripts/ci_gate.sh`（五步 fail-closed） |

---
> 编写依据：`build.zig`、`build.zig.zon`、`src/traits/config.zig`、`src/traits/tls.zig`、
> `src/traits/runtime.zig`、`src/backends/zlstack/`（ipc_client/transfer/pending_rx/shm/conn）、
> `src/impl/posix/send_batch.zig`、`src/impl/posix/udp_gso.zig`、
> `src/impl/tls/sw_engine.zig`、`.github/workflows/ci.yml` 源码核查 · 状态：CURRENT（2026-12-31 源码核查）
