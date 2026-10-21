// zlcore 核心库入口文件
// 统一导出三层模块：traits（抽象接口）、impl（默认实现）、utils（通用工具）
const std = @import("std");
const build_options = @import("build_options");

/// 全局日志选项：err 级别过滤
/// zlcore 作为共享库编译时，必须设置此项以抑制热路径中的 info/debug 日志
/// 否则 socket.send 等热路径函数每次调用都会输出日志，严重影响 QPS
pub const std_options: std.Options = .{
    .log_level = .err,
};

// v1 ABI 共享类型层（统一 handle 编码、事件类型、错误码、配置）
// 上层应用（zlwebserver / zlquic 等）通过 zlcore 间接访问 zlstack-abi，
// 避免直接依赖 zlstack-abi（保持 zlcore 作为唯一外部契约面）。
pub const zabi = @import("zlstack_abi");

pub const traits = struct {
    // 运行时生命周期管理
    pub const runtime = @import("traits/runtime.zig");
    // 事件循环抽象（epoll/用户态）
    pub const event_loop = @import("traits/event_loop.zig");
    // Worker 工作单元抽象
    pub const worker = @import("traits/worker.zig");
    // 缓冲区池抽象
    pub const buffer_pool = @import("traits/buffer_pool.zig");
    // 任务池抽象（提交/窃取）
    pub const task_pool = @import("traits/task_pool.zig");
    // 配置管理抽象
    pub const config = @import("traits/config.zig");
    // 日志记录抽象
    pub const logger = @import("traits/logger.zig");
    // 资源限制抽象（连接数/内存/CPU）
    pub const resource_limit = @import("traits/resource_limit.zig");
    // 加密原语抽象（AEAD/哈希/HMAC/HKDF/密钥交换）
    pub const crypto = @import("traits/crypto.zig");
    // TLS 协议抽象
    pub const tls = @import("traits/tls.zig");
    // 监控指标抽象
    pub const metrics = @import("traits/metrics.zig");
    // Socket 网络操作抽象
    pub const socket = @import("traits/socket.zig");
};

pub const impl = struct {
    // 默认运行时：管理 Worker 生命周期
    pub const default_runtime = @import("impl/default/default_runtime.zig");
    // 默认事件循环：Mock/Dummy 实现
    pub const default_event_loop = @import("impl/default/default_event_loop.zig");
    // 默认 Worker：组合事件循环/缓冲池/任务池
    pub const default_worker = @import("impl/default/default_worker.zig");
    // 默认缓冲区池：支持 HugePage 的内存池
    pub const default_buffer_pool = @import("impl/default/default_buffer_pool.zig");
    // 默认配置：内存 KV 存储
    pub const default_config = @import("impl/default/default_config.zig");
    // 默认日志：分级输出到 stderr
    pub const default_logger = @import("impl/default/default_logger.zig");
    // 默认资源限制：基于预设阈值
    pub const default_resource_limit = @import("impl/default/default_resource_limit.zig");
    // 默认任务池：互斥锁保护的任务队列
    pub const default_task_pool = @import("impl/default/default_task_pool.zig");
    // 默认监控指标：Counters/Gauges/Histograms
    pub const default_metrics = @import("impl/default/default_metrics.zig");
    // 默认加密：基于 Zig 标准库
    pub const default_crypto = @import("impl/default/default_crypto.zig");
    // 默认 TLS 引擎：基于 Custom Memory BIO 的软件零拷贝 TLS（阶段三）
    pub const default_tls = @import("impl/tls/sw_engine.zig");
    pub const custom_bio = @import("impl/tls/custom_bio.zig");
    // TLS 核心加密模块（record 层加解密 + 握手状态机 + 国密/后量子原语）
    pub const tls_record = @import("impl/tls/tls_record.zig");
    pub const tls_handshake = @import("impl/tls/tls_handshake.zig");
    pub const sm_crypto = @import("impl/tls/sm_crypto.zig");
    // 内核事件循环：基于 epoll
    pub const kernel_event_loop = @import("impl/kernel/kernel_event_loop.zig");
    // 内核缓冲区池：基于分配器
    pub const kernel_buffer_pool = @import("impl/kernel/kernel_buffer_pool.zig");
    // POSIX Socket：epoll 多路复用的 TCP socket
    pub const posix_socket = @import("impl/posix/socket.zig");
    // 选择当前的 Socket 实现
    pub const socket = if (build_options.enable_zlstack)
        @import("backends/zlstack/socket.zig")
    else
        @import("impl/posix/socket.zig");
    // Direct in-process embedded socket adapter
    pub const direct_socket = if (build_options.enable_zlstack)
        @import("backends/zlstack/direct_socket.zig")
    else
        @import("impl/posix/socket.zig");
};

pub const SocketTransport = enum {
    daemon_ipc,
    embedded_direct,
};

// 后端实现（独立目录，编译时通过 -Dbackend=zlstack 启用）
// 注意：backends 目录下的实现不在默认导出中，需要通过 build_options 显式启用
pub const backends = struct {
    // zlstack 后端：基于 UDS + 共享内存池的 Socket 实现
    // 编译时依赖：-Dbackend=zlstack
    // 运行时依赖：zlstack 提供 extern 函数实现
    pub const zlstack = if (build_options.enable_zlstack) @import("backends/zlstack/socket.zig") else struct {};
    pub const zlstack_ipc = zlstack;
    pub const zlstack_direct = if (build_options.enable_zlstack) @import("backends/zlstack/direct_socket.zig") else struct {};
};

pub const utils = struct {
    // CPU 亲和性绑定工具
    pub const cpu_affinity = @import("utils/cpu_affinity.zig");
    // 全局共享状态（带缓存行对齐）
    pub const shared_state = @import("utils/shared_state.zig");
    // 缓存行对齐包装器
    pub const cache_align = @import("utils/cache_align.zig");
    // 无锁 SPSC 环形缓冲区
    pub const ring_buffer = @import("utils/ring_buffer.zig");
    // TCP 连接池
    pub const conn_pool = @import("utils/conn_pool.zig");
    // 文件 mmap 缓存
    pub const file_cache = @import("utils/file_cache.zig");
    // 专用日志线程（无锁 SPSC 队列）
    pub const logger_thread = @import("utils/logger_thread.zig");
    // 自旋互斥锁
    pub const mutex = @import("utils/mutex.zig");
    // Prometheus 文本格式导出器
    pub const prometheus = @import("utils/prometheus.zig");
    // 密码学安全随机字节生成
    pub const secure_random = @import("utils/secure_random.zig");
};

// v1 平台协议（zlcore 自身的协议抽象层，与 impl 解耦）
// 设计目标：让上层应用（zlquic/zlwebserver）使用 zlcore.protocols.* 而不是 zlcore.impl.*，
// 未来可替换实现而不影响调用方。
pub const protocols = struct {
    // UDP 协议（QUIC 依赖）
    pub const udp = @import("protocols/udp.zig");
};

// QUIC 协议能力（zlcore 引用 zlquic，注入加密和传输 provider）
//
// 依赖方向：zlcore ──引用──▶ zlquic
//   - zlquic 只实现 QUIC 协议逻辑（帧/流/拥塞/连接状态机）
//   - 加密原语由 zlcore 实现（traits.crypto），通过 CryptoProvider 接口注入 zlquic
//   - UDP 传输由 zlcore 实现（protocols.udp），通过 TransportProvider 接口注入 zlquic
pub const quic = struct {
    // zlquic 模块（QUIC 协议引擎）
    pub const zlquic = @import("zlquic");
    // QUIC 加密适配层：实现 zlquic.CryptoProvider，基于 zlcore.traits.crypto
    pub const crypto_provider = @import("impl/quic/quic_crypto.zig");
    // QUIC 传输适配层：实现 zlquic.TransportProvider，基于 zlcore.protocols.udp
    pub const transport_provider = @import("impl/quic/quic_transport.zig");
    // QUIC TLS 握手适配层：实现 zlquic.TlsHandshakeProvider，复用 zlcore.tls_handshake
    pub const tls_handshake_provider = @import("impl/quic/quic_tls_handshake.zig");
};

test {
    _ = @import("impl/tls/tls_test.zig");
    _ = @import("impl/tls/sm_crypto.zig");
    _ = @import("impl/tls/tls_record.zig");
    _ = @import("impl/tls/tls_handshake.zig");
    _ = @import("impl/quic/quic_crypto.zig");
    _ = @import("utils/secure_random.zig");
    _ = @import("utils/prometheus.zig");
    _ = @import("traits/socket.zig");
    _ = @import("traits/runtime.zig");
    _ = @import("impl/posix/socket.zig");
    _ = @import("impl/default/default_buffer_pool.zig");
    _ = @import("impl/default/default_crypto.zig");
    _ = @import("impl/default/default_task_pool.zig");
}

