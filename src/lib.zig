//! zlcore 核心库入口，统一导出 traits、impl、utils 三层模块。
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

/// 供运行时选择的 DNS 查询引擎与显式传输实现。
pub const dns = struct {
    pub const query = @import("backends/zlstack/dns_query.zig");
    pub const wire = @import("backends/zlstack/dns_wire.zig");
    pub const posix = @import("impl/posix/dns_client.zig");
};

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

/// 实现层（统一网络入口与默认实现）
/// 规范约束：上层业务代码统一通过 `zlcore.impl.socket` 进行网络 I/O，内部私有实现由 traits 或 builder 自动收敛。
pub const impl = struct {
    /// 统一网络套接字门面（依构建选项自动路由至 POSIX epoll 或 zlstack 用户态栈）
    pub const socket = if (build_options.enable_zlstack)
        @import("backends/zlstack/socket.zig")
    else
        @import("impl/posix/socket.zig");

    /// @deprecated 已从默认编译图剔除：direct in-process embedded socket 适配层
    /// （accept 恒 WouldBlock、UDP 全 stub），生产统一走 impl.socket。
    /// 仅当 -Denable_deprecated_direct=true 时才重新编入。
    pub const zlstack_context = if (build_options.enable_zlstack)
        @import("backends/zlstack/context.zig")
    else
        struct {};

    pub const direct_socket = if (build_options.enable_deprecated_direct)
        (if (build_options.enable_zlstack)
            @import("backends/zlstack/direct_socket.zig")
        else
            @import("impl/posix/socket.zig"))
    else
        struct {};

    // 默认实现（主要供 RuntimeBuilder、单元测试及原型开发收敛使用）
    pub const default_runtime = @import("impl/default/default_runtime.zig");
    pub const default_event_loop = @import("impl/default/default_event_loop.zig");
    pub const default_worker = @import("impl/default/default_worker.zig");
    pub const default_buffer_pool = @import("impl/default/default_buffer_pool.zig");
    pub const default_config = @import("impl/default/default_config.zig");
    pub const default_logger = @import("impl/default/default_logger.zig");
    pub const default_resource_limit = @import("impl/default/default_resource_limit.zig");
    pub const default_task_pool = @import("impl/default/default_task_pool.zig");
    pub const default_metrics = @import("impl/default/default_metrics.zig");
    pub const default_crypto = @import("impl/default/default_crypto.zig");
    pub const default_tls = @import("impl/tls/sw_engine.zig");
    pub const custom_bio = @import("impl/tls/custom_bio.zig");
    pub const tls_record = @import("impl/tls/tls_record.zig");
    pub const tls_handshake = @import("impl/tls/tls_handshake.zig");
    pub const tls_sni = @import("impl/tls/tls_sni.zig");
    /// 纯 Zig TLS 1.3 over TCP 客户端（DoT/DoH），支持 ML-DSA 等服务端证书策略。
    pub const tls_client = @import("impl/tls/tls_tcp_client.zig");
    /// 缓冲驱动（非阻塞）TLS 1.3 over TCP 客户端，面向事件循环/代理回源。
    pub const tls_client_async = @import("impl/tls/tls_tcp_client_async.zig");
    pub const tls_client_auth = @import("impl/tls/tls_client_auth.zig");
    pub const sm_crypto = @import("impl/tls/sm_crypto.zig");
    pub const posix_socket = @import("impl/posix/socket.zig");

    // @deprecated 遗留内核虚表实验实现：默认不编入编译图（-Denable_deprecated_direct=true 可恢复）。
    // 生产统一使用 zlcore.impl.socket / impl.default_*。
    pub const kernel_event_loop = if (build_options.enable_deprecated_direct)
        @import("impl/kernel/kernel_event_loop.zig")
    else
        struct {};
    pub const kernel_buffer_pool = if (build_options.enable_deprecated_direct)
        @import("impl/kernel/kernel_buffer_pool.zig")
    else
        struct {};
};

/// 传输模式选择位（仅为兼容历史调用方保留）。
/// @deprecated `embedded_direct` 已从默认编译图剔除：direct_socket 适配层
/// （accept 恒 WouldBlock、UDP 全 stub）只在 -Denable_deprecated_direct=true 时存在。
/// 生产路径固定为 `daemon_ipc`（UDS 控制面 + HugePage SHM 数据面）。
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
    /// @deprecated 同 impl.direct_socket：默认不编入编译图，需 -Denable_deprecated_direct=true
    pub const zlstack_direct = if (build_options.enable_zlstack and build_options.enable_deprecated_direct)
        @import("backends/zlstack/direct_socket.zig")
    else
        struct {};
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
    // 分层时间轮定时器
    pub const timer_wheel = @import("utils/timer_wheel.zig");
};

/// 导出顶层 timer_wheel 门面
pub const timer_wheel = utils.timer_wheel;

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

    // ============================================================================
    // facade：上层（zlwebserver）访问 QUIC 能力的唯一入口
    // ============================================================================
    // 引擎选择工厂 + 抽象驱动句柄。把 native/hybrid 的 comptime 能力门控与
    // 运行时回退收敛到 zlcore 一处，使 zlwebserver 无需再直接依赖 zlquic。
    pub const facade = @import("impl/quic/quic_facade.zig");
    /// 统一引擎工厂（见 quic_facade.createEngine）
    pub const createEngine = facade.createEngine;
    pub const EngineKind = facade.EngineKind;
    /// 引擎抽象层：QuicEngineV2 为 worker 唯一持有的热路径句柄类型
    pub const engine = struct {
        pub const QuicEngineV2 = facade.QuicEngineV2;
        pub const Http3Dispatcher = facade.Http3Dispatcher;
        pub const TransmitDatagram = facade.TransmitDatagram;
    };
    // 协议数据类型 re-export：config / transport / http3 一律经此访问，替代 @import("zlquic")
    pub const config = zlquic.config;
    pub const transport = zlquic.transport;
    pub const http3 = zlquic.http3;
    /// QUIC 客户端 TLS 1.3 握手（纯 Zig，支持 ML-DSA 证书策略）。
    pub const client_tls = zlquic.client_tls;
    /// QUIC 客户端证书与主机名校验（含 ML-DSA 显式开关）。
    pub const client_peer_verify = zlquic.client_peer_verify;
    /// ML-DSA-65 自签证书生成、解析与 PEM 编解码工具。
    pub const mldsa_cert = zlquic.mldsa_cert;
};

test {
    _ = @import("backends/zlstack/dns_wire.zig");
    _ = @import("backends/zlstack/dns_query.zig");
    _ = @import("protocols/udp.zig");
    _ = @import("impl/tls/tls_test.zig");
    _ = @import("impl/tls/sm_crypto.zig");
    _ = @import("impl/tls/tls_record.zig");
    _ = @import("impl/tls/tls_handshake.zig");
    _ = @import("impl/tls/tls_tcp_client.zig");
    _ = @import("impl/tls/tls_tcp_client_async.zig");
    _ = @import("impl/tls/tls_client_auth.zig");
    _ = @import("impl/quic/quic_crypto.zig");
    _ = @import("impl/quic/quic_tls_handshake.zig");
    _ = @import("impl/quic/quic_transport.zig");
    _ = @import("impl/quic/quic_facade.zig");
    _ = @import("utils/secure_random.zig");
    _ = @import("utils/prometheus.zig");
    _ = @import("traits/socket.zig");
    _ = @import("traits/runtime.zig");
    _ = @import("traits/event_loop.zig");
    _ = @import("impl/posix/socket.zig");
    _ = @import("impl/default/default_buffer_pool.zig");
    _ = @import("impl/default/default_crypto.zig");
    _ = @import("impl/default/default_task_pool.zig");
    _ = @import("impl/default/default_traits_test.zig");
    _ = @import("utils/ring_buffer.zig");
    _ = @import("utils/swallowed.zig");
    // 防御性链接：zlquic 模块以 engine=hybrid/both 时无条件编入 log_helper.c，
    // 该 C 文件回调 engine.zig 的 pub export 符号（zlquic_ngtcp2_log_sink）。
    // Zig 懒分析下若本编译单元没有任何代码解析 engine.ngtcp2 的导出，符号
    // 不会发出，链接期报 undefined symbol。测试块显式引用一次；能力标志
    // 门控默认 native 构建（未导出 ngtcp2）；@hasDecl 兜底旧版 zlquic。
    if (quic.zlquic.has_ngtcp2_engine) {
        const ngtcp2_engine = quic.zlquic.engine.ngtcp2;
        if (@hasDecl(ngtcp2_engine, "zlquic_ngtcp2_log_sink")) {
            _ = &ngtcp2_engine.zlquic_ngtcp2_log_sink;
        }
    }
}

comptime {
    if (quic.zlquic.has_ngtcp2_engine) {
        const ngtcp2_engine = quic.zlquic.engine.ngtcp2;
        if (@hasDecl(ngtcp2_engine, "zlquic_ngtcp2_log_sink")) {
            _ = &ngtcp2_engine.zlquic_ngtcp2_log_sink;
        }
    }
}
