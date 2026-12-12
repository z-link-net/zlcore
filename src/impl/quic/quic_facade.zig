//! zlcore QUIC facade：引擎选择的唯一真源。
// zlcore QUIC facade：引擎选择的唯一真源。
//
// 设计意图（阶段二：worker 热路径统一到 QuicEngineV2 批处理契约）：
//   - worker 只持抽象引擎句柄（zlquic.engine.trait.QuicEngineV2），不再区分
//     native / ngtcp2 具体类型，也不再各写一份 has_ngtcp2_engine comptime 门控；
//   - 具体引擎由本工厂按 want(EngineKind) 在运行时选择，编译期能力标志
//     （zlquic.has_ngtcp2_engine）决定 hybrid 是否可用——把散落在 zlwebserver 的
//     门控集中收敛到这一处；
//   - 构造后立即接线 TLS 握手提供者与 HTTP/3 请求派发器（两者均由业务层经
//     参数注入，facade 不感知业务路由细节）。
//
// 依赖方向：zlcore → zlquic（反向不成立）。本文件只经 @import("zlquic") 取引擎
// 能力，对外以 QuicEngineV2 / config / transport / http3 re-export 供上层消费，
// 使 zlwebserver 无需再直接依赖 zlquic。

const std = @import("std");
const zlquic = @import("zlquic");

/// 热路径引擎抽象句柄类型：即 QuicEngineV2（阶段二起为唯一热路径抽象，
/// 已彻底删除旧的驱动 VTable）。经 facade / lib 以本名再导出，
/// 使下游（worker）按此角色名引用而不泄漏具体命名空间路径。
pub const QuicEngineV2 = zlquic.engine.trait.QuicEngineV2;
pub const Http3Dispatcher = zlquic.engine.trait.Http3Dispatcher;
/// V2 出站数据报槽位描述符：worker 预分配 data 缓冲数组，pollTransmit 写入、
/// worker 逐槽 sendToAddr 后再 onTxCommitted。经 facade re-export，使 zlwebserver
/// 无需直接 @import("zlquic")。
pub const TransmitDatagram = zlquic.engine.trait.TransmitDatagram;
pub const QuicConfig = zlquic.config.QuicConfig;
pub const TlsHandshakeProvider = zlquic.tls_provider.TlsHandshakeProvider;
pub const RawStreamSink = zlquic.engine.connection.RawStreamSink;

/// 期望引擎种类。由上层配置 / 环境变量映射而来；本工厂据此并结合编译期能力
/// 标志做最终选择，未编入 ngtcp2 的构建下 hybrid 请求回退 native 并告警。
pub const EngineKind = enum {
    native,
    hybrid,
};

/// 统一引擎工厂：构造具体引擎、接线 provider/dispatcher，返回抽象驱动句柄。
///
/// - native：纯 Zig 自研引擎，任何构建形态均可用；
/// - hybrid：ngtcp2 C 绑定，仅当本编译图链接了 ngtcp2（zlquic.has_ngtcp2_engine）
///   时可用；否则回退 native 并 warn（延续"显式请求不静默降级为不可用"的既有约定）。
///
/// 返回的 QuicEngineV2 拥有堆上引擎实例；调用 QuicEngineV2.deinit() 即释放。
pub fn createEngine(
    alloc: std.mem.Allocator,
    cfg: QuicConfig,
    want: EngineKind,
    hs_provider: TlsHandshakeProvider,
    dispatcher: Http3Dispatcher,
) !QuicEngineV2 {
    // 运行时选择 + 编译期能力门控（集中在这一处，不在下游分叉）。
    const use_native = (want == .native) or blk: {
        if (!zlquic.has_ngtcp2_engine and want == .hybrid) {
            if (!@import("builtin").is_test) {
                std.log.warn("[quic.facade] 本构建未链接 ngtcp2（engine=native），hybrid 请求回退自研引擎", .{});
            }
            break :blk true;
        }
        break :blk false;
    };

    if (use_native) {
        const eng = try zlquic.engine.native.NativeQuicEngine.init(alloc, cfg);
        eng.setTlsHandshakeProvider(hs_provider);
        eng.setHttp3Dispatcher(dispatcher);
        return eng.quicEngineV2();
    } else if (zlquic.has_ngtcp2_engine) {
        // hybrid 路径仅在链接了 ngtcp2 的构建（-Dengine=hybrid|both）中被分析；
        // 默认 native 构建下本分支由 comptime 能力标志裁除，不引用 Ngtcp2Engine。
        const eng = try zlquic.engine.ngtcp2.Ngtcp2Engine.init(alloc, cfg);
        eng.setTlsHandshakeProvider(hs_provider);
        eng.setHttp3Dispatcher(dispatcher);
        return eng.quicEngineV2();
    } else {
        // 防御性兜底：正常不可达——上方 use_native 已把 hybrid 请求回退 native。
        return error.NotSupported;
    }
}

/// 构造纯 QUIC raw-stream 引擎：服务端双向流按原样交付给 `sink`，不解析 HTTP/3。
pub fn createRawEngine(
    alloc: std.mem.Allocator,
    cfg: QuicConfig,
    hs_provider: TlsHandshakeProvider,
    sink: RawStreamSink,
) !QuicEngineV2 {
    const eng = try zlquic.engine.native.NativeQuicEngine.init(alloc, cfg);
    eng.setTlsHandshakeProvider(hs_provider);
    eng.setRawStreamSink(sink);
    return eng.quicEngineV2();
}

// ============================================================================
// 单元测试：强制分析 createEngine 与 native quicEngineV2() 句柄，验证批处理契约行为等价。
// ============================================================================

fn dummyDispatch(
    ctx: ?*anyopaque,
    req: *const zlquic.http3.server.Request,
    resp: *zlquic.http3.server.Response,
    allocator: std.mem.Allocator,
) anyerror!void {
    _ = ctx;
    _ = req;
    _ = resp;
    _ = allocator;
}

// 测试专用 dummy TLS 提供者：createEngine / engine.init 仅保存不invoke，故 vtable
// 返错即可，满足 TlsHandshakeProvider 非可空 ptr/vtable 字段。
const Tls = zlquic.tls_provider;
const DummyTls = struct {
    var storage: u8 = 0;
    fn pch(_: *anyopaque, _: std.mem.Allocator, _: []const u8, _: []const u8) anyerror!Tls.ServerFlight {
        return error.NotSupported;
    }
    fn pcf(_: *anyopaque, _: std.mem.Allocator, _: *anyopaque, _: []const u8) anyerror!Tls.AppSecrets {
        return error.NotSupported;
    }
    fn ff(_: *anyopaque, _: std.mem.Allocator, _: *Tls.ServerFlight) void {}
    fn fs(_: *anyopaque, _: std.mem.Allocator, _: *Tls.AppSecrets) void {}
};
fn dummyTlsProvider() TlsHandshakeProvider {
    return .{
        .ptr = &DummyTls.storage,
        .vtable = &.{
            .processClientHello = DummyTls.pch,
            .processClientFinished = DummyTls.pcf,
            .freeFlight = DummyTls.ff,
            .freeSecrets = DummyTls.fs,
        },
    };
}

test "quic_facade: createEngine returns native V2 driver; ingest/poll/deadline/drain behave" {
    const alloc = std.testing.allocator;
    const drv = try createEngine(
        alloc,
        .{
            .max_streams_bidi = 100,
            .max_streams_uni = 100,
            .idle_timeout_ms = 5000,
            .local_port = 9443,
            .worker_id = 0,
        },
        .native,
        dummyTlsProvider(),
        .{ .ctx = null, .dispatch_fn = dummyDispatch },
    );
    defer drv.deinit();

    // 空批入站：无匹配连接 → 返回 0（且新引擎 tx_offered_count==0，不触发提交护栏）。
    try std.testing.expectEqual(@as(u32, 0), try drv.ingestBatch(&.{}, 1000));
    // 无待发报文：poll 返回 0；commit(0) 不改变状态。
    var buf: [1200]u8 = undefined;
    var out = [_]zlquic.engine.trait.TransmitDatagram{.{ .data = &buf, .dst_addr = .{} }};
    try std.testing.expectEqual(@as(u32, 0), drv.pollTransmit(&out, 1000));
    drv.onTxCommitted(0);
    // 空闲引擎无到期定时器。
    try std.testing.expectEqual(@as(?u64, null), drv.nextDeadline());
    drv.onTimeout(1000);
    drv.beginDrain();
}

// hybrid 请求在未链接 ngtcp2 时应回退 native（不报错）；链接时构造 ngtcp2 V2 句柄。
test "quic_facade: createEngine hybrid request resolves without error in current build" {
    const alloc = std.testing.allocator;
    const drv = try createEngine(
        alloc,
        .{ .max_streams_bidi = 50, .max_streams_uni = 50, .local_port = 9444 },
        .hybrid,
        dummyTlsProvider(),
        .{ .ctx = null, .dispatch_fn = dummyDispatch },
    );
    defer drv.deinit();
    try std.testing.expectEqual(@as(u32, 0), try drv.ingestBatch(&.{}, 1000));
}
