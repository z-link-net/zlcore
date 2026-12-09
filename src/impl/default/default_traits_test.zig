//! 默认实现（impl/default）最小消费者契约测试。
//
// 背景：impl/default 下的 Config / Logger / ResourceLimit / Metrics / EventLoop /
// Runtime / Worker 长期没有任何调用方（"孤儿抽象"），实现漂移（包括 vGetSnapshot
// 里残留的 managed ArrayList 写法这类编译期错误）无人发现。
//
// 本文件作为最小消费者，全部经 traits 接口（vtable 转发）调用，覆盖：
//   - Config：get/set 覆写与释放、watch 通知、load/save/reload 占位语义
//   - Logger：级别门控
//   - ResourceLimit：setter 落字段 + check* 行为
//   - Metrics：counter/gauge 累加、getSnapshot 所有权、StatsCollector 采集
//   - EventLoop：init/wait/reap/post
//   - Runtime：Builder → DefaultRuntime → DefaultWorker → EventLoop/BufferPool/TaskPool 装配链
// 任何接口签名或行为漂移都会在此 fail-closed。
const std = @import("std");
const testing = std.testing;

const config_traits = @import("../../traits/config.zig");
const logger_traits = @import("../../traits/logger.zig");
const metrics_traits = @import("../../traits/metrics.zig");

const DefaultConfig = @import("default_config.zig").DefaultConfig;
const DefaultLogger = @import("default_logger.zig").DefaultLogger;
const DefaultResourceLimit = @import("default_resource_limit.zig").DefaultResourceLimit;
const DefaultMetrics = @import("default_metrics.zig").DefaultMetrics;
const DefaultEventLoop = @import("default_event_loop.zig").DefaultEventLoop;
const DefaultRuntime = @import("default_runtime.zig").DefaultRuntime;

// ============================================================================
// DefaultConfig
// ============================================================================

const WatchProbe = struct {
    hits: usize = 0,
    last_len: usize = 0,

    fn onUpdate(ptr: *anyopaque, key: []const u8, value: []const u8) void {
        _ = key;
        const self: *WatchProbe = @ptrCast(@alignCast(ptr));
        self.hits += 1;
        self.last_len = value.len;
    }
};

test "default_traits: DefaultConfig stores, overwrites and releases values through the trait" {
    var cfg = DefaultConfig.init(testing.allocator);
    defer cfg.deinit();

    var c = cfg.config();

    try c.set("net.port", "8080");
    try testing.expectEqualStrings("8080", c.get("net.port").?);
    try testing.expect(c.get("net.missing") == null);

    // 覆写：旧 key/value 必须被释放（testing.allocator 会报告泄漏/重复释放）
    try c.set("net.port", "8443-extended");
    try testing.expectEqualStrings("8443-extended", c.get("net.port").?);

    // 类型化读取
    try c.set("runtime.worker_count", "3");
    try testing.expectEqual(@as(i64, 3), c.getInt("runtime.worker_count", 1));
    try testing.expectEqual(@as(i64, 7), c.getInt("runtime.missing", 7));

    try c.set("tls.enabled", "yes");
    try testing.expect(c.getBool("tls.enabled", false));
    try c.set("tls.verify", "0");
    try testing.expect(!c.getBool("tls.verify", true));
    try testing.expect(c.getBool("tls.missing", true));

    try c.set("timers.tick", "1500000000");
    try testing.expectEqual(@as(u64, 1_500_000_000), c.getDurationNs("timers.tick", 0));
    try testing.expectEqual(@as(u64, 42), c.getDurationNs("timers.missing", 42));

    // 非法值回退默认值，不 panic
    try c.set("runtime.worker_count", "not-a-number");
    try testing.expectEqual(@as(i64, 1), c.getInt("runtime.worker_count", 1));
}

test "default_traits: DefaultConfig notifies watchers only for the matching key" {
    var cfg = DefaultConfig.init(testing.allocator);
    defer cfg.deinit();

    var c = cfg.config();
    var probe = WatchProbe{};
    c.watch("watched.key", .{ .ptr = &probe, .onUpdate = WatchProbe.onUpdate });

    try c.set("watched.key", "off");
    try testing.expectEqual(@as(usize, 1), probe.hits);
    try testing.expectEqual(@as(usize, 3), probe.last_len);

    try c.set("other.key", "value");
    try testing.expectEqual(@as(usize, 1), probe.hits);
}

test "default_traits: DefaultConfig load/save/reload are explicit no-ops" { // 默认实现只做内存 KV，不做文件 IO：接口可调用但不会读写磁盘，
    // 也不会因为路径不存在而失败。上层需要持久化时应替换 Config 实现。
    var cfg = DefaultConfig.init(testing.allocator);
    defer cfg.deinit();

    var c = cfg.config();
    try c.load("/nonexistent/zlcore-default-config.toml");
    try c.save("/nonexistent/zlcore-default-config.toml");
    try c.reload();
    try testing.expect(c.get("net.port") == null);
}

// ============================================================================
// DefaultLogger
// ============================================================================

test "default_traits: DefaultLogger filters by level and exposes setLevel" {
    var logger: DefaultLogger = .{};
    var l = logger.logger();

    try l.init();
    try testing.expectEqual(logger_traits.LogLevel.info, logger.level);

    l.setLevel(.warn);
    try testing.expectEqual(logger_traits.LogLevel.warn, logger.level);

    // 低于阈值的消息直接丢弃（不产生 stderr 输出，测试日志保持干净）
    l.log(.debug, "filtered");
    l.log(.info, "filtered");

    l.flush();
    l.deinit();
}

// ============================================================================
// DefaultResourceLimit
// ============================================================================

test "default_traits: DefaultResourceLimit setters persist and checks stay permissive" {
    var limit = DefaultResourceLimit{};
    var r = limit.resourceLimit();

    try r.init();
    try testing.expectEqual(@as(usize, 1000000), limit.max_conns);
    try testing.expectEqual(@as(usize, 0), limit.max_memory);
    try testing.expectEqual(@as(u8, 100), limit.max_cpu);

    r.setMaxConnections(1024);
    r.setMaxMemory(64 * 1024 * 1024);
    r.setMaxCpuPercent(80);
    try testing.expectEqual(@as(usize, 1024), limit.max_conns);
    try testing.expectEqual(@as(usize, 64 * 1024 * 1024), limit.max_memory);
    try testing.expectEqual(@as(u8, 80), limit.max_cpu);

    // 默认实现只保存阈值，不做真实采样，因此检查恒放行
    try testing.expect(r.checkConnection());
    try testing.expect(r.checkMemory(4096));
    try testing.expect(r.checkCpu());

    r.deinit();
}

// ============================================================================
// DefaultMetrics
// ============================================================================

// 释放 getSnapshot/collectAll 返回的指标族（name 与 metrics 归调用方所有）
fn freeFamilies(allocator: std.mem.Allocator, families: []const metrics_traits.MetricFamily) void {
    for (families) |fam| {
        allocator.free(fam.name);
        allocator.free(fam.metrics);
    }
    allocator.free(families);
}

fn findFamily(families: []const metrics_traits.MetricFamily, name: []const u8) ?metrics_traits.MetricFamily {
    for (families) |fam| {
        if (std.mem.eql(u8, fam.name, name)) return fam;
    }
    return null;
}

fn sampleValue(families: []const metrics_traits.MetricFamily, name: []const u8) ?f64 {
    const fam = findFamily(families, name) orelse return null;
    if (fam.metrics.len == 0) return null;
    return fam.metrics[0].value;
}

const TestSource = struct {
    fn collect(ptr: *anyopaque, target: *metrics_traits.Metrics) void {
        _ = ptr;
        target.counterInc("zlcore_test_source_total", 1);
    }
};

test "default_traits: DefaultMetrics accumulates counters/gauges and snapshots them" {
    var m = DefaultMetrics.init(testing.allocator);
    defer m.deinit();

    var met = m.metrics();
    met.counterInc("requests_total", 3);
    met.counterInc("requests_total", 2);
    met.gaugeSet("inflight_conns", 5);
    met.gaugeSet("inflight_conns", -7);
    // 直方图在默认实现中是显式空操作，只需保证接口可调用
    met.histogramRecord("latency_us", 1.5);

    const snap = try met.getSnapshot(testing.allocator);
    defer freeFamilies(testing.allocator, snap);

    try testing.expectEqual(@as(usize, 2), snap.len);

    const counter_fam = findFamily(snap, "requests_total") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(metrics_traits.MetricType.counter, counter_fam.type);
    try testing.expectEqual(@as(f64, 5), sampleValue(snap, "requests_total").?);

    const gauge_fam = findFamily(snap, "inflight_conns") orelse return error.TestUnexpectedResult;
    try testing.expectEqual(metrics_traits.MetricType.gauge, gauge_fam.type);
    try testing.expectEqual(@as(f64, -7), sampleValue(snap, "inflight_conns").?);
}

test "default_traits: DefaultMetrics StatsCollector drains registered sources into the snapshot" {
    var m = DefaultMetrics.init(testing.allocator);
    defer m.deinit();

    var source = TestSource{};
    var sc = m.statsCollector();
    try sc.register("zlcore_test", .{ .ptr = &source, .collectFn = TestSource.collect });

    const snap = try sc.collectAll(testing.allocator);
    defer freeFamilies(testing.allocator, snap);

    try testing.expectEqual(@as(f64, 1), sampleValue(snap, "zlcore_test_source_total").?);

    // 再次采集：source 会再写一次，计数器累积
    const snap2 = try sc.collectAll(testing.allocator);
    defer freeFamilies(testing.allocator, snap2);
    try testing.expectEqual(@as(f64, 2), sampleValue(snap2, "zlcore_test_source_total").?);
}

// ============================================================================
// DefaultEventLoop
// ============================================================================

test "default_traits: DefaultEventLoop forwards init/wait/reap/post through the trait" {
    var el = try DefaultEventLoop.init(3);
    var ev = el.eventLoop();

    try ev.init(5);
    try testing.expectEqual(@as(usize, 5), el.cpu_id);

    // 无事件：立即返回 0；带超时走 nanosleep 分支后同样返回 0
    try testing.expectEqual(@as(usize, 0), try ev.wait(0));
    try testing.expectEqual(@as(usize, 0), try ev.wait(1));

    // Mock 实现不排队事件：reap 恒为 null，post 为显式空操作
    try testing.expect(ev.reap() == null);
    ev.post(.{
        .event_type = .accept_ready,
        .handle = 1,
        .conn_id = 2,
        .listener_id = 3,
        .data = null,
    });
    try testing.expect(ev.reap() == null);

    ev.deinit();
}

// ============================================================================
// DefaultRuntime / DefaultWorker 装配链
// ============================================================================

test "default_traits: DefaultRuntime builder wires config, workers, event loop, pools" {
    var cfg = DefaultConfig.init(testing.allocator);
    defer cfg.deinit();
    try cfg.set(config_traits.Config.keys.worker_count, "2");

    var builder = DefaultRuntime.builder(testing.allocator);
    _ = builder.withConfig(cfg.config());
    _ = builder.withStackType(.userspace);
    var rt = try builder.build();
    defer rt.deinit();

    try rt.start();
    // start 幂等：重复调用不会重复分配 worker 列表
    try rt.start();

    try testing.expectEqual(@as(usize, 2), rt.getWorkerCount());

    // 配置经 builder → DefaultRuntime 内部 DefaultConfig 同步
    var rt_cfg = rt.getConfig();
    try testing.expectEqual(@as(i64, 2), rt_cfg.getInt(config_traits.Config.keys.worker_count, 0));

    // 越界 worker id 返回 null（不 panic）
    try testing.expect(rt.getWorker(99) == null);

    var w0 = rt.getWorker(0) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 0), w0.getId());

    // Worker → EventLoop
    var worker_loop = w0.getEventLoop();
    try testing.expectEqual(@as(usize, 0), try worker_loop.wait(0));

    // Worker → BufferPool（rx/tx 各自独立，容量 = DefaultWorker.init 的 capacity）
    var rx_pool = w0.getBufferPool(true);
    try testing.expectEqual(@as(usize, 1024), rx_pool.getStats().total_buffers);
    const buf = rx_pool.acquire() orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 4096), buf.len);
    rx_pool.release(buf);
    try testing.expectEqual(@as(usize, 1024), rx_pool.getStats().free_buffers);

    var tx_pool = w0.getBufferPool(false);
    try testing.expectEqual(@as(usize, 1024), tx_pool.getStats().free_buffers);

    // Worker → TaskPool
    var task_pool = w0.getTaskPool();
    try testing.expectEqual(@as(usize, 0), task_pool.getPendingCount());

    rt.stop();
}
