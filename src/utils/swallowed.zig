// swallowed.zig — "不得不吞掉的错误"统一计数点
//
// 规范：热路径禁止 `catch {}` 静默吞错。若失败确实没有向上返回的通道
// （例如 void 回调、尽力而为的清理路径），至少要有可观测计数，
// 否则 OOM / 事件丢失 / CSPRNG 故障在生产环境中完全不可见。
//
// 用法：
//   swallowed.note(.event_enqueue);
//   const prev = swallowed.note(.crypto_random);
//   if (prev == 0) std.log.err(...);   // 只打首条，避免故障时刷屏

const std = @import("std");

/// 吞错点分类。新增分类时同步扩展 SLOT_COUNT 即可（有编译期断言）。
pub const Site = enum(u8) {
    /// 本地事件入队失败（OOM）：accept_ready / connected 等事件丢失。
    event_enqueue,
    /// 尽力而为的 IPC（如本地承载失败后的 daemon 回滚 close）。
    ipc_best_effort,
    /// 零拷贝 TX 启用失败（调用方会回退到 SHM 拷贝路径）。
    zc_enable,
    /// 可选 socket 选项设置失败（REUSEPORT / V6ONLY 等）。
    sockopt,
    /// epoll 注册失败：该 fd 的事件可能永久不可达（尽力而为路径，须留痕）。
    epoll_register,
    /// CSPRNG 失败（安全相关，必须告警）。
    crypto_random,
    /// 线程让出失败；仅用于避免裸 catch，不影响重试。
    thread_yield,
    /// 异步日志写入/flush 失败（stdout 关闭、EPIPE 等）。
    log_write,
    /// 任务池提交失败（队列满）。
    task_submit,
    /// 日志线程空闲休眠失败。
    sleep,
    /// epoll 已注册 fd 的更新失败。
    epoll_update,
    /// 无返回通道的 TX eventfd 唤醒失败。
    tx_eventfd_notify,
    /// 共享 UDP 接收环发现无法安全消费的描述符或元数据。
    udp_rx_descriptor,
};

const SLOT_COUNT = 16;

var counters = [_]std.atomic.Value(u64){std.atomic.Value(u64).init(0)} ** SLOT_COUNT;

comptime {
    // 分类数量超过槽位会导致静默越界，编译期拦截。
    if (@typeInfo(Site).@"enum".fields.len > SLOT_COUNT) @compileError("Site 分类超过 SLOT_COUNT");
}

/// 记录一次吞错（热路径常态用法，不关心旧值）。
pub inline fn note(site: Site) void {
    _ = counters[@intFromEnum(site)].fetchAdd(1, .monotonic);
}

/// 记录一次吞错并返回累加前的旧值（用于"只打首条日志"的限流）。
pub inline fn notePrev(site: Site) u64 {
    return counters[@intFromEnum(site)].fetchAdd(1, .monotonic);
}

/// 读取某个吞错点的累计次数（诊断/测试用）。
pub inline fn count(site: Site) u64 {
    return counters[@intFromEnum(site)].load(.monotonic);
}

/// 所有吞错点的累计总数（便于一眼判断"是否发生过吞错"）。
pub fn total() u64 {
    var sum: u64 = 0;
    for (&counters) |*c| sum += c.load(.monotonic);
    return sum;
}

/// Format non-zero swallowed error counters into `buf` as `site=count ...`.
pub fn formatNonZero(buf: []u8) []const u8 {
    var pos: usize = 0;
    inline for (@typeInfo(Site).@"enum".fields) |f| {
        const c = counters[f.value].load(.monotonic);
        if (c > 0) {
            const prefix = if (pos > 0) " " else "";
            const part = std.fmt.bufPrint(buf[pos..], "{s}{s}={d}", .{ prefix, f.name, c }) catch return buf[0..pos];
            pos += part.len;
        }
    }
    return buf[0..pos];
}

test "swallowed: swallowed counters accumulate per site" {
    const before = count(.sockopt);
    try std.testing.expectEqual(before, notePrev(.sockopt));
    note(.sockopt);
    try std.testing.expectEqual(before + 2, count(.sockopt));

    // 其它分类不受影响
    const other = count(.event_enqueue);
    try std.testing.expectEqual(other, count(.event_enqueue));
    try std.testing.expect(total() >= 2);
    var buf: [256]u8 = undefined;
    try std.testing.expect(std.mem.indexOf(u8, formatNonZero(&buf), "sockopt=") != null);
}
