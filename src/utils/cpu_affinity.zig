//! CPU 亲和性绑定工具，使用 sched_setaffinity 将当前线程绑定到指定核心。
// 利用 sched_setaffinity 系统调用设置线程的 CPU 亲和性掩码
const std = @import("std");

// 将当前线程绑定到指定的 CPU 核心（通过核心 ID）
pub fn pinThreadToCore(core_id: usize) !void {
    var cpuset: std.os.linux.cpu_set_t = std.mem.zeroes(std.os.linux.cpu_set_t);
    const cpu_idx = core_id % (cpuset.len * 64);
    cpuset[cpu_idx / 64] |= (@as(u64, 1) << @as(u6, @intCast(cpu_idx % 64)));

    try std.os.linux.sched_setaffinity(0, &cpuset);
}
