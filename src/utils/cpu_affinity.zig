const std = @import("std");

pub fn pinThreadToCore(core_id: usize) !void {
    var cpuset: std.os.linux.cpu_set_t = std.mem.zeroes(std.os.linux.cpu_set_t);
    const cpu_idx = core_id % (cpuset.len * 64);
    cpuset[cpu_idx / 64] |= (@as(u64, 1) << @as(u6, @intCast(cpu_idx % 64)));
    
    try std.os.linux.sched_setaffinity(0, &cpuset);
}
