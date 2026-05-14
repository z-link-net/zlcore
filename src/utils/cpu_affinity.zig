const std = @import("std");

pub fn pinThreadToCore(core_id: usize) !void {
    var cpuset: std.os.linux.cpu_set_t = std.mem.zeroes(std.os.linux.cpu_set_t);
    const cpu_idx = core_id % (@typeInfo(std.os.linux.cpu_set_t).Struct.fields.len * 64);
    cpuset[cpu_idx / 64] |= (@as(u64, 1) << @as(u6, @intCast(cpu_idx % 64)));
    
    const rc = std.os.linux.sched_setaffinity(0, @sizeOf(std.os.linux.cpu_set_t), &cpuset);
    if (rc != 0) return error.SchedSetAffinityFailed;
}
