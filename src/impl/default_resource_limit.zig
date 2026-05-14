const std = @import("std");
const traits = @import("../traits/resource_limit.zig");

pub const DefaultResourceLimit = struct {
    max_conns: usize = 1000000,
    max_memory: usize = 0,
    max_cpu: u8 = 100,

    pub fn resourceLimit(self: *DefaultResourceLimit) traits.ResourceLimit {
        return .{
            .ptr = self,
            .vtable = &.{
                .init = vInit,
                .deinit = vDeinit,
                .setMaxConnections = vSetMaxConnections,
                .setMaxMemory = vSetMaxMemory,
                .setMaxCpuPercent = vSetMaxCpuPercent,
                .checkConnection = vCheckConnection,
                .checkMemory = vCheckMemory,
                .checkCpu = vCheckCpu,
            },
        };
    }

    fn vInit(ptr: *anyopaque) anyerror!void { _ = ptr; }
    fn vDeinit(ptr: *anyopaque) void { _ = ptr; }
    fn vSetMaxConnections(ptr: *anyopaque, max: usize) void {
        const self = @as(*DefaultResourceLimit, @ptrCast(@alignCast(ptr)));
        self.max_conns = max;
    }
    fn vSetMaxMemory(ptr: *anyopaque, max: usize) void {
        const self = @as(*DefaultResourceLimit, @ptrCast(@alignCast(ptr)));
        self.max_memory = max;
    }
    fn vSetMaxCpuPercent(ptr: *anyopaque, max: u8) void {
        const self = @as(*DefaultResourceLimit, @ptrCast(@alignCast(ptr)));
        self.max_cpu = max;
    }
    fn vCheckConnection(ptr: *anyopaque) bool {
        _ = ptr; return true;
    }
    fn vCheckMemory(ptr: *anyopaque, size: usize) bool {
        _ = ptr; _ = size; return true;
    }
    fn vCheckCpu(ptr: *anyopaque) bool {
        _ = ptr; return true;
    }
};
