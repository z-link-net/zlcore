//! 默认资源限制实现：基于预设阈值的简单限制检查。
const std = @import("std");
const traits = @import("../../traits/resource_limit.zig");

// 默认资源限制结构体，包含最大连接数、内存和 CPU 阈值
pub const DefaultResourceLimit = struct {
    max_conns: usize = 1000000,
    max_memory: usize = 0,
    max_cpu: u8 = 100,

    // 返回 traits.ResourceLimit 接口（虚表模式）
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

    // vtable：初始化资源限制
    fn vInit(ptr: *anyopaque) anyerror!void {
        _ = ptr;
    }
    // vtable：销毁资源限制
    fn vDeinit(ptr: *anyopaque) void {
        _ = ptr;
    }
    // vtable：设置最大连接数
    fn vSetMaxConnections(ptr: *anyopaque, max: usize) void {
        const self = @as(*DefaultResourceLimit, @ptrCast(@alignCast(ptr)));
        self.max_conns = max;
    }
    // vtable：设置最大内存（字节）
    fn vSetMaxMemory(ptr: *anyopaque, max: usize) void {
        const self = @as(*DefaultResourceLimit, @ptrCast(@alignCast(ptr)));
        self.max_memory = max;
    }
    // vtable：设置最大 CPU 使用率百分比
    fn vSetMaxCpuPercent(ptr: *anyopaque, max: u8) void {
        const self = @as(*DefaultResourceLimit, @ptrCast(@alignCast(ptr)));
        self.max_cpu = max;
    }
    // vtable：检查连接数是否超限（始终返回 true）
    fn vCheckConnection(ptr: *anyopaque) bool {
        _ = ptr;
        return true;
    }
    fn vCheckMemory(ptr: *anyopaque, size: usize) bool {
        _ = ptr;
        _ = size;
        return true;
    }
    // vtable：检查 CPU 是否超限（始终返回 true）
    fn vCheckCpu(ptr: *anyopaque) bool {
        _ = ptr;
        return true;
    }
};
