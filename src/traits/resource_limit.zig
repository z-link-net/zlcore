// 资源限制抽象接口 - 定义连接数、内存使用和 CPU 使用率的限制检查功能
const std = @import("std");

/// 资源限制抽象对象，用于管理和检查系统资源的使用上限
pub const ResourceLimit = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque) anyerror!void,              // 初始化资源限制器
        deinit: *const fn (*anyopaque) void,                      // 反初始化资源限制器
        setMaxConnections: *const fn (*anyopaque, usize) void,    // 设置最大连接数限制
        setMaxMemory: *const fn (*anyopaque, usize) void,         // 设置最大内存使用限制（字节）
        setMaxCpuPercent: *const fn (*anyopaque, u8) void,        // 设置最大 CPU 使用率限制（百分比）
        checkConnection: *const fn (*anyopaque) bool,             // 检查是否达到连接数上限
        checkMemory: *const fn (*anyopaque, usize) bool,          // 检查新增指定大小内存后是否超出限制
        checkCpu: *const fn (*anyopaque) bool,                    // 检查是否达到 CPU 使用率上限
    };

    /// 初始化资源限制器
    pub fn init(self: *ResourceLimit) !void {
        return self.vtable.init(self.ptr);
    }

    /// 销毁资源限制器
    pub fn deinit(self: *ResourceLimit) void {
        self.vtable.deinit(self.ptr);
    }

    /// 设置最大连接数
    pub fn setMaxConnections(self: *ResourceLimit, max: usize) void {
        self.vtable.setMaxConnections(self.ptr, max);
    }

    /// 设置最大内存使用量（字节）
    pub fn setMaxMemory(self: *ResourceLimit, max: usize) void {
        self.vtable.setMaxMemory(self.ptr, max);
    }

    /// 设置最大 CPU 使用率（0-100）
    pub fn setMaxCpuPercent(self: *ResourceLimit, max: u8) void {
        self.vtable.setMaxCpuPercent(self.ptr, max);
    }

    /// 检查当前连接数是否已达上限
    pub fn checkConnection(self: *ResourceLimit) bool {
        return self.vtable.checkConnection(self.ptr);
    }

    /// 检查新增 size 字节后是否超出内存限制
    pub fn checkMemory(self: *ResourceLimit, size: usize) bool {
        return self.vtable.checkMemory(self.ptr, size);
    }

    /// 检查当前 CPU 使用率是否已达上限
    pub fn checkCpu(self: *ResourceLimit) bool {
        return self.vtable.checkCpu(self.ptr);
    }
};