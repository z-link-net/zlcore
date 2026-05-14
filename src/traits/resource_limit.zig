const std = @import("std");

pub const ResourceLimit = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        setMaxConnections: *const fn (*anyopaque, usize) void,
        setMaxMemory: *const fn (*anyopaque, usize) void,
        setMaxCpuPercent: *const fn (*anyopaque, u8) void,
        checkConnection: *const fn (*anyopaque) bool,
        checkMemory: *const fn (*anyopaque, usize) bool,
        checkCpu: *const fn (*anyopaque) bool,
    };

    pub fn init(self: *ResourceLimit) !void {
        return self.vtable.init(self.ptr);
    }

    pub fn deinit(self: *ResourceLimit) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn setMaxConnections(self: *ResourceLimit, max: usize) void {
        self.vtable.setMaxConnections(self.ptr, max);
    }

    pub fn setMaxMemory(self: *ResourceLimit, max: usize) void {
        self.vtable.setMaxMemory(self.ptr, max);
    }

    pub fn setMaxCpuPercent(self: *ResourceLimit, max: u8) void {
        self.vtable.setMaxCpuPercent(self.ptr, max);
    }

    pub fn checkConnection(self: *ResourceLimit) bool {
        return self.vtable.checkConnection(self.ptr);
    }

    pub fn checkMemory(self: *ResourceLimit, size: usize) bool {
        return self.vtable.checkMemory(self.ptr, size);
    }

    pub fn checkCpu(self: *ResourceLimit) bool {
        return self.vtable.checkCpu(self.ptr);
    }
};
