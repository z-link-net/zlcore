// 任务池抽象接口 - 定义任务的提交、窃取和待处理任务统计功能
const std = @import("std");

/// 任务池抽象对象，支持任务提交和工作窃取（work-stealing）模式
pub const TaskPool = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, usize) anyerror!void,   // 初始化任务池，capacity 指定容量
        deinit: *const fn (*anyopaque) void,                   // 销毁任务池
        submit: *const fn (*anyopaque, Task) anyerror!void,   // 提交一个任务到任务池
        steal: *const fn (*anyopaque) ?Task,                  // 从任务池中窃取一个任务（工作窃取）
        getPendingCount: *const fn (*anyopaque) usize,         // 获取待处理任务的数量
    };

    /// 初始化任务池
    pub fn init(self: *TaskPool, capacity: usize) !void {
        return self.vtable.init(self.ptr, capacity);
    }

    /// 销毁任务池
    pub fn deinit(self: *TaskPool) void {
        self.vtable.deinit(self.ptr);
    }

    /// 向任务池提交一个任务
    pub fn submit(self: *TaskPool, task: Task) !void {
        return self.vtable.submit(self.ptr, task);
    }

    /// 从任务池窃取一个任务（用于工作窃取调度）
    pub fn steal(self: *TaskPool) ?Task {
        return self.vtable.steal(self.ptr);
    }

    /// 获取当前待处理任务的数量
    pub fn getPendingCount(self: *TaskPool) usize {
        return self.vtable.getPendingCount(self.ptr);
    }
};

/// 任务数据结构，包含任务 ID、数据和完成回调函数
pub const Task = struct {
    id: u64,                                                  // 任务唯一标识
    data: []const u8,                                          // 任务数据
    callback: *const fn (*anyopaque, []const u8) void,        // 任务完成回调
};