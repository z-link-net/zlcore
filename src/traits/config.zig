// 配置抽象接口 - 提供配置的加载、保存、读取、写入、重载和监听功能
const std = @import("std");

/// 配置抽象对象，支持通过键值对方式读写配置，支持热重载和变更监听
pub const Config = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        load: *const fn (*anyopaque, []const u8) anyerror!void,          // 从指定路径加载配置文件
        save: *const fn (*anyopaque, []const u8) anyerror!void,          // 将配置保存到指定路径
        get: *const fn (*anyopaque, []const u8) ?[]const u8,             // 根据键获取配置值
        set: *const fn (*anyopaque, []const u8, []const u8) anyerror!void, // 设置指定键的配置值
        reload: *const fn (*anyopaque) anyerror!void,                     // 重新加载配置文件
        watch: *const fn (*anyopaque, []const u8, ConfigCallback) void,  // 监听指定键的配置变更
    };

    /// 从文件路径加载配置
    pub fn load(self: *Config, path: []const u8) !void {
        return self.vtable.load(self.ptr, path);
    }

    /// 将配置保存到文件路径
    pub fn save(self: *Config, path: []const u8) !void {
        return self.vtable.save(self.ptr, path);
    }

    /// 获取指定键的配置值，不存在时返回 null
    pub fn get(self: *Config, key: []const u8) ?[]const u8 {
        return self.vtable.get(self.ptr, key);
    }

    /// 设置指定键的配置值
    pub fn set(self: *Config, key: []const u8, value: []const u8) anyerror!void {
        return self.vtable.set(self.ptr, key, value);
    }

    /// 重新加载配置
    pub fn reload(self: *Config) !void {
        return self.vtable.reload(self.ptr);
    }

    /// 监听指定键的配置变更，变更时触发回调
    pub fn watch(self: *Config, key: []const u8, callback: ConfigCallback) void {
        self.vtable.watch(self.ptr, key, callback);
    }

    /// 获取整型配置值，解析失败时返回默认值
    pub fn getInt(self: Config, key: []const u8, default: i64) i64 {
        const val = self.get(key) orelse return default;
        return std.fmt.parseInt(i64, val, 10) catch default;
    }

    /// 获取布尔型配置值，支持 "true"/"yes"/"1" 为真值
    pub fn getBool(self: Config, key: []const u8, default: bool) bool {
        const val = self.get(key) orelse return default;
        return std.mem.eql(u8, val, "true") or std.mem.eql(u8, val, "yes") or std.mem.eql(u8, val, "1");
    }

    /// 获取时长配置值（纳秒），解析失败时返回默认值
    pub fn getDurationNs(self: Config, key: []const u8, default: u64) u64 {
        const val = self.get(key) orelse return default;
        return std.fmt.parseUnsigned(u64, val, 10) catch default;
    }

    /// 预定义的配置键常量集合
    pub const keys = struct {
        pub const batch_size = "runtime.batch_size";
        pub const worker_count = "runtime.worker_count";
        pub const buffer_size = "buffer.size";
        pub const pool_size = "buffer.pool_size";
        pub const log_level = "log.level";
        pub const max_conns = "limit.max_conns";
        pub const cpu_affinity = "runtime.cpu_affinity";
        pub const stack_type = "network.stack_type";
    };
};

/// 配置变更回调对象，当配置项发生变化时触发
pub const ConfigCallback = struct {
    ptr: *anyopaque,
    onUpdate: *const fn (*anyopaque, key: []const u8, value: []const u8) void,  // 配置更新回调函数

    /// 执行配置变更回调
    pub fn call(self: ConfigCallback, key: []const u8, value: []const u8) void {
        self.onUpdate(self.ptr, key, value);
    }
};