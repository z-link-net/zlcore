const std = @import("std");

pub const Config = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        load: *const fn (*anyopaque, []const u8) anyerror!void,
        save: *const fn (*anyopaque, []const u8) anyerror!void,
        get: *const fn (*anyopaque, []const u8) ?[]const u8,
        set: *const fn (*anyopaque, []const u8, []const u8) anyerror!void,
        reload: *const fn (*anyopaque) anyerror!void,
        watch: *const fn (*anyopaque, []const u8, ConfigCallback) void,
    };

    pub fn load(self: *Config, path: []const u8) !void {
        return self.vtable.load(self.ptr, path);
    }

    pub fn save(self: *Config, path: []const u8) !void {
        return self.vtable.save(self.ptr, path);
    }

    pub fn get(self: *Config, key: []const u8) ?[]const u8 {
        return self.vtable.get(self.ptr, key);
    }

    pub fn set(self: *Config, key: []const u8, value: []const u8) anyerror!void {
        return self.vtable.set(self.ptr, key, value);
    }

    pub fn reload(self: *Config) !void {
        return self.vtable.reload(self.ptr);
    }

    pub fn watch(self: *Config, key: []const u8, callback: ConfigCallback) void {
        self.vtable.watch(self.ptr, key, callback);
    }

    pub fn getInt(self: Config, key: []const u8, default: i64) i64 {
        const val = self.get(key) orelse return default;
        return std.fmt.parseInt(i64, val, 10) catch default;
    }

    pub fn getBool(self: Config, key: []const u8, default: bool) bool {
        const val = self.get(key) orelse return default;
        return std.mem.eql(u8, val, "true") or std.mem.eql(u8, val, "yes") or std.mem.eql(u8, val, "1");
    }

    pub fn getDurationNs(self: Config, key: []const u8, default: u64) u64 {
        const val = self.get(key) orelse return default;
        return std.fmt.parseUnsigned(u64, val, 10) catch default;
    }

    /// 标准配置键名，推荐上层应用使用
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

pub const ConfigCallback = struct {
    ptr: *anyopaque,
    onUpdate: *const fn (*anyopaque, key: []const u8, value: []const u8) void,

    pub fn call(self: ConfigCallback, key: []const u8, value: []const u8) void {
        self.onUpdate(self.ptr, key, value);
    }
};
