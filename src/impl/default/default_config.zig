// 默认配置实现：基于内存 KV 存储（StringHashMap），支持观察者通知
const std = @import("std");
const traits = @import("../../traits/config.zig");
const Mutex = @import("../../utils/mutex.zig").Mutex;

// 默认配置结构体，使用 StringHashMap 存储键值对，支持变更通知
pub const DefaultConfig = struct {
    allocator: std.mem.Allocator,
    values: std.StringHashMap([]const u8),
    observers: std.ArrayList(WatchEntry),
    mutex: Mutex = .{},

    // 配置观察者条目，存储键和回调函数
    const WatchEntry = struct {
        key: []const u8,
        callback: traits.ConfigCallback,
    };

    // 初始化默认配置
    pub fn init(allocator: std.mem.Allocator) DefaultConfig {
        return .{
            .allocator = allocator,
            .values = std.StringHashMap([]const u8).init(allocator),
            .observers = .empty,
        };
    }

    // 销毁配置，释放所有键值内存和观察者列表
    pub fn deinit(self: *DefaultConfig) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.values.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
            self.allocator.free(entry.value_ptr.*);
        }
        self.values.deinit();
        for (self.observers.items) |entry| {
            self.allocator.free(entry.key);
        }
        self.observers.deinit(self.allocator);
    }

    // 从文件加载配置（当前为占位实现）
    pub fn load(self: *DefaultConfig, path: []const u8) !void {
        _ = self;
        _ = path;
        // Placeholder for TOML/JSON loading
    }

    // 获取指定键的值，不存在时返回 null
    pub fn get(self: *DefaultConfig, key: []const u8) ?[]const u8 {
        return self.values.get(key);
    }

    // 设置键值对，触发观察者回调通知
    //
    // 约定：观察者回调在持有配置锁期间同步执行，回调内不得再次调用
    // set()/watch()（会自死锁）；需要在回调中改配置时请自行投递到其他线程。
    pub fn set(self: *DefaultConfig, key: []const u8, value: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(k);
        const v = try self.allocator.dupe(u8, value);
        errdefer self.allocator.free(v);
        if (try self.values.fetchPut(k, v)) |old| {
            // fetchPut 在命中已有键时保留 map 内的原 key，仅替换 value：
            // 因此要释放的是本次新建的 k（否则 map 持有的 key 被悬垂），
            // 以及被替换下来的旧 value。
            self.allocator.free(k);
            self.allocator.free(old.value);
        }

        // Notify observers
        for (self.observers.items) |entry| {
            if (std.mem.eql(u8, entry.key, key)) {
                entry.callback.call(key, value);
            }
        }
    }

    // 返回 traits.Config 接口（虚表模式）
    pub fn config(self: *DefaultConfig) traits.Config {
        return .{
            .ptr = self,
            .vtable = &.{
                .load = vLoad,
                .save = vSave,
                .get = vGet,
                .set = vSet,
                .reload = vReload,
                .watch = vWatch,
            },
        };
    }

    // vtable：加载配置
    fn vLoad(ptr: *anyopaque, path: []const u8) anyerror!void {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        return self.load(path);
    }

    // vtable：保存配置
    fn vSave(ptr: *anyopaque, path: []const u8) anyerror!void {
        _ = ptr;
        _ = path;
    }

    // vtable：获取配置值
    fn vGet(ptr: *anyopaque, key: []const u8) ?[]const u8 {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        return self.get(key);
    }

    // vtable：设置配置值
    fn vSet(ptr: *anyopaque, key: []const u8, value: []const u8) anyerror!void {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        return self.set(key, value);
    }

    // vtable：重新加载配置
    fn vReload(ptr: *anyopaque) anyerror!void {
        _ = ptr;
    }

    // vtable：注册配置变更观察者
    fn vWatch(ptr: *anyopaque, key: []const u8, callback: traits.ConfigCallback) void {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = self.allocator.dupe(u8, key) catch return;
        self.observers.append(self.allocator, .{ .key = k, .callback = callback }) catch {
            self.allocator.free(k);
        };
    }
};
