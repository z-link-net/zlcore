const std = @import("std");
const traits = @import("../traits/config.zig");
const Mutex = @import("../utils/mutex.zig").Mutex;

pub const DefaultConfig = struct {
    allocator: std.mem.Allocator,
    values: std.StringHashMap([]const u8),
    observers: std.ArrayList(WatchEntry),
    mutex: Mutex = .{},

    const WatchEntry = struct {
        key: []const u8,
        callback: traits.ConfigCallback,
    };

    pub fn init(allocator: std.mem.Allocator) DefaultConfig {
        return .{
            .allocator = allocator,
            .values = std.StringHashMap([]const u8).init(allocator),
            .observers = std.ArrayList(WatchEntry).init(allocator),
        };
    }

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
        self.observers.deinit();
    }

    pub fn load(self: *DefaultConfig, path: []const u8) !void {
        _ = self; _ = path;
        // Placeholder for TOML/JSON loading
    }

    pub fn get(self: *DefaultConfig, key: []const u8) ?[]const u8 {
        return self.values.get(key);
    }

    pub fn set(self: *DefaultConfig, key: []const u8, value: []const u8) !void {
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = try self.allocator.dupe(u8, key);
        const v = try self.allocator.dupe(u8, value);
        if (try self.values.fetchPut(k, v)) |old| {
            self.allocator.free(old.key);
            self.allocator.free(old.value);
        }

        // Notify observers
        for (self.observers.items) |entry| {
            if (std.mem.eql(u8, entry.key, key)) {
                entry.callback.call(key, value);
            }
        }
    }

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

    fn vLoad(ptr: *anyopaque, path: []const u8) anyerror!void {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        return self.load(path);
    }

    fn vSave(ptr: *anyopaque, path: []const u8) anyerror!void {
        _ = ptr; _ = path;
    }

    fn vGet(ptr: *anyopaque, key: []const u8) ?[]const u8 {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        return self.get(key);
    }

    fn vSet(ptr: *anyopaque, key: []const u8, value: []const u8) anyerror!void {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        return self.set(key, value);
    }

    fn vReload(ptr: *anyopaque) anyerror!void {
        _ = ptr;
    }

    fn vWatch(ptr: *anyopaque, key: []const u8, callback: traits.ConfigCallback) void {
        const self = @as(*DefaultConfig, @ptrCast(@alignCast(ptr)));
        self.mutex.lock();
        defer self.mutex.unlock();
        const k = self.allocator.dupe(u8, key) catch return;
        self.observers.append(.{ .key = k, .callback = callback }) catch {
            self.allocator.free(k);
        };
    }
};
