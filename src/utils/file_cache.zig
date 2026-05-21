const std = @import("std");

pub const CachedFile = struct {
    data: []const u8,
    size: usize,
    mtime: i128,
    pre_indexed_header: []const u8,

    pub fn deinit(self: *CachedFile) void {
        std.os.munmap(@constCast(self.data));
    }
};

const Mutex = @import("mutex.zig").Mutex;

/// 简单的热点文件缓存
pub const FileCache = struct {
    allocator: std.mem.Allocator,
    cache: std.StringHashMap(*CachedFile),
    mutex: Mutex = .{},


    pub fn init(allocator: std.mem.Allocator) FileCache {
        return .{
            .allocator = allocator,
            .cache = std.StringHashMap(*CachedFile).init(allocator),
        };
    }

    pub fn getOrLoad(self: *FileCache, path: []const u8) !*CachedFile {
        self.mutex.lock();
        if (self.cache.get(path)) |cf| {
            self.mutex.unlock();
            return cf;
        }
        self.mutex.unlock();

        // 缓存未命中，执行 mmap
        const file = try std.fs.cwd().openFile(path, .{});
        defer file.close();
        const stat = try file.stat();

        const data = try std.os.mmap(
            null,
            stat.size,
            std.os.linux.PROT.READ,
            std.os.linux.MAP.SHARED,
            file.handle,
            0,
        );

        const cf = try self.allocator.create(CachedFile);
        cf.* = .{
            .data = data,
            .size = stat.size,
            .mtime = stat.mtime,
            .pre_indexed_header = "",
        };

        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.cache.get(path)) |existing_cf| {
            std.os.munmap(data);
            self.allocator.destroy(cf);
            return existing_cf;
        }

        try self.cache.put(try self.allocator.dupe(u8, path), cf);
        return cf;
    }
};
