// 基于 mmap 的热点文件缓存，通过内存映射加速文件读取
// 使用 StringHashMap 缓存已加载文件，支持并发安全的懒加载
const std = @import("std");

// 缓存文件条目，包含 mmap 映射的数据和元信息
pub const CachedFile = struct {
    data: []const u8,
    size: usize,
    mtime: i128,
    pre_indexed_header: []const u8,

    // 释放 mmap 映射的内存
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


    // 初始化文件缓存
    pub fn init(allocator: std.mem.Allocator) FileCache {
        return .{
            .allocator = allocator,
            .cache = std.StringHashMap(*CachedFile).init(allocator),
        };
    }

    // 获取或加载文件：缓存命中直接返回，未命中则 mmap 后缓存再返回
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
