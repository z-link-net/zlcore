// 基于 mmap 的热点文件缓存，通过内存映射加速文件读取
// 使用 StringHashMap 缓存已加载文件，支持并发安全的懒加载
const std = @import("std");

// 缓存文件条目，包含 mmap 映射的数据和元信息
pub const CachedFile = struct {
    data: []const u8,
    size: usize,
    mtime: i128 = 0,
    pre_indexed_header: []const u8 = "",

    // 释放 mmap 映射的内存
    pub fn deinit(self: *CachedFile) void {
        _ = std.os.linux.munmap(self.data.ptr, self.size);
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
        var path_buf: [512:0]u8 = undefined;
        const path_z = std.fmt.bufPrintZ(&path_buf, "{s}", .{path}) catch return error.PathTooLong;
        const fd_rc = std.os.linux.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (std.os.linux.errno(fd_rc) != .SUCCESS) return error.FileNotFound;
        const fd: i32 = @intCast(fd_rc);
        defer _ = std.os.linux.close(fd);

        const end_off = std.os.linux.lseek(fd, 0, 2); // SEEK_END
        if (std.os.linux.errno(end_off) != .SUCCESS) return error.SeekFailed;
        const size: usize = @intCast(end_off);

        const mmap_rc = std.os.linux.mmap(null, size, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
        if (std.os.linux.errno(mmap_rc) != .SUCCESS) return error.MmapFailed;
        const ptr: [*]const u8 = @ptrFromInt(mmap_rc);
        const data = ptr[0..size];

        const cf = try self.allocator.create(CachedFile);
        cf.* = .{
            .data = data,
            .size = size,
            .mtime = 0,
            .pre_indexed_header = "",
        };

        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.cache.get(path)) |existing_cf| {
            _ = std.os.linux.munmap(data.ptr, size);
            self.allocator.destroy(cf);
            return existing_cf;
        }

        try self.cache.put(try self.allocator.dupe(u8, path), cf);
        return cf;
    }
};
