//! 基于 mmap 的热点文件缓存，通过内存映射加速文件读取。
// 使用 StringHashMap 缓存已加载文件，支持并发安全的懒加载
//
// 语义约定：缓存条目在 FileCache 生命周期内**不可变**。
// 文件内容更新不会自动失效（调用方需重建 FileCache），
// 这样 getOrLoad 返回的 *CachedFile 指针可以安全地被调用方长期持有。
const std = @import("std");

// 缓存文件条目，包含 mmap 映射的数据和元信息
pub const CachedFile = struct {
    data: []const u8,
    size: usize,
    mtime: i128 = 0,
    pre_indexed_header: []const u8 = "",

    // 释放 mmap 映射的内存
    pub fn deinit(self: *CachedFile) void {
        if (self.size > 0) {
            _ = std.os.linux.munmap(self.data.ptr, self.size);
        }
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

        const data: []const u8 = if (size == 0)
            &.{}
        else blk: {
            const mmap_rc = std.os.linux.mmap(null, size, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
            if (std.os.linux.errno(mmap_rc) != .SUCCESS) return error.MmapFailed;
            const ptr: [*]const u8 = @ptrFromInt(mmap_rc);
            break :blk ptr[0..size];
        };

        const cf = self.allocator.create(CachedFile) catch |err| {
            if (size > 0) _ = std.os.linux.munmap(data.ptr, size);
            return err;
        };
        cf.* = .{
            .data = data,
            .size = size,
            .mtime = 0,
            .pre_indexed_header = "",
        };
        // 从 mmap 成功到入表之间的任何失败都必须回收映射：FileCache 没有 GC，
        // 泄漏的映射会随进程生命周期永久驻留。
        errdefer {
            cf.deinit();
            self.allocator.destroy(cf);
        }

        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.cache.get(path)) |existing_cf| {
            // 并发未命中：另一个线程先完成加载，回收本次映射后返回既有条目。
            // 这是成功路径，errdefer 不会触发，必须手动释放。
            if (size > 0) _ = std.os.linux.munmap(data.ptr, size);
            self.allocator.destroy(cf);
            return existing_cf;
        }

        const owned_path = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(owned_path);
        try self.cache.put(owned_path, cf);
        return cf;
    }

    /// 释放全部 mmap 映射、条目与键。调用后 FileCache 不可再使用。
    pub fn deinit(self: *FileCache) void {
        self.mutex.lock();
        defer self.mutex.unlock();
        var it = self.cache.iterator();
        while (it.next()) |entry| {
            const owned_path = entry.key_ptr.*;
            const cf = entry.value_ptr.*;
            cf.deinit();
            self.allocator.destroy(cf);
            self.allocator.free(owned_path);
        }
        self.cache.deinit();
    }
};

test "file_cache: FileCache reports missing files and survives empty deinit" {
    const allocator = std.testing.allocator;
    var cache = FileCache.init(allocator);
    defer cache.deinit();
    try std.testing.expectError(error.FileNotFound, cache.getOrLoad("/nonexistent/zlcore/file_cache/test"));
}

test "file_cache: FileCache maps a file once and reuses the same entry" {
    const allocator = std.testing.allocator;

    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlcore_fc_{d}.tmp", .{std.os.linux.getpid()});
    var path_z_buf: [129:0]u8 = undefined;
    @memcpy(path_z_buf[0..path.len], path);
    path_z_buf[path.len] = 0;
    const path_z: [*:0]const u8 = path_z_buf[0..path.len :0];
    defer _ = std.os.linux.unlink(path_z);

    const fd_rc = std.os.linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(fd_rc));
    const fd: i32 = @intCast(fd_rc);
    const payload = "zlcore file cache payload";
    _ = std.os.linux.write(fd, payload.ptr, payload.len);
    _ = std.os.linux.close(fd);

    var cache = FileCache.init(allocator);
    defer cache.deinit();

    const first = try cache.getOrLoad(path);
    try std.testing.expectEqual(payload.len, first.data.len);
    try std.testing.expectEqualStrings(payload, first.data);

    // 命中路径必须返回同一个映射对象，而不是重新 mmap
    const second = try cache.getOrLoad(path);
    try std.testing.expectEqual(first, second);
}

test "file_cache: FileCache supports 0-byte empty files without mmap failure" {
    const allocator = std.testing.allocator;

    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlcore_fc_zero_{d}.tmp", .{std.os.linux.getpid()});
    var path_z_buf: [129:0]u8 = undefined;
    @memcpy(path_z_buf[0..path.len], path);
    path_z_buf[path.len] = 0;
    const path_z: [*:0]const u8 = path_z_buf[0..path.len :0];
    defer _ = std.os.linux.unlink(path_z);

    const fd_rc = std.os.linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try std.testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(fd_rc));
    _ = std.os.linux.close(@intCast(fd_rc));

    var cache = FileCache.init(allocator);
    defer cache.deinit();

    const cf = try cache.getOrLoad(path);
    try std.testing.expectEqual(@as(usize, 0), cf.size);
    try std.testing.expectEqual(@as(usize, 0), cf.data.len);
}
