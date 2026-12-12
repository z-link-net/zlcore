//! 基于 mmap 的热点文件缓存，通过内存映射加速文件读取。
// 使用 StringHashMap 缓存已加载文件，支持并发安全的懒加载
//
// 语义约定：缓存条目对调用方**不可变**；文件更新时旧条目进入 retired 列表，
// 不会被立即 munmap（避免持有旧 data 切片的请求 UAF），新请求拿到新映射。
// 因此 `getOrLoad*` 返回的 *CachedFile 指针在 FileCache 生命周期内始终有效。
const std = @import("std");
const linux = std.os.linux;

// 缓存文件条目，包含 mmap 映射的数据和元信息
pub const CachedFile = struct {
    data: []const u8,
    size: usize,
    mtime: i128 = 0,
    ctime: i128 = 0,
    inode: u64 = 0,
    pre_indexed_header: []const u8 = "",

    // 释放 mmap 映射的内存
    pub fn deinit(self: *CachedFile) void {
        if (self.size > 0) {
            _ = linux.munmap(self.data.ptr, self.size);
        }
    }
};

fn timestampNs(ts: linux.statx_timestamp) i128 {
    return @as(i128, ts.sec) * std.time.ns_per_s + ts.nsec;
}

const Mutex = @import("mutex.zig").Mutex;

/// 简单的热点文件缓存
pub const FileCache = struct {
    allocator: std.mem.Allocator,
    cache: std.StringHashMap(*CachedFile),
    /// 被新版本替换掉的旧映射：延迟到 FileCache.deinit 才释放，保证并发读者安全。
    retired: std.ArrayListUnmanaged(*CachedFile) = .empty,
    mutex: Mutex = .{},

    // 初始化文件缓存
    pub fn init(allocator: std.mem.Allocator) FileCache {
        return .{
            .allocator = allocator,
            .cache = std.StringHashMap(*CachedFile).init(allocator),
        };
    }

    fn matches(cf: *const CachedFile, size: usize, inode: u64, mtime: i128, ctime: i128) bool {
        return cf.size == size and cf.inode == inode and cf.mtime == mtime and cf.ctime == ctime;
    }

    // 获取或加载文件：缓存命中直接返回，未命中则 mmap 后缓存再返回
    pub fn getOrLoad(self: *FileCache, path: []const u8) !*CachedFile {
        var path_buf: [512:0]u8 = undefined;
        const path_z = std.fmt.bufPrintZ(&path_buf, "{s}", .{path}) catch return error.PathTooLong;
        const fd_rc = linux.open(path_z.ptr, .{ .ACCMODE = .RDONLY }, 0);
        if (linux.errno(fd_rc) != .SUCCESS) return error.FileNotFound;
        const fd: i32 = @intCast(fd_rc);
        defer _ = linux.close(fd);

        var stx: linux.Statx = undefined;
        const mask: linux.STATX = .{ .TYPE = true, .MODE = true, .INO = true, .SIZE = true, .MTIME = true, .CTIME = true };
        if (linux.errno(linux.statx(fd, "", 0x00001000, mask, &stx)) != .SUCCESS) return error.StatFailed;
        return self.getOrLoadFromFd(path, fd, stx);
    }

    /// 用调用方已校验过的 fd + statx 加载/校验缓存。
    /// - 元数据（inode/size/mtime/ctime）一致：复用旧映射；
    /// - 不一致：从同一 fd 重新 mmap，旧映射退役但不释放。
    pub fn getOrLoadFromFd(self: *FileCache, path: []const u8, fd: i32, stx: linux.Statx) !*CachedFile {
        if (stx.mode & 0o170000 != 0o100000) return error.NotRegularFile;
        const size: usize = std.math.cast(usize, stx.size) orelse return error.FileTooLarge;
        const mtime = timestampNs(stx.mtime);
        const ctime = timestampNs(stx.ctime);

        self.mutex.lock();
        if (self.cache.get(path)) |cf| {
            if (matches(cf, size, stx.ino, mtime, ctime)) {
                self.mutex.unlock();
                return cf;
            }
        }
        self.mutex.unlock();

        const data: []const u8 = if (size == 0)
            &.{}
        else blk: {
            const mmap_rc = linux.mmap(null, size, .{ .READ = true }, .{ .TYPE = .SHARED }, fd, 0);
            if (linux.errno(mmap_rc) != .SUCCESS) return error.MmapFailed;
            const ptr: [*]const u8 = @ptrFromInt(mmap_rc);
            break :blk ptr[0..size];
        };

        const cf = self.allocator.create(CachedFile) catch |err| {
            if (size > 0) _ = linux.munmap(data.ptr, size);
            return err;
        };
        cf.* = .{ .data = data, .size = size, .mtime = mtime, .ctime = ctime, .inode = stx.ino };

        self.mutex.lock();
        defer self.mutex.unlock();
        if (self.cache.getEntry(path)) |entry| {
            const old = entry.value_ptr.*;
            if (matches(old, size, stx.ino, mtime, ctime)) {
                cf.deinit();
                self.allocator.destroy(cf);
                return old;
            }
            self.retired.append(self.allocator, old) catch {
                cf.deinit();
                self.allocator.destroy(cf);
                return error.OutOfMemory;
            };
            entry.value_ptr.* = cf;
            return cf;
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
        for (self.retired.items) |cf| {
            cf.deinit();
            self.allocator.destroy(cf);
        }
        self.retired.deinit(self.allocator);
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
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlcore_fc_{d}.tmp", .{linux.getpid()});
    var path_z_buf: [129:0]u8 = undefined;
    @memcpy(path_z_buf[0..path.len], path);
    path_z_buf[path.len] = 0;
    const path_z: [*:0]const u8 = path_z_buf[0..path.len :0];
    defer _ = linux.unlink(path_z);

    const fd_rc = linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd_rc));
    const fd: i32 = @intCast(fd_rc);
    const payload = "zlcore file cache payload";
    _ = linux.write(fd, payload.ptr, payload.len);
    _ = linux.close(fd);

    var cache = FileCache.init(allocator);
    defer cache.deinit();

    const first = try cache.getOrLoad(path);
    try std.testing.expectEqual(payload.len, first.data.len);
    try std.testing.expectEqualStrings(payload, first.data);

    // 命中路径必须返回同一个映射对象，而不是重新 mmap
    const second = try cache.getOrLoad(path);
    try std.testing.expectEqual(first, second);
}

test "file_cache: changed file retires old mapping and serves new bytes" {
    const allocator = std.testing.allocator;

    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlcore_fc_chg_{d}.tmp", .{linux.getpid()});
    var path_z_buf: [129:0]u8 = undefined;
    @memcpy(path_z_buf[0..path.len], path);
    path_z_buf[path.len] = 0;
    const path_z: [*:0]const u8 = path_z_buf[0..path.len :0];
    defer _ = linux.unlink(path_z);

    const fd_rc = linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd_rc));
    _ = linux.write(@intCast(fd_rc), "old", 3);
    _ = linux.close(@intCast(fd_rc));

    var cache = FileCache.init(allocator);
    defer cache.deinit();
    const first = try cache.getOrLoad(path);
    try std.testing.expectEqualStrings("old", first.data);

    const fd2_rc = linux.open(path_z, .{ .ACCMODE = .WRONLY, .TRUNC = true }, 0o600);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd2_rc));
    _ = linux.write(@intCast(fd2_rc), "newer", 5);
    _ = linux.close(@intCast(fd2_rc));

    const second = try cache.getOrLoad(path);
    try std.testing.expect(second != first);
    try std.testing.expectEqualStrings("newer", second.data);
    // 旧指针仍可安全读取（retired 未释放；内容可能因 MAP_SHARED 反映同 inode 的原地修改）
    try std.testing.expect(first.data.len == 5 or first.data.len == 3);
}

test "file_cache: FileCache supports 0-byte empty files without mmap failure" {
    const allocator = std.testing.allocator;

    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "/tmp/zlcore_fc_zero_{d}.tmp", .{linux.getpid()});
    var path_z_buf: [129:0]u8 = undefined;
    @memcpy(path_z_buf[0..path.len], path);
    path_z_buf[path.len] = 0;
    const path_z: [*:0]const u8 = path_z_buf[0..path.len :0];
    defer _ = linux.unlink(path_z);

    const fd_rc = linux.open(path_z, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true }, 0o600);
    try std.testing.expectEqual(linux.E.SUCCESS, linux.errno(fd_rc));
    _ = linux.close(@intCast(fd_rc));

    var cache = FileCache.init(allocator);
    defer cache.deinit();

    const cf = try cache.getOrLoad(path);
    try std.testing.expectEqual(@as(usize, 0), cf.size);
    try std.testing.expectEqual(@as(usize, 0), cf.data.len);
}
