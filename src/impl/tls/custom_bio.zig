// zlcore/src/impl/tls/custom_bio.zig
// 阶段三：Custom Memory BIO 零拷贝内存映射抽象
// 直接绑定网络层 PacketBuf / SHM 共享内存环，杜绝中间临时堆内存中转与二次内存拷贝。

const std = @import("std");

/// 零拷贝只读输入内存缓冲区抽象
pub const ZeroCopyInputBio = struct {
    /// 外部直接借用的原始密文数据指针切片（不发生任何内存拷贝）
    buffer: []const u8,
    /// 当前已消费读取的游标偏移量
    cursor: usize = 0,

    pub fn init(data: []const u8) ZeroCopyInputBio {
        return .{
            .buffer = data,
            .cursor = 0,
        };
    }

    /// 重置输入切片
    pub fn reset(self: *ZeroCopyInputBio, data: []const u8) void {
        self.buffer = data;
        self.cursor = 0;
    }

    /// 剩余未读取字节数
    pub inline fn readableBytes(self: *const ZeroCopyInputBio) usize {
        if (self.cursor >= self.buffer.len) return 0;
        return self.buffer.len - self.cursor;
    }

    /// 查看当前可读切片（不推进游标）
    pub inline fn peek(self: *const ZeroCopyInputBio) []const u8 {
        if (self.cursor >= self.buffer.len) return &.{};
        return self.buffer[self.cursor..];
    }

    /// 读取指定长度切片并推进游标
    pub fn consume(self: *ZeroCopyInputBio, len: usize) ?[]const u8 {
        if (self.readableBytes() < len) return null;
        const slice = self.buffer[self.cursor .. self.cursor + len];
        self.cursor += len;
        return slice;
    }

    /// 跳过已读取字节
    pub fn advance(self: *ZeroCopyInputBio, len: usize) void {
        self.cursor = @min(self.cursor + len, self.buffer.len);
    }
};

/// 零拷贝直写输出内存缓冲区抽象
pub const ZeroCopyOutputBio = struct {
    /// 目标内存切片（直接指向应用层交付切片或网卡预分配 UMEM 槽位）
    destination: []u8,
    /// 当前已写入字节数
    written: usize = 0,

    pub fn init(dest: []u8) ZeroCopyOutputBio {
        return .{
            .destination = dest,
            .written = 0,
        };
    }

    /// 重置输出切片
    pub fn reset(self: *ZeroCopyOutputBio, dest: []u8) void {
        self.destination = dest;
        self.written = 0;
    }

    /// 剩余可用容量
    pub inline fn availableCapacity(self: *const ZeroCopyOutputBio) usize {
        if (self.written >= self.destination.len) return 0;
        return self.destination.len - self.written;
    }

    /// 获取当前可写入切片
    pub inline fn writableSlice(self: *ZeroCopyOutputBio) []u8 {
        if (self.written >= self.destination.len) return &.{};
        return self.destination[self.written..];
    }

    /// 写入数据并提交
    pub fn write(self: *ZeroCopyOutputBio, data: []const u8) !usize {
        const to_copy = @min(data.len, self.availableCapacity());
        if (to_copy == 0 and data.len > 0) return error.NoSpaceLeft;
        @memcpy(self.destination[self.written .. self.written + to_copy], data[0..to_copy]);
        self.written += to_copy;
        return to_copy;
    }

    /// 外部就地填充后提交推进写入游标
    pub fn commit(self: *ZeroCopyOutputBio, len: usize) !void {
        if (self.written + len > self.destination.len) return error.BufferOverflow;
        self.written += len;
    }

    /// 获取已生成的有效数据
    pub inline fn getCommitted(self: *const ZeroCopyOutputBio) []const u8 {
        return self.destination[0..self.written];
    }
};

test "custom_bio: zerocopy bio read and write" {
    const raw_data = "Hello ZLStack TLS Engine!";
    var input_bio = ZeroCopyInputBio.init(raw_data);

    try std.testing.expectEqual(raw_data.len, input_bio.readableBytes());
    const chunk1 = input_bio.consume(5).?;
    try std.testing.expectEqualStrings("Hello", chunk1);
    try std.testing.expectEqual(@as(usize, raw_data.len - 5), input_bio.readableBytes());

    var out_buf: [64]u8 = undefined;
    var output_bio = ZeroCopyOutputBio.init(&out_buf);
    const written = try output_bio.write(chunk1);
    try std.testing.expectEqual(@as(usize, 5), written);
    try std.testing.expectEqualStrings("Hello", output_bio.getCommitted());
}
