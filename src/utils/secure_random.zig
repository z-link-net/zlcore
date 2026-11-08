// secure_random.zig — 密码学安全随机字节生成（公共工具模块）
//
// 统一 default_crypto.zig 和 quic_crypto.zig 中重复的 getRandomBytes 实现。
// 基于 Linux getrandom 系统调用，自动处理 EINTR 重试。

const std = @import("std");

/// 生成密码学安全的随机字节序列
/// 基于 Linux getrandom 系统调用，自动处理 EINTR 重试
/// 失败时返回 error.RandomFailed（而非 @panic），让调用方决定如何处理
pub fn getRandomBytes(buf: []u8) error{RandomFailed}!void {
    if (comptime @import("builtin").os.tag == .linux) {
        var i: usize = 0;
        while (i < buf.len) {
            const remaining = buf[i..];
            const rc = std.os.linux.getrandom(remaining.ptr, remaining.len, 0);
            const signed_rc = @as(isize, @bitCast(rc));
            if (signed_rc < 0) {
                const err = -signed_rc;
                if (err == @intFromEnum(std.os.linux.E.INTR)) {
                    continue;
                }
                return error.RandomFailed;
            }
            i += @intCast(signed_rc);
        }
    } else {
        @compileError("Unsupported OS for secure random bytes");
    }
}

// ============================================================================
// 单元测试
// ============================================================================

test "secure_random: getRandomBytes produces non-zero output" {
    var buf: [32]u8 = undefined;
    try getRandomBytes(&buf);

    var has_nonzero = false;
    for (buf) |b| {
        if (b != 0) {
            has_nonzero = true;
            break;
        }
    }
    try std.testing.expect(has_nonzero);
}

test "secure_random: getRandomBytes fills entire buffer" {
    var buf: [256]u8 = undefined;
    @memset(&buf, 0);
    try getRandomBytes(&buf);

    // 256 字节全零的概率极低，应该有非零值
    var nonzero_count: usize = 0;
    for (buf) |b| {
        if (b != 0) nonzero_count += 1;
    }
    try std.testing.expect(nonzero_count > 200); // 至少 200 个非零字节
}

test "secure_random: getRandomBytes empty buffer is no-op" {
    var buf: [0]u8 = undefined;
    try getRandomBytes(&buf);
}
