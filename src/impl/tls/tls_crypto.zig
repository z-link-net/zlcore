// TLS 1.3 HKDF / transcript-hash helpers extracted from tls_handshake.zig.
const std = @import("std");
const crypto = std.crypto;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.sha2.HmacSha384);
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = crypto.auth.hmac.sha2.HmacSha384;
const record = @import("tls_record.zig");
pub const CipherSuite = record.CipherSuite;

// ============================================================================
// RFC 8446 §7.1：HKDF / Transcript Hash 的哈希算法由密码套件决定。
// 0x1302 (TLS_AES_256_GCM_SHA384) 必须使用 SHA-384（48 字节 PRK/摘要/Finished），
// 0x1301 / 0x1303 / 0xCCA8 使用 SHA-256；0x00C6 记录层为 SM4-GCM，KDF 暂沿用 SHA-256。
// ============================================================================
pub const HashKind = enum { sha256, sha384 };

pub fn hashKindFor(suite: CipherSuite) HashKind {
    return switch (suite) {
        .aes_256_gcm_sha384 => .sha384,
        else => .sha256,
    };
}

pub fn hashLenOf(kind: HashKind) usize {
    return switch (kind) {
        .sha256 => Sha256.digest_length,
        .sha384 => Sha384.digest_length,
    };
}

/// 套件对应的哈希摘要长度（32 或 48），供外部（QUIC/引擎）校验密钥材料。
pub fn hashLenFor(suite: CipherSuite) usize {
    return hashLenOf(hashKindFor(suite));
}

pub fn hashData(kind: HashKind, data: []const u8, out: []u8) void {
    std.debug.assert(out.len >= hashLenOf(kind));
    switch (kind) {
        .sha256 => {
            var d: [32]u8 = undefined;
            Sha256.hash(data, &d, .{});
            @memcpy(out[0..32], &d);
        },
        .sha384 => {
            var d: [48]u8 = undefined;
            Sha384.hash(data, &d, .{});
            @memcpy(out[0..48], &d);
        },
    }
}

pub fn hkdfExtract(kind: HashKind, salt: []const u8, ikm: []const u8, out: []u8) void {
    std.debug.assert(out.len >= hashLenOf(kind));
    switch (kind) {
        .sha256 => {
            const prk = HkdfSha256.extract(salt, ikm);
            @memcpy(out[0..32], &prk);
        },
        .sha384 => {
            const prk = HkdfSha384.extract(salt, ikm);
            @memcpy(out[0..48], &prk);
        },
    }
}

/// HKDF-Expand-Label 的运行时长度实现。
/// std.crypto.tls.hkdfExpandLabel 要求 comptime len，无法用于按协商结果分支的路径。
/// P2-7 优化：预计算 info 前缀长度（2 + 1 + tls13.len + label.len + 1），
/// 避免在循环中重复计算偏移量。
fn hkdfExpandLabelDyn(comptime Hkdf: type, prk: []const u8, label: []const u8, context: []const u8, out: []u8) void {
    const tls13 = "tls13 ";
    std.debug.assert(label.len <= 255 and context.len <= 255);
    std.debug.assert(prk.len >= Hkdf.prk_length);
    var info: [2 + 1 + tls13.len + 255 + 1 + 255]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = @intCast(tls13.len + label.len);
    @memcpy(info[3..][0..tls13.len], tls13);
    // P2-7: 预计算偏移避免重复加法
    const label_start = 3 + tls13.len;
    @memcpy(info[label_start..][0..label.len], label);
    const ctx_len_pos = label_start + label.len;
    info[ctx_len_pos] = @intCast(context.len);
    const ctx_start = ctx_len_pos + 1;
    @memcpy(info[ctx_start..][0..context.len], context);
    const total_len = ctx_start + context.len;

    var prk_arr: [Hkdf.prk_length]u8 = undefined;
    @memcpy(&prk_arr, prk[0..Hkdf.prk_length]);
    Hkdf.expand(out, info[0..total_len], prk_arr);
}

pub fn expandLabel(kind: HashKind, prk: []const u8, label: []const u8, context: []const u8, out: []u8) void {
    switch (kind) {
        .sha256 => hkdfExpandLabelDyn(HkdfSha256, prk, label, context, out),
        .sha384 => hkdfExpandLabelDyn(HkdfSha384, prk, label, context, out),
    }
}

pub fn hmacDigest(kind: HashKind, key: []const u8, msg: []const u8, out: []u8) void {
    std.debug.assert(out.len >= hashLenOf(kind));
    switch (kind) {
        .sha256 => {
            var d: [32]u8 = undefined;
            HmacSha256.create(&d, msg, key);
            @memcpy(out[0..32], &d);
        },
        .sha384 => {
            var d: [48]u8 = undefined;
            HmacSha384.create(&d, msg, key);
            @memcpy(out[0..48], &d);
        },
    }
}

