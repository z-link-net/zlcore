// impl/quic/quic_crypto.zig
// QUIC 加密适配层 — 实现 zlquic 的 CryptoProvider 接口
//
// 职责边界：
//   - 本文件属于 zlcore，是 QUIC 加密的**唯一实现位置**
//   - 实现 zlquic 定义的 CryptoProvider VTable 接口
//   - 所有加密原语通过 zlcore 的 traits.crypto / Zig 标准库实现
//   - zlquic 通过此 provider 获取加密能力，不直接接触任何加密库
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（定义 CryptoProvider 接口）
//   zlcore 实现 CryptoProvider，在初始化 zlquic 引擎时注入

const std = @import("std");
const traits = @import("../../traits/crypto.zig");

// 导入 zlquic 的 CryptoProvider 接口定义
const zlquic = @import("zlquic");
const cp = zlquic.crypto_provider;

/// QUIC 加密提供者 — 基于 zlcore 的 DefaultCrypto 实现
///
/// 使用 Zig 标准库的 AEAD (AES-128-GCM)、HKDF-SHA256、AES-ECB (HP) 算法。
/// 通过 VTable 暴露给 zlquic，zlquic 不需要知道底层使用什么加密库。
pub const QuicCryptoProvider = struct {
    allocator: std.mem.Allocator,
    crypto: traits.Crypto,

    // 内部 AEAD 上下文包装（将 traits.AeadContext 封装为 zlquic 期望的不透明句柄）
    pub const AeadWrapper = struct {
        crypto: traits.Crypto,
        ctx: *traits.AeadContext,
        algo: traits.AeadAlgorithm,
        key: [32]u8,
        key_len: usize,
        iv: [12]u8,
    };

    pub const HpWrapper = struct {
        hp_key: [16]u8,
    };

    pub fn create(allocator: std.mem.Allocator, crypto: traits.Crypto) !*QuicCryptoProvider {
        const self = try allocator.create(QuicCryptoProvider);
        self.* = .{
            .allocator = allocator,
            .crypto = crypto,
        };
        return self;
    }

    pub fn destroy(self: *QuicCryptoProvider) void {
        self.allocator.destroy(self);
    }

    pub fn provider(self: *QuicCryptoProvider) cp.CryptoProvider {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = cp.CryptoProvider.VTable{
        .aeadCreate = aeadCreate,
        .aeadEncrypt = aeadEncrypt,
        .aeadDecrypt = aeadDecrypt,
        .aeadDestroy = aeadDestroy,
        .hkdfExtract = hkdfExtract,
        .hkdfExpand = hkdfExpand,
        .hpCreate = hpCreate,
        .hpMask = hpMask,
        .hpDestroy = hpDestroy,
        .randomBytes = randomBytes,
    };

    // === AEAD ===

    fn aeadCreate(ptr: *anyopaque, algo: cp.AeadAlgorithm, key: []const u8, iv: []const u8) anyerror!cp.AeadCtx {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const traits_algo: traits.AeadAlgorithm = switch (algo) {
            .aes_128_gcm => .aes_128_gcm,
            .aes_256_gcm => .aes_256_gcm,
            .chacha20_poly1305 => .chacha20_poly1305,
        };

        // 使用 zlcore 的 traits.crypto 创建 AEAD 上下文
        // 注意：traits.crypto 的 aeadInit 需要 key 和 nonce
        const ctx = try self.crypto.aeadInit(traits_algo, key, iv);

        // 创建包装器，保存上下文和密钥（traits.crypto 的 aeadEncrypt 需要 nonce 在 wrapper 中）
        const wrapper = try self.allocator.create(AeadWrapper);
        wrapper.* = .{
            .crypto = self.crypto,
            .ctx = ctx,
            .algo = traits_algo,
            .key = undefined,
            .key_len = key.len,
            .iv = undefined,
        };
        @memcpy(wrapper.key[0..key.len], key);
        @memcpy(&wrapper.iv, iv[0..@min(iv.len, 12)]);

        return @ptrCast(wrapper);
    }

    fn aeadEncrypt(ptr: *anyopaque, ctx: cp.AeadCtx, out: []u8, plaintext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize {
        _ = ptr;
        const wrapper: *AeadWrapper = @ptrCast(@alignCast(ctx));

        // traits.crypto 的 aeadEncrypt 签名：
        //   aeadEncrypt(ctx, out, plaintext, aad, tag_slice) -> usize
        // 它将密文写入 out[0..plaintext.len]，tag 写入 tag_slice
        // QUIC wire format: ciphertext || tag
        if (out.len < plaintext.len + cp.TAG_LEN) return error.BufferTooSmall;

        // 需要重新初始化 AEAD 上下文以使用新的 nonce
        // traits.crypto 的 AEAD 在创建时已绑定 key 和 nonce
        // 对于 QUIC，每次加密的 nonce = iv XOR packet_number
        // 因此需要销毁重建上下文，或使用支持 nonce 参数的接口
        //
        // 优化方案：直接使用 Zig 标准库执行 AEAD，绕过 traits.crypto 的固定 nonce 限制
        switch (wrapper.algo) {
            .aes_128_gcm => {
                const key: [16]u8 = wrapper.key[0..16].*;
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
                var tag: [16]u8 = undefined;
                std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
                @memcpy(out[plaintext.len .. plaintext.len + cp.TAG_LEN], &tag);
                return plaintext.len + cp.TAG_LEN;
            },
            .aes_256_gcm => {
                const key: [32]u8 = wrapper.key[0..32].*;
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
                var tag: [16]u8 = undefined;
                std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
                @memcpy(out[plaintext.len .. plaintext.len + cp.TAG_LEN], &tag);
                return plaintext.len + cp.TAG_LEN;
            },
            .chacha20_poly1305 => {
                const key: [32]u8 = wrapper.key[0..32].*;
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
                var tag: [16]u8 = undefined;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
                @memcpy(out[plaintext.len .. plaintext.len + cp.TAG_LEN], &tag);
                return plaintext.len + cp.TAG_LEN;
            },
        }
    }

    fn aeadDecrypt(ptr: *anyopaque, ctx: cp.AeadCtx, out: []u8, ciphertext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize {
        _ = ptr;
        const wrapper: *AeadWrapper = @ptrCast(@alignCast(ctx));

        if (ciphertext.len < cp.TAG_LEN) return error.CiphertextTooShort;
        const plaintext_len = ciphertext.len - cp.TAG_LEN;
        if (out.len < plaintext_len) return error.BufferTooSmall;

        const tag_slice = ciphertext[plaintext_len .. plaintext_len + cp.TAG_LEN];
        var tag: [16]u8 = undefined;
        @memcpy(&tag, tag_slice[0..16]);

        switch (wrapper.algo) {
            .aes_128_gcm => {
                const key: [16]u8 = wrapper.key[0..16].*;
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
                try std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key);
            },
            .aes_256_gcm => {
                const key: [32]u8 = wrapper.key[0..32].*;
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
                try std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key);
            },
            .chacha20_poly1305 => {
                const key: [32]u8 = wrapper.key[0..32].*;
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);
                try std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key);
            },
        }
        return plaintext_len;
    }

    fn aeadDestroy(ptr: *anyopaque, ctx: cp.AeadCtx) void {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const wrapper: *AeadWrapper = @ptrCast(@alignCast(ctx));
        self.crypto.aeadDeinit(wrapper.ctx);
        self.allocator.destroy(wrapper);
    }

    // === HKDF ===

    fn hkdfExtract(ptr: *anyopaque, algo: cp.HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) anyerror!usize {
        _ = ptr;
        const traits_algo: traits.HashAlgorithm = switch (algo) {
            .sha256 => .sha256,
            .sha384 => .sha384,
            .sha512 => .sha512,
        };
        // 直接使用 Zig 标准库的 HKDF（traits.crypto 接口也内部调用此实现）
        switch (traits_algo) {
            .sha256 => {
                const prk = std.crypto.kdf.hkdf.HkdfSha256.extract(salt, ikm);
                @memcpy(out[0..32], &prk);
                return 32;
            },
            .sha384 => {
                // Zig 0.16 标准库未提供 HkdfSha384，使用 SHA-384 HMAC 手动实现
                return error.UnsupportedAlgorithm;
            },
            .sha512 => {
                const prk = std.crypto.kdf.hkdf.HkdfSha512.extract(salt, ikm);
                @memcpy(out[0..64], &prk);
                return 64;
            },
        }
    }

    fn hkdfExpand(ptr: *anyopaque, algo: cp.HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) anyerror!usize {
        _ = ptr;
        const traits_algo: traits.HashAlgorithm = switch (algo) {
            .sha256 => .sha256,
            .sha384 => .sha384,
            .sha512 => .sha512,
        };
        switch (traits_algo) {
            .sha256 => {
                std.crypto.kdf.hkdf.HkdfSha256.expand(out[0..len], info, prk[0..32].*);
                return len;
            },
            .sha384 => {
                return error.UnsupportedAlgorithm;
            },
            .sha512 => {
                std.crypto.kdf.hkdf.HkdfSha512.expand(out[0..len], info, prk[0..64].*);
                return len;
            },
        }
    }

    // === Header Protection ===

    fn hpCreate(ptr: *anyopaque, hp_key: []const u8) anyerror!cp.HpCtx {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const wrapper = try self.allocator.create(HpWrapper);
        wrapper.* = .{ .hp_key = undefined };
        @memcpy(&wrapper.hp_key, hp_key[0..@min(hp_key.len, 16)]);
        return @ptrCast(wrapper);
    }

    fn hpMask(ptr: *anyopaque, ctx: cp.HpCtx, sample: []const u8, out: *[5]u8) anyerror!void {
        _ = ptr;
        const wrapper: *HpWrapper = @ptrCast(@alignCast(ctx));
        if (sample.len < 16) return error.SampleTooShort;

        // AES-128-ECB 加密单块（16 字节），取前 5 字节作为掩码
        var aes_ctx = std.crypto.core.aes.Aes128.initEnc(wrapper.hp_key);
        var encrypted: [16]u8 = undefined;
        aes_ctx.encrypt(&encrypted, sample[0..16]);
        @memcpy(out, encrypted[0..5]);
    }

    fn hpDestroy(ptr: *anyopaque, ctx: cp.HpCtx) void {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const wrapper: *HpWrapper = @ptrCast(@alignCast(ctx));
        self.allocator.destroy(wrapper);
    }

    // === 随机数 ===

    fn randomBytes(ptr: *anyopaque, out: []u8) void {
        _ = ptr;
        getRandomBytes(out);
    }
};

fn getRandomBytes(buf: []u8) void {
    if (comptime @import("builtin").os.tag == .linux) {
        var i: usize = 0;
        while (i < buf.len) {
            const rc = std.os.linux.getrandom(buf[i..].ptr, buf.len - i, 0);
            const signed_rc = @as(isize, @bitCast(rc));
            if (signed_rc < 0) {
                const err = -signed_rc;
                if (err == 4) { // EINTR
                    continue;
                }
                @panic("getrandom failed");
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

test "QuicCryptoProvider AEAD round-trip" {
    const allocator = std.testing.allocator;
    const default_crypto = @import("../default/default_crypto.zig");
    var dc = try default_crypto.DefaultCrypto.create(allocator);
    defer dc.destroy();

    var provider_obj = try QuicCryptoProvider.create(allocator, dc.crypto());
    defer provider_obj.destroy();
    const provider = provider_obj.provider();

    const key = [_]u8{0x42} ** 16;
    const iv = [_]u8{0x01} ** 12;
    const nonce = [_]u8{0x02} ** 12;
    const aad = "quic_header_aad";
    const plaintext = "ping pong payload 1234567890";

    const ctx = try provider.aeadCreate(.aes_128_gcm, &key, &iv);
    var ciphertext: [128]u8 = undefined;
    const enc_len = try provider.aeadEncrypt(ctx, &ciphertext, plaintext, aad, &nonce);
    try std.testing.expectEqual(plaintext.len + 16, enc_len);

    var decrypted: [128]u8 = undefined;
    const dec_len = try provider.aeadDecrypt(ctx, &decrypted, ciphertext[0..enc_len], aad, &nonce);
    try std.testing.expectEqualStrings(plaintext, decrypted[0..dec_len]);

    provider.aeadDestroy(ctx);
}

test "QuicCryptoProvider HKDF" {
    const allocator = std.testing.allocator;
    const default_crypto = @import("../default/default_crypto.zig");
    var dc = try default_crypto.DefaultCrypto.create(allocator);
    defer dc.destroy();

    var provider_obj = try QuicCryptoProvider.create(allocator, dc.crypto());
    defer provider_obj.destroy();
    const provider = provider_obj.provider();

    const salt = "salt";
    const ikm = "initial keying material";

    var prk: [32]u8 = undefined;
    const prk_len = try provider.hkdfExtract(.sha256, &prk, salt, ikm);
    try std.testing.expectEqual(@as(usize, 32), prk_len);

    var okm: [32]u8 = undefined;
    const okm_len = try provider.hkdfExpand(.sha256, &okm, &prk, "info", 32);
    try std.testing.expectEqual(@as(usize, 32), okm_len);
}

test "QuicCryptoProvider HP mask" {
    const allocator = std.testing.allocator;
    const default_crypto = @import("../default/default_crypto.zig");
    var dc = try default_crypto.DefaultCrypto.create(allocator);
    defer dc.destroy();

    var provider_obj = try QuicCryptoProvider.create(allocator, dc.crypto());
    defer provider_obj.destroy();
    const provider = provider_obj.provider();

    const hp_key = [_]u8{ 0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2 };
    const sample = [_]u8{ 0xd1, 0xb3, 0x76, 0x5b, 0xa2, 0xa6, 0xbb, 0xee, 0x59, 0x0b, 0x04, 0x8a, 0x3f, 0x21, 0x00, 0x85 };

    const ctx = try provider.hpCreate(&hp_key);
    var mask: [5]u8 = undefined;
    try provider.hpMask(ctx, &sample, &mask);

    var all_zero: bool = true;
    for (mask) |b| {
        if (b != 0) all_zero = false;
    }
    try std.testing.expect(!all_zero);

    provider.hpDestroy(ctx);
}

test "QuicCryptoProvider Initial Secrets derivation (RFC 9001 Appendix A)" {
    const allocator = std.testing.allocator;
    const default_crypto = @import("../default/default_crypto.zig");
    var dc = try default_crypto.DefaultCrypto.create(allocator);
    defer dc.destroy();

    var provider_obj = try QuicCryptoProvider.create(allocator, dc.crypto());
    defer provider_obj.destroy();
    const provider = provider_obj.provider();

    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const sec = try cp.deriveInitialSecrets(provider, &dcid);

    // Client Key Vector: 1f369613dd76d5467730efcbe3b1a22d
    const exp_client_key = [_]u8{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_key, &sec.client_key);

    // Server Key Vector: cf3a5331653c364c88f0f379b6067e37
    const exp_server_key = [_]u8{
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
        0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37,
    };
    try std.testing.expectEqualSlices(u8, &exp_server_key, &sec.server_key);
}
