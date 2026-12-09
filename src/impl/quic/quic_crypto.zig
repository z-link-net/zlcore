//! QUIC 加密适配层，实现 zlquic 的 CryptoProvider 接口。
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
const secure_random = @import("../../utils/secure_random.zig");
const swallowed = @import("../../utils/swallowed.zig");

// 兼容层：Zig 0.16 标准库提供了 HkdfSha256/HkdfSha512 别名但未提供 HkdfSha384。
// 使用 HmacSha384 构造 HKDF，与 default_crypto.zig 保持一致。
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);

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

    pub const Aes128Enc = std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes128);
    pub const Aes256Enc = std.crypto.core.aes.AesEncryptCtx(std.crypto.core.aes.Aes256);
    pub const Ghash = std.crypto.onetimeauth.Ghash;

    // P2-8: 内部 AEAD 上下文包装（将 traits.AeadContext 封装为 zlquic 期望的不透明句柄）
    pub const AeadWrapper = struct {
        crypto: traits.Crypto,
        ctx: *traits.AeadContext,
        algo: traits.AeadAlgorithm,
        key: [32]u8,
        key_len: usize,
        iv: [12]u8,
        // 预展开的 AES-128 / AES-256 上下文与 GHASH H 密钥（消除每包重复 Key Expansion）
        aes128: ?Aes128Enc = null,
        h128: [16]u8 = [_]u8{0} ** 16,
        ghash128: ?Ghash = null,
        aes256: ?Aes256Enc = null,
        h256: [16]u8 = [_]u8{0} ** 16,
        ghash256: ?Ghash = null,
    };

    pub const HpWrapper = struct {
        hp_key: [16]u8,
        aes_ctx: Aes128Enc,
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

    // ============================================================================
    // AEAD
    // ============================================================================

    fn aeadCreate(ptr: *anyopaque, algo: cp.AeadAlgorithm, key: []const u8, iv: []const u8) anyerror!cp.AeadCtx {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const traits_algo: traits.AeadAlgorithm = switch (algo) {
            .aes_128_gcm => .aes_128_gcm,
            .aes_256_gcm => .aes_256_gcm,
            .chacha20_poly1305 => .chacha20_poly1305,
        };

        // 使用 zlcore 的 traits.crypto 创建 AEAD 上下文
        const ctx = try self.crypto.aeadInit(traits_algo, key, iv);

        // 创建包装器，保存上下文和密钥
        const wrapper = try self.allocator.create(AeadWrapper);
        wrapper.* = .{
            .crypto = self.crypto,
            .ctx = ctx,
            .algo = traits_algo,
            .key = undefined,
            .key_len = key.len,
            .iv = undefined,
            .aes128 = null,
            .h128 = [_]u8{0} ** 16,
            .aes256 = null,
            .h256 = [_]u8{0} ** 16,
        };
        @memcpy(wrapper.key[0..key.len], key);
        @memcpy(&wrapper.iv, iv[0..@min(iv.len, 12)]);

        // 预展开轮密钥与 GHASH H 密钥，消除每包重复密钥扩展开销
        if (traits_algo == .aes_128_gcm and key.len >= 16) {
            const k16: [16]u8 = key[0..16].*;
            const enc = std.crypto.core.aes.Aes128.initEnc(k16);
            var h: [16]u8 = undefined;
            const zeros = [_]u8{0} ** 16;
            enc.encrypt(&h, &zeros);
            wrapper.aes128 = enc;
            wrapper.h128 = h;
            wrapper.ghash128 = Ghash.initForBlockCount(&h, 128);
        } else if (traits_algo == .aes_256_gcm and key.len >= 32) {
            const k32: [32]u8 = key[0..32].*;
            const enc = std.crypto.core.aes.Aes256.initEnc(k32);
            var h: [16]u8 = undefined;
            const zeros = [_]u8{0} ** 16;
            enc.encrypt(&h, &zeros);
            wrapper.aes256 = enc;
            wrapper.h256 = h;
            wrapper.ghash256 = Ghash.initForBlockCount(&h, 128);
        }

        return @ptrCast(wrapper);
    }

    fn aeadEncrypt(ptr: *anyopaque, ctx: cp.AeadCtx, out: []u8, plaintext: []const u8, aad: []const u8, nonce: []const u8) anyerror!usize {
        _ = ptr;
        const wrapper: *AeadWrapper = @ptrCast(@alignCast(ctx));

        if (out.len < plaintext.len + cp.TAG_LEN) return error.BufferTooSmall;

        switch (wrapper.algo) {
            .aes_128_gcm => {
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);

                if (wrapper.aes128) |aes| {
                    const h = wrapper.h128;
                    var t: [16]u8 = undefined;
                    var j: [16]u8 = undefined;
                    j[0..12].* = nonce_fixed;
                    std.mem.writeInt(u32, j[12..16], 1, .big);
                    aes.encrypt(&t, &j);

                    var mac = if (wrapper.ghash128) |tmpl| tmpl else Ghash.initForBlockCount(&h, 128);
                    mac.update(aad);
                    mac.pad();

                    std.mem.writeInt(u32, j[12..16], 2, .big);
                    std.crypto.core.modes.ctr(@TypeOf(aes), aes, out[0..plaintext.len], plaintext, j, .big);
                    mac.update(out[0..plaintext.len]);
                    mac.pad();

                    var final_block = h;
                    std.mem.writeInt(u64, final_block[0..8], @as(u64, aad.len) * 8, .big);
                    std.mem.writeInt(u64, final_block[8..16], @as(u64, plaintext.len) * 8, .big);
                    mac.update(&final_block);
                    var tag: [16]u8 = undefined;
                    mac.final(&tag);
                    for (t, 0..) |x, i| {
                        tag[i] ^= x;
                    }
                    @memcpy(out[plaintext.len .. plaintext.len + cp.TAG_LEN], &tag);
                    return plaintext.len + cp.TAG_LEN;
                } else {
                    const key: [16]u8 = wrapper.key[0..16].*;
                    var tag: [16]u8 = undefined;
                    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce_fixed, key);
                    @memcpy(out[plaintext.len .. plaintext.len + cp.TAG_LEN], &tag);
                    return plaintext.len + cp.TAG_LEN;
                }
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
                var nonce_fixed: [12]u8 = undefined;
                @memcpy(&nonce_fixed, nonce[0..@min(nonce.len, 12)]);

                if (wrapper.aes128) |aes| {
                    const h = wrapper.h128;
                    var t: [16]u8 = undefined;
                    var j: [16]u8 = undefined;
                    j[0..12].* = nonce_fixed;
                    std.mem.writeInt(u32, j[12..16], 1, .big);
                    aes.encrypt(&t, &j);

                    var mac = if (wrapper.ghash128) |tmpl| tmpl else Ghash.initForBlockCount(&h, 128);
                    mac.update(aad);
                    mac.pad();

                    mac.update(ciphertext[0..plaintext_len]);
                    mac.pad();

                    var final_block = h;
                    std.mem.writeInt(u64, final_block[0..8], @as(u64, aad.len) * 8, .big);
                    std.mem.writeInt(u64, final_block[8..16], @as(u64, plaintext_len) * 8, .big);
                    mac.update(&final_block);
                    var computed_tag: [16]u8 = undefined;
                    mac.final(&computed_tag);
                    for (t, 0..) |x, i| {
                        computed_tag[i] ^= x;
                    }

                    if (!std.crypto.timing_safe.eql([16]u8, computed_tag, tag)) {
                        @memset(out[0..plaintext_len], 0);
                        return error.AuthenticationFailed;
                    }

                    std.mem.writeInt(u32, j[12..16], 2, .big);
                    std.crypto.core.modes.ctr(@TypeOf(aes), aes, out[0..plaintext_len], ciphertext[0..plaintext_len], j, .big);
                } else {
                    const key: [16]u8 = wrapper.key[0..16].*;
                    std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(out[0..plaintext_len], ciphertext[0..plaintext_len], tag, aad, nonce_fixed, key) catch return error.AuthenticationFailed;
                }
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

    // ============================================================================
    // HKDF
    // ============================================================================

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
                // Zig 0.16 标准库未提供 HkdfSha384 别名，使用 HmacSha384 构造
                const prk = HkdfSha384.extract(salt, ikm);
                @memcpy(out[0..48], &prk);
                return 48;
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
                HkdfSha384.expand(out[0..len], info, prk[0..48].*);
                return len;
            },
            .sha512 => {
                std.crypto.kdf.hkdf.HkdfSha512.expand(out[0..len], info, prk[0..64].*);
                return len;
            },
        }
    }

    // ============================================================================
    // Header Protection
    // ============================================================================

    fn hpCreate(ptr: *anyopaque, hp_key: []const u8) anyerror!cp.HpCtx {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const wrapper = try self.allocator.create(HpWrapper);
        var k: [16]u8 = undefined;
        @memcpy(&k, hp_key[0..@min(hp_key.len, 16)]);
        wrapper.* = .{
            .hp_key = k,
            .aes_ctx = std.crypto.core.aes.Aes128.initEnc(k),
        };
        return @ptrCast(wrapper);
    }

    fn hpMask(ptr: *anyopaque, ctx: cp.HpCtx, sample: []const u8, out: *[5]u8) anyerror!void {
        _ = ptr;
        const wrapper: *HpWrapper = @ptrCast(@alignCast(ctx));
        if (sample.len < 16) return error.SampleTooShort;

        var encrypted: [16]u8 = undefined;
        const s_arr: *const [16]u8 = sample[0..16];
        wrapper.aes_ctx.encrypt(&encrypted, s_arr);
        @memcpy(out, encrypted[0..5]);
    }

    fn hpDestroy(ptr: *anyopaque, ctx: cp.HpCtx) void {
        const self: *QuicCryptoProvider = @ptrCast(@alignCast(ptr));
        const wrapper: *HpWrapper = @ptrCast(@alignCast(ctx));
        self.allocator.destroy(wrapper);
    }

    // ============================================================================
    // 随机数
    // ============================================================================

    fn randomBytes(ptr: *anyopaque, out: []u8) void {
        _ = ptr;
        secure_random.getRandomBytes(out) catch {
            @memset(out, 0);
            if (swallowed.notePrev(.crypto_random) == 0) {
                std.log.err("quic_crypto: CSPRNG failed, zero-filled {d} bytes", .{out.len});
            }
        };
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "quic_crypto: QuicCryptoProvider AEAD round-trip" {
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

test "quic_crypto: QuicCryptoProvider HKDF" {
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

test "quic_crypto: QuicCryptoProvider HP mask" {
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

test "quic_crypto: QuicCryptoProvider Initial Secrets derivation (RFC 9001 Appendix A)" {
    const allocator = std.testing.allocator;
    const default_crypto = @import("../default/default_crypto.zig");
    var dc = try default_crypto.DefaultCrypto.create(allocator);
    defer dc.destroy();

    var provider_obj = try QuicCryptoProvider.create(allocator, dc.crypto());
    defer provider_obj.destroy();
    const provider = provider_obj.provider();

    const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    const sec = try cp.deriveInitialSecrets(provider, &dcid);

    // 客户端 Key Vector：1f369613dd76d5467730efcbe3b1a22d
    const exp_client_key = [_]u8{
        0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
        0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d,
    };
    try std.testing.expectEqualSlices(u8, &exp_client_key, &sec.client_key);

    // 服务端 Key Vector：cf3a5331653c364c88f0f379b6067e37
    const exp_server_key = [_]u8{
        0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
        0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37,
    };
    try std.testing.expectEqualSlices(u8, &exp_server_key, &sec.server_key);
}

// P3-16: QUIC 端到端加密-解密往返测试
// 验证 QUIC Initial 密钥派生 → AEAD 加密 → AEAD 解密 的完整链路
test "quic_crypto: QuicCryptoProvider end-to-end encrypt/decrypt roundtrip" {
    const allocator = std.testing.allocator;
    const default_crypto = @import("../default/default_crypto.zig");
    var dc = try default_crypto.DefaultCrypto.create(allocator);
    defer dc.destroy();

    var provider_obj = try QuicCryptoProvider.create(allocator, dc.crypto());
    defer provider_obj.destroy();
    const provider = provider_obj.provider();

    // 1. 派生 Initial Secrets
    const dcid = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    const sec = try cp.deriveInitialSecrets(provider, &dcid);

    // 2. 使用 client_key 加密一段 QUIC payload
    const plaintext = "QUIC_INITIAL_PAYLOAD_TEST_DATA_12345678";
    var ciphertext: [256]u8 = undefined;
    const aad = [_]u8{ 0xC0, 0x00, 0x00, 0x00, 0x01, 0x08 }; // QUIC long header prefix

    const ctx = try provider.aeadCreate(.aes_128_gcm, &sec.client_key, &sec.client_iv);
    const nonce = [_]u8{0x02} ** 12;
    const ct_len = try provider.aeadEncrypt(ctx, &ciphertext, plaintext, &aad, &nonce);

    // 密文长度 = 明文 + 16 字节 tag
    try std.testing.expectEqual(plaintext.len + 16, ct_len);

    // 3. 使用相同密钥解密
    var decrypted: [256]u8 = undefined;
    const pt_len = try provider.aeadDecrypt(ctx, &decrypted, ciphertext[0..ct_len], &aad, &nonce);

    // 验证解密结果与原文一致
    try std.testing.expectEqual(plaintext.len, pt_len);
    try std.testing.expectEqualSlices(u8, plaintext, decrypted[0..pt_len]);

    // 4. 篡改密文验证完整性
    ciphertext[5] ^= 0xFF;
    const tampered = provider.aeadDecrypt(ctx, &decrypted, ciphertext[0..ct_len], &aad, &nonce);
    try std.testing.expectError(error.AuthenticationFailed, tampered);

    provider.aeadDestroy(ctx);
}
