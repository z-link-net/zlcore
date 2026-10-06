// 默认加密实现：使用 Zig 标准库提供的 AEAD、哈希、HMAC、HKDF 和密钥交换算法
const std = @import("std");
const traits = @import("../../traits/crypto.zig");

// 兼容层：Zig 0.16 标准库提供了 HkdfSha256/HkdfSha512 别名但未提供 HkdfSha384。
// 此处统一封装，跟踪 Zig 标准库演进；若未来版本补充了 HkdfSha384 别名则可直接替换。
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);

// 默认加密结构体，封装 Zig 标准库加密能力
pub const DefaultCrypto = struct {
    allocator: std.mem.Allocator,

    // 创建 DefaultCrypto 实例
    pub fn create(allocator: std.mem.Allocator) !*DefaultCrypto {
        const self = try allocator.create(DefaultCrypto);
        self.* = .{ .allocator = allocator };
        return self;
    }

    // 销毁 DefaultCrypto 实例
    pub fn destroy(self: *DefaultCrypto) void {
        self.allocator.destroy(self);
    }

    pub fn crypto(self: *DefaultCrypto) traits.Crypto {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    // DefaultCrypto 的虚表常量，绑定所有加密操作实现
    const vtable = traits.Crypto.VTable{
        .init = struct_impls.init,
        .deinit = struct_impls.deinit,
        .aeadInit = struct_impls.aeadInit,
        .aeadEncrypt = struct_impls.aeadEncrypt,
        .aeadDecrypt = struct_impls.aeadDecrypt,
        .aeadDeinit = struct_impls.aeadDeinit,
        .hashInit = struct_impls.hashInit,
        .hashUpdate = struct_impls.hashUpdate,
        .hashFinal = struct_impls.hashFinal,
        .hashDeinit = struct_impls.hashDeinit,
        .hmacInit = struct_impls.hmacInit,
        .hmacUpdate = struct_impls.hmacUpdate,
        .hmacFinal = struct_impls.hmacFinal,
        .hmacDeinit = struct_impls.hmacDeinit,
        .hkdfExtract = struct_impls.hkdfExtract,
        .hkdfExpand = struct_impls.hkdfExpand,
        .keyExchangeGenerate = struct_impls.keyExchangeGenerate,
        .keyExchangeCompute = struct_impls.keyExchangeCompute,
        .randomBytes = struct_impls.randomBytes,
    };
};

// 默认 AEAD 加密上下文，存储算法类型、密钥和 nonce
pub const DefaultAeadContext = struct {
    algo: traits.AeadAlgorithm,
    key: []u8,
    nonce: []u8,
};

// 默认哈希上下文，支持 SHA256/SHA384/SHA512
pub const DefaultHashContext = struct {
    algo: traits.HashAlgorithm,
    u: union {
        sha256: std.crypto.hash.sha2.Sha256,
        sha384: std.crypto.hash.sha2.Sha384,
        sha512: std.crypto.hash.sha2.Sha512,
    },
};

pub const DefaultHmacContext = struct {
    algo: traits.HashAlgorithm,
    u: union {
        sha256: std.crypto.auth.hmac.sha2.HmacSha256,
        sha384: std.crypto.auth.hmac.sha2.HmacSha384,
        sha512: std.crypto.auth.hmac.sha2.HmacSha512,
    },
};

// 内部实现模块：包含所有加密操作的 vtable 函数
const struct_impls = struct {
    fn init(ptr: *anyopaque) anyerror!void {
        _ = ptr;
    }

    fn deinit(ptr: *anyopaque) void {
        _ = ptr;
    }

    fn aeadInit(ptr: *anyopaque, algo: traits.AeadAlgorithm, key: []const u8, nonce: []const u8) anyerror!*traits.AeadContext {
        const self: *DefaultCrypto = @ptrCast(@alignCast(ptr));
        const ctx = try self.allocator.create(DefaultAeadContext);
        errdefer self.allocator.destroy(ctx);

        ctx.* = .{
            .algo = algo,
            .key = try self.allocator.dupe(u8, key),
            .nonce = try self.allocator.dupe(u8, nonce),
        };
        return @ptrCast(ctx);
    }

    fn aeadEncrypt(ptr: *anyopaque, ctx: *traits.AeadContext, out: []u8, plaintext: []const u8, aad: []const u8, tag_slice: []const u8) anyerror!usize {
        _ = ptr;
        const actx: *DefaultAeadContext = @ptrCast(@alignCast(ctx));
        var tag: [16]u8 = undefined;

        switch (actx.algo) {
            .aes_128_gcm => {
                const key: [16]u8 = actx.key[0..16].*;
                const nonce: [12]u8 = actx.nonce[0..12].*;
                std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, key);
            },
            .aes_256_gcm => {
                const key: [32]u8 = actx.key[0..32].*;
                const nonce: [12]u8 = actx.nonce[0..12].*;
                std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, key);
            },
            .chacha20_poly1305 => {
                const key: [32]u8 = actx.key[0..32].*;
                const nonce: [12]u8 = actx.nonce[0..12].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, key);
            },
        }

        const mut_tag = @constCast(tag_slice);
        const len = @min(mut_tag.len, tag.len);
        @memcpy(mut_tag[0..len], tag[0..len]);
        return plaintext.len;
    }

    fn aeadDecrypt(ptr: *anyopaque, ctx: *traits.AeadContext, out: []u8, ciphertext: []const u8, aad: []const u8, tag_slice: []const u8) anyerror!usize {
        _ = ptr;
        const actx: *DefaultAeadContext = @ptrCast(@alignCast(ctx));
        var tag: [16]u8 = undefined;
        @memcpy(&tag, tag_slice[0..16]);

        switch (actx.algo) {
            .aes_128_gcm => {
                const key: [16]u8 = actx.key[0..16].*;
                const nonce: [12]u8 = actx.nonce[0..12].*;
                try std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(out[0..ciphertext.len], ciphertext, tag, aad, nonce, key);
            },
            .aes_256_gcm => {
                const key: [32]u8 = actx.key[0..32].*;
                const nonce: [12]u8 = actx.nonce[0..12].*;
                try std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(out[0..ciphertext.len], ciphertext, tag, aad, nonce, key);
            },
            .chacha20_poly1305 => {
                const key: [32]u8 = actx.key[0..32].*;
                const nonce: [12]u8 = actx.nonce[0..12].*;
                try std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(out[0..ciphertext.len], ciphertext, tag, aad, nonce, key);
            },
        }
        return ciphertext.len;
    }

    fn aeadDeinit(ptr: *anyopaque, ctx: *traits.AeadContext) void {
        const self: *DefaultCrypto = @ptrCast(@alignCast(ptr));
        const actx: *DefaultAeadContext = @ptrCast(@alignCast(ctx));
        self.allocator.free(actx.key);
        self.allocator.free(actx.nonce);
        self.allocator.destroy(actx);
    }

    fn hashInit(ptr: *anyopaque, algo: traits.HashAlgorithm) anyerror!*traits.HashContext {
        const self: *DefaultCrypto = @ptrCast(@alignCast(ptr));
        const ctx = try self.allocator.create(DefaultHashContext);
        ctx.algo = algo;
        switch (algo) {
            .sha256 => ctx.u = .{ .sha256 = std.crypto.hash.sha2.Sha256.init(.{}) },
            .sha384 => ctx.u = .{ .sha384 = std.crypto.hash.sha2.Sha384.init(.{}) },
            .sha512 => ctx.u = .{ .sha512 = std.crypto.hash.sha2.Sha512.init(.{}) },
        }
        return @ptrCast(ctx);
    }

    fn hashUpdate(ptr: *anyopaque, ctx: *traits.HashContext, data: []const u8) void {
        _ = ptr;
        const hctx: *DefaultHashContext = @ptrCast(@alignCast(ctx));
        switch (hctx.algo) {
            .sha256 => hctx.u.sha256.update(data),
            .sha384 => hctx.u.sha384.update(data),
            .sha512 => hctx.u.sha512.update(data),
        }
    }

    fn hashFinal(ptr: *anyopaque, ctx: *traits.HashContext, out: []u8) anyerror!usize {
        _ = ptr;
        const hctx: *DefaultHashContext = @ptrCast(@alignCast(ctx));
        switch (hctx.algo) {
            .sha256 => {
                var digest: [32]u8 = undefined;
                hctx.u.sha256.final(&digest);
                @memcpy(out[0..32], &digest);
                return 32;
            },
            .sha384 => {
                var digest: [48]u8 = undefined;
                hctx.u.sha384.final(&digest);
                @memcpy(out[0..48], &digest);
                return 48;
            },
            .sha512 => {
                var digest: [64]u8 = undefined;
                hctx.u.sha512.final(&digest);
                @memcpy(out[0..64], &digest);
                return 64;
            },
        }
    }

    fn hashDeinit(ptr: *anyopaque, ctx: *traits.HashContext) void {
        const self: *DefaultCrypto = @ptrCast(@alignCast(ptr));
        const hctx: *DefaultHashContext = @ptrCast(@alignCast(ctx));
        self.allocator.destroy(hctx);
    }

    fn hmacInit(ptr: *anyopaque, algo: traits.HashAlgorithm, key: []const u8) anyerror!*traits.HmacContext {
        const self: *DefaultCrypto = @ptrCast(@alignCast(ptr));
        const ctx = try self.allocator.create(DefaultHmacContext);
        ctx.algo = algo;
        switch (algo) {
            .sha256 => ctx.u = .{ .sha256 = std.crypto.auth.hmac.sha2.HmacSha256.init(key) },
            .sha384 => ctx.u = .{ .sha384 = std.crypto.auth.hmac.sha2.HmacSha384.init(key) },
            .sha512 => ctx.u = .{ .sha512 = std.crypto.auth.hmac.sha2.HmacSha512.init(key) },
        }
        return @ptrCast(ctx);
    }

    fn hmacUpdate(ptr: *anyopaque, ctx: *traits.HmacContext, data: []const u8) void {
        _ = ptr;
        const hctx: *DefaultHmacContext = @ptrCast(@alignCast(ctx));
        switch (hctx.algo) {
            .sha256 => hctx.u.sha256.update(data),
            .sha384 => hctx.u.sha384.update(data),
            .sha512 => hctx.u.sha512.update(data),
        }
    }

    fn hmacFinal(ptr: *anyopaque, ctx: *traits.HmacContext, out: []u8) anyerror!usize {
        _ = ptr;
        const hctx: *DefaultHmacContext = @ptrCast(@alignCast(ctx));
        switch (hctx.algo) {
            .sha256 => {
                var mac: [32]u8 = undefined;
                hctx.u.sha256.final(&mac);
                @memcpy(out[0..32], &mac);
                return 32;
            },
            .sha384 => {
                var mac: [48]u8 = undefined;
                hctx.u.sha384.final(&mac);
                @memcpy(out[0..48], &mac);
                return 48;
            },
            .sha512 => {
                var mac: [64]u8 = undefined;
                hctx.u.sha512.final(&mac);
                @memcpy(out[0..64], &mac);
                return 64;
            },
        }
    }

    fn hmacDeinit(ptr: *anyopaque, ctx: *traits.HmacContext) void {
        const self: *DefaultCrypto = @ptrCast(@alignCast(ptr));
        const hctx: *DefaultHmacContext = @ptrCast(@alignCast(ctx));
        self.allocator.destroy(hctx);
    }

    fn hkdfExtract(ptr: *anyopaque, algo: traits.HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) anyerror!usize {
        _ = ptr;
        switch (algo) {
            .sha256 => {
                const prk = std.crypto.kdf.hkdf.HkdfSha256.extract(salt, ikm);
                @memcpy(out[0..32], &prk);
                return 32;
            },
            .sha384 => {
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

    fn hkdfExpand(ptr: *anyopaque, algo: traits.HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) anyerror!usize {
        _ = ptr;
        switch (algo) {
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

    fn keyExchangeGenerate(ptr: *anyopaque, algo: traits.KeyExchangeAlgorithm, public_key: []u8, private_key: []u8) anyerror!void {
        _ = ptr;
        switch (algo) {
            .x25519 => {
                if (public_key.len < 32 or private_key.len < 32) return error.BufferTooSmall;
                getRandomBytes(private_key[0..32]);
                // generateDeterministic 在 Zig 0.16 中可用；跟踪标准库是否改名为 generate 来自动更新。
                const pair = try std.crypto.dh.X25519.KeyPair.generateDeterministic(private_key[0..32].*);
                @memcpy(public_key[0..32], &pair.public_key);
            },
            else => return error.UnsupportedAlgorithm,
        }
    }

    fn keyExchangeCompute(ptr: *anyopaque, algo: traits.KeyExchangeAlgorithm, shared_secret: []u8, private_key: []const u8, peer_public_key: []const u8) anyerror!usize {
        _ = ptr;
        switch (algo) {
            .x25519 => {
                if (shared_secret.len < 32) return error.BufferTooSmall;
                if (private_key.len < 32 or peer_public_key.len < 32) return error.InvalidKeySize;
                const shared = try std.crypto.dh.X25519.scalarmult(private_key[0..32].*, peer_public_key[0..32].*);
                @memcpy(shared_secret[0..32], &shared);
                return 32;
            },
            else => return error.UnsupportedAlgorithm,
        }
    }

    fn randomBytes(ptr: *anyopaque, out: []u8) void {
        _ = ptr;
        getRandomBytes(out);
    }
};

// 安全随机字节生成（Linux getrandom 系统调用）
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

// 单元测试：验证 DefaultCrypto 的各项加密操作
test "DefaultCrypto basic operations" {
    const allocator = std.testing.allocator;
    var dc = try DefaultCrypto.create(allocator);
    defer dc.destroy();
    var crypto = dc.crypto();

    // 1. Random bytes
    var rand_buf: [16]u8 = undefined;
    crypto.randomBytes(&rand_buf);
    var all_zero = true;
    for (rand_buf) |b| {
        if (b != 0) {
            all_zero = false;
            break;
        }
    }
    try std.testing.expect(!all_zero);

    // 2. AEAD: aes_128_gcm, aes_256_gcm, chacha20_poly1305
    const plaintext = "Hello QUIC World!";
    const aad = "some associated data";
    
    inline for (std.meta.tags(traits.AeadAlgorithm)) |algo| {
        const key_len: usize = switch (algo) {
            .aes_128_gcm => 16,
            .aes_256_gcm => 32,
            .chacha20_poly1305 => 32,
        };
        const key = try allocator.alloc(u8, key_len);
        defer allocator.free(key);
        crypto.randomBytes(key);

        var nonce: [12]u8 = undefined;
        crypto.randomBytes(&nonce);

        // Init
        const ctx = try crypto.aeadInit(algo, key, &nonce);
        defer crypto.aeadDeinit(ctx);

        // Encrypt
        const ciphertext = try allocator.alloc(u8, plaintext.len);
        defer allocator.free(ciphertext);
        var tag: [16]u8 = undefined;
        const enc_len = try crypto.aeadEncrypt(ctx, ciphertext, plaintext, aad, &tag);
        try std.testing.expectEqual(plaintext.len, enc_len);

        // Decrypt
        const decrypted = try allocator.alloc(u8, plaintext.len);
        defer allocator.free(decrypted);
        const dec_len = try crypto.aeadDecrypt(ctx, decrypted, ciphertext, aad, &tag);
        try std.testing.expectEqual(plaintext.len, dec_len);
        try std.testing.expectEqualSlices(u8, plaintext, decrypted);
    }

    // 3. Hash: sha256, sha384, sha512
    inline for (std.meta.tags(traits.HashAlgorithm)) |algo| {
        const ctx = try crypto.hashInit(algo);
        defer crypto.hashDeinit(ctx);

        const msg1 = "hello ";
        const msg2 = "world";
        crypto.hashUpdate(ctx, msg1);
        crypto.hashUpdate(ctx, msg2);

        var digest: [64]u8 = undefined;
        const digest_len = try crypto.hashFinal(ctx, &digest);

        // Verify with std.crypto
        var expected_digest: [64]u8 = undefined;
        const expected_len: usize = switch (algo) {
            .sha256 => len: {
                std.crypto.hash.sha2.Sha256.hash("hello world", expected_digest[0..32], .{});
                break :len 32;
            },
            .sha384 => len: {
                std.crypto.hash.sha2.Sha384.hash("hello world", expected_digest[0..48], .{});
                break :len 48;
            },
            .sha512 => len: {
                std.crypto.hash.sha2.Sha512.hash("hello world", expected_digest[0..64], .{});
                break :len 64;
            },
        };

        try std.testing.expectEqual(expected_len, digest_len);
        try std.testing.expectEqualSlices(u8, expected_digest[0..expected_len], digest[0..digest_len]);
    }

    // 4. HMAC: sha256, sha384, sha512
    inline for (std.meta.tags(traits.HashAlgorithm)) |algo| {
        const hmac_key = "hmac key secret";
        const ctx = try crypto.hmacInit(algo, hmac_key);
        defer crypto.hmacDeinit(ctx);

        const msg1 = "hello ";
        const msg2 = "world";
        crypto.hmacUpdate(ctx, msg1);
        crypto.hmacUpdate(ctx, msg2);

        var mac: [64]u8 = undefined;
        const mac_len = try crypto.hmacFinal(ctx, &mac);

        // Verify with std.crypto
        var expected_mac: [64]u8 = undefined;
        const expected_len: usize = switch (algo) {
            .sha256 => len: {
                std.crypto.auth.hmac.sha2.HmacSha256.create(expected_mac[0..32], "hello world", hmac_key);
                break :len 32;
            },
            .sha384 => len: {
                std.crypto.auth.hmac.sha2.HmacSha384.create(expected_mac[0..48], "hello world", hmac_key);
                break :len 48;
            },
            .sha512 => len: {
                std.crypto.auth.hmac.sha2.HmacSha512.create(expected_mac[0..64], "hello world", hmac_key);
                break :len 64;
            },
        };

        try std.testing.expectEqual(expected_len, mac_len);
        try std.testing.expectEqualSlices(u8, expected_mac[0..expected_len], mac[0..mac_len]);
    }

    // 5. HKDF: sha256, sha384, sha512
    inline for (std.meta.tags(traits.HashAlgorithm)) |algo| {
        const salt = "salt";
        const ikm = "initial keying material";
        const info = "info label";

        const prk_len: usize = switch (algo) {
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
        var prk: [64]u8 = undefined;
        const ext_len = try crypto.hkdfExtract(algo, &prk, salt, ikm);
        try std.testing.expectEqual(@as(usize, prk_len), ext_len);

        var okm: [32]u8 = undefined;
        const exp_len = try crypto.hkdfExpand(algo, &okm, prk[0..prk_len], info, okm.len);
        try std.testing.expectEqual(okm.len, exp_len);
    }

    // 6. Key Exchange: x25519
    var priv_a: [32]u8 = undefined;
    var pub_a: [32]u8 = undefined;
    try crypto.keyExchangeGenerate(.x25519, &pub_a, &priv_a);

    var priv_b: [32]u8 = undefined;
    var pub_b: [32]u8 = undefined;
    try crypto.keyExchangeGenerate(.x25519, &pub_b, &priv_b);

    var secret_a: [32]u8 = undefined;
    const len_a = try crypto.keyExchangeCompute(.x25519, &secret_a, &priv_a, &pub_b);

    var secret_b: [32]u8 = undefined;
    const len_b = try crypto.keyExchangeCompute(.x25519, &secret_b, &priv_b, &pub_a);

    try std.testing.expectEqual(@as(usize, 32), len_a);
    try std.testing.expectEqual(@as(usize, 32), len_b);
    try std.testing.expectEqualSlices(u8, &secret_a, &secret_b);
}
