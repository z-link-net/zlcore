// tls_record.zig — TLS 1.3 Record 层加解密（zlcore 核心加密模块）
// 基于 Zig 标准库 AEAD 原语，替代 OpenSSL EVP AEAD。
// 支持国密 SM4-GCM-SM3 和后量子混合密钥交换 (X25519+ML-KEM-768) 密码套件。

const std = @import("std");
const crypto = std.crypto;
const sm = @import("sm_crypto.zig");

/// TLS 1.3 密码套件
pub const CipherSuite = enum(u16) {
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,
    // 国密套件 (GB/T 38636-2020 TLCP/TLS 1.3 国密扩展)
    sm4_gcm_sm3 = 0x00C6,
    // 后量子混合套件 (X25519 + ML-KEM-768)
    mlkem768_x25519_sha256 = 0xCCA8,
};

/// 构建 TLS 1.3 nonce: IV XOR seq_num (RFC 8446 §5.3)
pub fn buildNonce(iv: []const u8, seq: u64) [12]u8 {
    var nonce: [12]u8 = undefined;
    @memcpy(&nonce, iv);
    const seq_bytes = std.mem.toBytes(seq);
    for (0..8) |i| {
        nonce[4 + i] ^= seq_bytes[i];
    }
    return nonce;
}

/// 加密一条 TLS 1.3 record
/// 返回写入 out 的密文+tag 总长度
pub fn encryptRecord(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    plaintext: []const u8,
    out: []u8,
    offset: usize,
) !usize {
    const nonce = buildNonce(iv, seq);

    switch (suite) {
        .aes_128_gcm_sha256 => {
            const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
            const tag_len = Aes128Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            Aes128Gcm.encrypt(
                out[offset..][0..plaintext.len],
                out[offset + plaintext.len ..][0..tag_len],
                plaintext,
                &.{},
                nonce,
                key[0..16].*,
            );
            return plaintext.len + tag_len;
        },
        .aes_256_gcm_sha384 => {
            const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
            const tag_len = Aes256Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            Aes256Gcm.encrypt(
                out[offset..][0..plaintext.len],
                out[offset + plaintext.len ..][0..tag_len],
                plaintext,
                &.{},
                nonce,
                key[0..32].*,
            );
            return plaintext.len + tag_len;
        },
        .chacha20_poly1305_sha256 => {
            const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
            const tag_len = ChaCha20Poly1305.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            ChaCha20Poly1305.encrypt(
                out[offset..][0..plaintext.len],
                out[offset + plaintext.len ..][0..tag_len],
                plaintext,
                &.{},
                nonce,
                key[0..32].*,
            );
            return plaintext.len + tag_len;
        },
        .sm4_gcm_sm3 => {
            const tag_len = sm.Sm4Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            const sm4_key = key[0..16].*;
            var tag: [16]u8 = undefined;
            try sm.Sm4Gcm.encrypt(&sm4_key, &nonce, plaintext, &.{}, out[offset..][0..plaintext.len], &tag);
            @memcpy(out[offset + plaintext.len ..][0..tag_len], &tag);
            return plaintext.len + tag_len;
        },
        .mlkem768_x25519_sha256 => {
            // 后量子混合套件使用 AES-128-GCM 作为记录层 AEAD
            // ML-KEM 仅用于握手密钥交换，记录层与标准 TLS 1.3 相同
            const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
            const tag_len = Aes128Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            Aes128Gcm.encrypt(
                out[offset..][0..plaintext.len],
                out[offset + plaintext.len ..][0..tag_len],
                plaintext,
                &.{},
                nonce,
                key[0..16].*,
            );
            return plaintext.len + tag_len;
        },
    }
}

/// 解密一条 TLS 1.3 record
/// 返回解密后的明文切片（指向 out 缓冲）
pub fn decryptRecord(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    ciphertext: []const u8,
    out: []u8,
) ![]u8 {
    const nonce = buildNonce(iv, seq);

    switch (suite) {
        .aes_128_gcm_sha256 => {
            const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
            const tag_len = Aes128Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            Aes128Gcm.decrypt(
                out[0..ct_len],
                ciphertext[0..ct_len],
                ciphertext[ct_len..][0..tag_len].*,
                &.{},
                nonce,
                key[0..16].*,
            ) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
        .aes_256_gcm_sha384 => {
            const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
            const tag_len = Aes256Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            Aes256Gcm.decrypt(
                out[0..ct_len],
                ciphertext[0..ct_len],
                ciphertext[ct_len..][0..tag_len].*,
                &.{},
                nonce,
                key[0..32].*,
            ) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
        .chacha20_poly1305_sha256 => {
            const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
            const tag_len = ChaCha20Poly1305.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            ChaCha20Poly1305.decrypt(
                out[0..ct_len],
                ciphertext[0..ct_len],
                ciphertext[ct_len..][0..tag_len].*,
                &.{},
                nonce,
                key[0..32].*,
            ) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
        .sm4_gcm_sm3 => {
            const tag_len = sm.Sm4Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            const sm4_key = key[0..16].*;
            const tag = ciphertext[ct_len..][0..tag_len].*;
            _ = sm.Sm4Gcm.decrypt(&sm4_key, &nonce, ciphertext[0..ct_len], &tag, &.{}, out[0..ct_len]) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
        .mlkem768_x25519_sha256 => {
            // 后量子混合套件使用 AES-128-GCM 作为记录层 AEAD
            const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
            const tag_len = Aes128Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            Aes128Gcm.decrypt(
                out[0..ct_len],
                ciphertext[0..ct_len],
                ciphertext[ct_len..][0..tag_len].*,
                &.{},
                nonce,
                key[0..16].*,
            ) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
    }
}

test "AES-128-GCM encrypt/decrypt roundtrip" {
    const key = [_]u8{0xAA} ** 16;
    const iv = [_]u8{0xBB} ** 12;
    const plaintext = "Hello TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    const ct_len = try encryptRecord(.aes_128_gcm_sha256, &key, &iv, 0, plaintext, &ct_buf, 0);

    var pt_buf: [64]u8 = undefined;
    const result = try decryptRecord(.aes_128_gcm_sha256, &key, &iv, 0, ct_buf[0..ct_len], &pt_buf);

    try std.testing.expectEqualStrings(plaintext, result);
}

test "SM4-GCM-SM3 encrypt/decrypt roundtrip" {
    const key = [_]u8{0xAA} ** 16;
    const iv = [_]u8{0xBB} ** 12;
    const plaintext = "Hello SM4-GCM TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    const ct_len = try encryptRecord(.sm4_gcm_sm3, &key, &iv, 0, plaintext, &ct_buf, 0);

    var pt_buf: [64]u8 = undefined;
    const result = try decryptRecord(.sm4_gcm_sm3, &key, &iv, 0, ct_buf[0..ct_len], &pt_buf);

    try std.testing.expectEqualStrings(plaintext, result);
}

test "MLKEM768-X25519-SHA256 (AES-128-GCM record) encrypt/decrypt roundtrip" {
    const key = [_]u8{0xCC} ** 16;
    const iv = [_]u8{0xDD} ** 12;
    const plaintext = "Post-quantum TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    const ct_len = try encryptRecord(.mlkem768_x25519_sha256, &key, &iv, 0, plaintext, &ct_buf, 0);

    var pt_buf: [64]u8 = undefined;
    const result = try decryptRecord(.mlkem768_x25519_sha256, &key, &iv, 0, ct_buf[0..ct_len], &pt_buf);

    try std.testing.expectEqualStrings(plaintext, result);
}
