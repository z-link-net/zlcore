//! TLS 1.3 Record 层加解密（zlcore 核心加密模块）。
// 基于 Zig 标准库 AEAD 原语，替代 OpenSSL EVP AEAD。
// 支持国密 SM4-GCM-SM3 和后量子混合密钥交换 (X25519+ML-KEM-768) 密码套件。

const std = @import("std");
const build_options = @import("build_options");
const crypto = std.crypto;
const sm = @import("sm_crypto.zig");

/// RFC 8446 §5.1: 最大记录载荷长度 (2^14 = 16384 字节)
const MAX_RECORD_PAYLOAD: usize = 16384;
/// 内部缓冲区大小: MAX_RECORD_PAYLOAD + 1 字节 ContentType
const INNER_BUF_SIZE: usize = MAX_RECORD_PAYLOAD + 1;

/// 线程局部复用缓冲区，避免每次加解密调用在栈上分配 ~16KB（P2-7）。
/// 加解密路径均为单线程调用（每连接一个 worker），threadlocal 无竞争。
/// 工作线程级 AES-GCM key schedule / GHASH 预计算缓存。
/// 每个 TLS 连接同时使用 rx/tx 两把密钥，单槽 threadlocal 缓存在连接间及
/// 同一请求的 decrypt→encrypt 之间反复失效，导致每条 record 重新扩展密钥。
/// 采用 4 路组相联、64 组（256 项，约 200 KiB/线程）的有界缓存，按密钥内容
/// 匹配，连接切换时不会误用不同密钥。
const AesKeyCacheSets: usize = 64;
const AesKeyCacheWays: usize = 4;
const TlsThreadCache = struct {
    threadlocal var inner_buf: [INNER_BUF_SIZE]u8 = undefined;
    threadlocal var aes_cache: [AesKeyCacheSets][AesKeyCacheWays]AesGcmKeyCtx =
        [_][AesKeyCacheWays]AesGcmKeyCtx{[_]AesGcmKeyCtx{.{}} ** AesKeyCacheWays} ** AesKeyCacheSets;
    threadlocal var aes_next: [AesKeyCacheSets]u8 = [_]u8{0} ** AesKeyCacheSets;

    fn aesKeySet(key: []const u8) usize {
        var h = std.mem.readInt(u64, key[0..8], .little) ^
            (std.mem.readInt(u64, key[8..16], .little) *% 0x9E37_79B9_7F4A_7C15);
        if (key.len == 32) {
            h ^= std.mem.readInt(u64, key[16..24], .little) *% 0xBF58_476D_1CE4_E5B9;
        }
        h ^= h >> 33;
        h *%= 0xff51_afd7_ed55_8ccd;
        h ^= h >> 33;
        return @intCast(h & (AesKeyCacheSets - 1));
    }

    fn aesKeyCtx(is_128: bool, key: []const u8) *AesGcmKeyCtx {
        const klen: usize = if (is_128) 16 else 32;
        const set = aesKeySet(key[0..klen]);
        for (&aes_cache[set]) |*slot| {
            if (slot.matches(klen, key[0..klen])) return slot;
        }
        const way = aes_next[set] % AesKeyCacheWays;
        aes_next[set] +%= 1;
        const slot = &aes_cache[set][way];
        slot.prepare(is_128, key[0..klen]);
        return slot;
    }
};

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

/// 线程局部 AES-GCM 上下文缓存：缓存已扩展的 AES key schedule 与 GHASH 子密钥 H，
/// 连续多个 TLS 记录/包复用同一密钥时避免每条记录重新执行 AES key expansion。
/// 按密钥内容校验，连接/密钥切换时自动重建，不会跨密钥误用。
pub const AesGcmKeyCtx = struct {
    const Aes128 = crypto.core.aes.Aes128;
    const Aes256 = crypto.core.aes.Aes256;
    const Aes128Enc = crypto.core.aes.AesEncryptCtx(Aes128);
    const Aes256Enc = crypto.core.aes.AesEncryptCtx(Aes256);
    const Ghash = crypto.onetimeauth.Ghash;
    const modes = crypto.core.modes;
    const zeros = [_]u8{0} ** 16;

    valid: bool = false,
    key: [32]u8 = [_]u8{0} ** 32,
    key_len: usize = 0,
    aes128: Aes128Enc = undefined,
    aes256: Aes256Enc = undefined,
    h: [16]u8 = undefined,
    ghash: Ghash = undefined,

    pub fn matches(self: *const AesGcmKeyCtx, klen: usize, key: []const u8) bool {
        return self.valid and self.key_len == klen and std.mem.eql(u8, self.key[0..klen], key[0..klen]);
    }

    pub fn prepare(self: *AesGcmKeyCtx, is_128: bool, key: []const u8) void {
        const klen: usize = if (is_128) 16 else 32;
        if (self.matches(klen, key[0..klen])) return;
        @memcpy(self.key[0..klen], key[0..klen]);
        self.key_len = klen;
        if (is_128) {
            self.aes128 = Aes128Enc.init(key[0..16].*);
            self.aes128.encrypt(&self.h, &zeros);
        } else {
            self.aes256 = Aes256Enc.init(key[0..32].*);
            self.aes256.encrypt(&self.h, &zeros);
        }
        self.ghash = Ghash.initForBlockCount(&self.h, 128);
        self.valid = true;
    }

    fn encrypt(self: *const AesGcmKeyCtx, is_128: bool, c: []u8, tag: *[16]u8, m: []const u8, ad: []const u8, npub: [12]u8) void {
        var t: [16]u8 = undefined;
        var j: [16]u8 = undefined;
        j[0..12].* = npub;
        std.mem.writeInt(u32, j[12..][0..4], 1, .big);
        if (is_128) {
            self.aes128.encrypt(&t, &j);
        } else {
            self.aes256.encrypt(&t, &j);
        }
        var mac = self.ghash;
        mac.update(ad);
        mac.pad();
        std.mem.writeInt(u32, j[12..][0..4], 2, .big);
        if (is_128) {
            modes.ctr(Aes128Enc, self.aes128, c, m, j, .big);
        } else {
            modes.ctr(Aes256Enc, self.aes256, c, m, j, .big);
        }
        mac.update(c[0..m.len]);
        mac.pad();
        var final_block = self.h;
        std.mem.writeInt(u64, final_block[0..8], @as(u64, ad.len) * 8, .big);
        std.mem.writeInt(u64, final_block[8..16], @as(u64, m.len) * 8, .big);
        mac.update(&final_block);
        mac.final(tag);
        for (t, 0..) |x, i| tag[i] ^= x;
    }

    fn decrypt(self: *const AesGcmKeyCtx, is_128: bool, m: []u8, c: []const u8, tag: [16]u8, ad: []const u8, npub: [12]u8) !void {
        var t: [16]u8 = undefined;
        var j: [16]u8 = undefined;
        j[0..12].* = npub;
        std.mem.writeInt(u32, j[12..][0..4], 1, .big);
        if (is_128) {
            self.aes128.encrypt(&t, &j);
        } else {
            self.aes256.encrypt(&t, &j);
        }
        var mac = self.ghash;
        mac.update(ad);
        mac.pad();
        mac.update(c[0..m.len]);
        mac.pad();
        var final_block = self.h;
        std.mem.writeInt(u64, final_block[0..8], @as(u64, ad.len) * 8, .big);
        std.mem.writeInt(u64, final_block[8..16], @as(u64, m.len) * 8, .big);
        mac.update(&final_block);
        var computed_tag: [16]u8 = undefined;
        mac.final(&computed_tag);
        for (t, 0..) |x, i| computed_tag[i] ^= x;
        if (!crypto.timing_safe.eql([16]u8, computed_tag, tag)) return error.AuthenticationFailed;
        std.mem.writeInt(u32, j[12..][0..4], 2, .big);
        if (is_128) {
            modes.ctr(Aes128Enc, self.aes128, m, c, j, .big);
        } else {
            modes.ctr(Aes256Enc, self.aes256, m, c, j, .big);
        }
    }
};


/// 构建 TLS 1.3 nonce: IV XOR seq_num (RFC 8446 §5.3)
pub fn buildNonce(iv: []const u8, seq: u64) [12]u8 {
    var nonce: [12]u8 = undefined;
    @memcpy(&nonce, iv[0..12]);
    const seq_bytes = std.mem.nativeToBig(u64, seq);
    const seq_slice = std.mem.toBytes(seq_bytes);
    for (0..8) |i| {
        nonce[4 + i] ^= seq_slice[i];
    }
    return nonce;
}

pub fn encryptRecord(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    plaintext: []const u8,
    out: []u8,
    offset: usize,
) !usize {
    return encryptRecordImpl(null, suite, key, iv, seq, plaintext, out, offset);
}

/// 使用调用方（连接级）AES-GCM 上下文加密记录，避免跨连接密钥切换重复扩展。
pub fn encryptRecordCtx(
    key_ctx: *AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    plaintext: []const u8,
    out: []u8,
    offset: usize,
) !usize {
    return encryptRecordImpl(key_ctx, suite, key, iv, seq, plaintext, out, offset);
}

fn encryptRecordImpl(
    key_ctx: ?*AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    plaintext: []const u8,
    out: []u8,
    offset: usize,
) !usize {
    if (offset == 5) {
        // 标准 TLS 1.3 Record: 5 字节 header 作为 AAD，明文末尾追加 0x17 (application_data)
        const tag_len: usize = 16;
        const ct_len = plaintext.len + 1 + tag_len;
        if (out.len < 5 + ct_len) return error.BufferTooSmall;

        out[0] = 0x17; // application_data
        out[1] = 0x03;
        out[2] = 0x03;
        std.mem.writeInt(u16, out[3..5], @intCast(ct_len), .big);
        const header = out[0..5];

        // P2-7: 复用线程局部缓冲区，避免每次调用在栈上分配 ~16KB。
        if (plaintext.len + 1 > TlsThreadCache.inner_buf.len) return error.RecordPayloadTooLarge;
        @memcpy(TlsThreadCache.inner_buf[0..plaintext.len], plaintext);
        TlsThreadCache.inner_buf[plaintext.len] = 0x17; // ContentType: application_data
        const inner_pt = TlsThreadCache.inner_buf[0 .. plaintext.len + 1];

        const written = try encryptRecordWithAadImpl(key_ctx, suite, key, iv, seq, inner_pt, header, out, 5);
        return written; // 返回密文长度 (含 1 字节真实类型 + 16 字节 tag)
    }
    // offset != 5: 无记录头的裸密文加密路径（无 AAD）
    // 此路径仅供单元测试桩使用，仅在显式 -Denable_tls_test_stub=true 时可达（默认 fail-closed），
    // 防生产环境误用无 AAD 认证的加密
    if (comptime !build_options.enable_tls_test_stub) {
        return error.InvalidOffset;
    }
    return encryptRecordWithAadImpl(key_ctx, suite, key, iv, seq, plaintext, &.{}, out, offset);
}

/// 带关联数据 (AAD) 的 AEAD 加密 (RFC 8446 §5.2)
pub fn encryptRecordWithAad(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    plaintext: []const u8,
    aad: []const u8,
    out: []u8,
    offset: usize,
) !usize {
    return encryptRecordWithAadImpl(null, suite, key, iv, seq, plaintext, aad, out, offset);
}

fn encryptRecordWithAadImpl(
    key_ctx_in: ?*AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    plaintext: []const u8,
    aad: []const u8,
    out: []u8,
    offset: usize,
) !usize {
    const nonce = buildNonce(iv, seq);

    switch (suite) {
        .aes_128_gcm_sha256 => {
            const tag_len = crypto.aead.aes_gcm.Aes128Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            const key_ctx = key_ctx_in orelse TlsThreadCache.aesKeyCtx(true, key[0..16]);
            key_ctx.prepare(true, key[0..16]);
            key_ctx.encrypt(true, out[offset..][0..plaintext.len], out[offset + plaintext.len ..][0..tag_len], plaintext, aad, nonce);
            return plaintext.len + tag_len;
        },
        .aes_256_gcm_sha384 => {
            const tag_len = crypto.aead.aes_gcm.Aes256Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            const key_ctx = key_ctx_in orelse TlsThreadCache.aesKeyCtx(false, key[0..32]);
            key_ctx.prepare(false, key[0..32]);
            key_ctx.encrypt(false, out[offset..][0..plaintext.len], out[offset + plaintext.len ..][0..tag_len], plaintext, aad, nonce);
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
                aad,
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
            try sm.Sm4Gcm.encrypt(&sm4_key, &nonce, plaintext, aad, out[offset..][0..plaintext.len], &tag);
            @memcpy(out[offset + plaintext.len ..][0..tag_len], &tag);
            return plaintext.len + tag_len;
        },
        .mlkem768_x25519_sha256 => {
            const tag_len = crypto.aead.aes_gcm.Aes128Gcm.tag_length;
            if (offset + plaintext.len + tag_len > out.len) return error.BufferTooSmall;
            const key_ctx = key_ctx_in orelse TlsThreadCache.aesKeyCtx(true, key[0..16]);
            key_ctx.prepare(true, key[0..16]);
            key_ctx.encrypt(true, out[offset..][0..plaintext.len], out[offset + plaintext.len ..][0..tag_len], plaintext, aad, nonce);
            return plaintext.len + tag_len;
        },
    }
}

pub fn decryptRecord(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    ciphertext: []const u8,
    out: []u8,
) ![]u8 {
    // 1. 如果 ciphertext 可能是合法的 TLS 1.3 Record (含 1 字节真实 ContentType + 16 字节 tag)
    if (ciphertext.len >= 17) {
        var header: [5]u8 = undefined;
        header[0] = 0x17;
        header[1] = 0x03;
        header[2] = 0x03;
        std.mem.writeInt(u16, header[3..5], @intCast(ciphertext.len), .big);

        // P2-7: 复用线程局部缓冲区，避免每次调用在栈上分配 ~16KB。
        // RFC 8446 §5.5: 不允许 seq-1 回退解密（反重放保护）
        const pt_slice: ?[]u8 = decryptRecordWithAad(suite, key, iv, seq, ciphertext, &header, &TlsThreadCache.inner_buf) catch null;

        if (pt_slice) |slice| {
            if (slice.len > 0) {
                var idx = slice.len;
                while (idx > 0) {
                    idx -= 1;
                    if (slice[idx] != 0) {
                        const inner_ct = slice[idx];
                        const real_pt = slice[0..idx];
                        if (inner_ct == 0x16) {
                            // 握手报文 (如 Client Finished)，非应用层数据
                            // 返回 HandshakeRecord 错误让调用方区分"暂无数据"与"收到握手报文"
                            return error.HandshakeRecord;
                        }
                        if (inner_ct == 0x15) {
                            // TLS 1.3 Alert (如 [1, 0] close_notify)
                            if (real_pt.len >= 2 and real_pt[1] == 0) {
                                return error.PeerClosed;
                            }
                            return error.TlsAlertReceived;
                        }
                        if (inner_ct == 0x14) {
                            // ChangeCipherSpec
                            return out[0..0];
                        }
                        if (out.len < real_pt.len) return error.OutputBufferTooSmall;
                        @memcpy(out[0..real_pt.len], real_pt);
                        return out[0..real_pt.len];
                    }
                }
            }
        }
    }

    // 2. 兼容兜底：原始无 AAD 解密（仅 -Denable_tls_test_stub=true 时可用，支持单元测试桩）
    // 默认（fail-closed）禁用此路径，防止生产环境误用无 AAD 认证的解密
    if (comptime !build_options.enable_tls_test_stub) {
        return error.DecryptFailed;
    }
    return decryptRecordWithAad(suite, key, iv, seq, ciphertext, &.{}, out);
}

/// 带关联数据 (AAD) 的 AEAD 解密 (RFC 8446 §5.2)
pub fn decryptRecordWithAad(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    ciphertext: []const u8,
    aad: []const u8,
    out: []u8,
) ![]u8 {
    return decryptRecordWithAadImpl(null, suite, key, iv, seq, ciphertext, aad, out);
}

fn decryptRecordWithAadImpl(
    key_ctx_in: ?*AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    ciphertext: []const u8,
    aad: []const u8,
    out: []u8,
) ![]u8 {
    const nonce = buildNonce(iv, seq);

    switch (suite) {
        .aes_128_gcm_sha256 => {
            const tag_len = crypto.aead.aes_gcm.Aes128Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            const key_ctx = key_ctx_in orelse TlsThreadCache.aesKeyCtx(true, key[0..16]);
            key_ctx.prepare(true, key[0..16]);
            key_ctx.decrypt(true, out[0..ct_len], ciphertext[0..ct_len], ciphertext[ct_len..][0..tag_len].*, aad, nonce) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
        .aes_256_gcm_sha384 => {
            const tag_len = crypto.aead.aes_gcm.Aes256Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            const key_ctx = key_ctx_in orelse TlsThreadCache.aesKeyCtx(false, key[0..32]);
            key_ctx.prepare(false, key[0..32]);
            key_ctx.decrypt(false, out[0..ct_len], ciphertext[0..ct_len], ciphertext[ct_len..][0..tag_len].*, aad, nonce) catch return error.DecryptFailed;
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
                aad,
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
            _ = sm.Sm4Gcm.decrypt(&sm4_key, &nonce, ciphertext[0..ct_len], &tag, aad, out[0..ct_len]) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
        .mlkem768_x25519_sha256 => {
            const tag_len = crypto.aead.aes_gcm.Aes128Gcm.tag_length;
            if (ciphertext.len < tag_len) return error.RecordTooShort;
            const ct_len = ciphertext.len - tag_len;
            if (ct_len > out.len) return error.OutputBufferTooSmall;
            const key_ctx = key_ctx_in orelse TlsThreadCache.aesKeyCtx(true, key[0..16]);
            key_ctx.prepare(true, key[0..16]);
            key_ctx.decrypt(true, out[0..ct_len], ciphertext[0..ct_len], ciphertext[ct_len..][0..tag_len].*, aad, nonce) catch return error.DecryptFailed;
            return out[0..ct_len];
        },
    }
}

pub const DecryptedRecord = struct {
    plaintext: []u8,
    content_type: u8,
};

/// 封装并加密标准 TLS 1.3 Record (RFC 8446 §5.1 / §5.2)
/// 密文载荷为 plaintext || content_type，5 字节记录头作为 AEAD AAD
pub fn encryptTls13Record(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    content_type: u8,
    plaintext: []const u8,
    out: []u8,
) !usize {
    return encryptTls13RecordImpl(null, suite, key, iv, seq, content_type, plaintext, out);
}

pub fn encryptTls13RecordCtx(
    key_ctx: *AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    content_type: u8,
    plaintext: []const u8,
    out: []u8,
) !usize {
    return encryptTls13RecordImpl(key_ctx, suite, key, iv, seq, content_type, plaintext, out);
}

fn encryptTls13RecordImpl(
    key_ctx: ?*AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    content_type: u8,
    plaintext: []const u8,
    out: []u8,
) !usize {
    const tag_len: usize = 16;
    const ct_len = plaintext.len + 1 + tag_len;
    if (out.len < 5 + ct_len) return error.BufferTooSmall;

    out[0] = 0x17; // opaque_type: application_data
    out[1] = 0x03; // legacy_record_version: 0x0303
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @intCast(ct_len), .big);
    const header = out[0..5];

    // P2-7: 复用线程局部缓冲区，避免每次调用在栈上分配 ~16KB。
    if (plaintext.len + 1 > TlsThreadCache.inner_buf.len) return error.RecordPayloadTooLarge;
    @memcpy(TlsThreadCache.inner_buf[0..plaintext.len], plaintext);
    TlsThreadCache.inner_buf[plaintext.len] = content_type;
    const inner_pt = TlsThreadCache.inner_buf[0 .. plaintext.len + 1];

    const written = try encryptRecordWithAadImpl(key_ctx, suite, key, iv, seq, inner_pt, header, out, 5);
    return 5 + written;
}

/// 解析并解密标准 TLS 1.3 Record (RFC 8446 §5.1 / §5.2)
/// 自动校验 5 字节记录头与 AAD 认证，提取内部明文与真实 content_type
pub fn decryptTls13Record(
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    record_data: []const u8,
    out: []u8,
) !DecryptedRecord {
    return decryptTls13RecordImpl(null, suite, key, iv, seq, record_data, out);
}

pub fn decryptTls13RecordCtx(
    key_ctx: *AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    record_data: []const u8,
    out: []u8,
) !DecryptedRecord {
    return decryptTls13RecordImpl(key_ctx, suite, key, iv, seq, record_data, out);
}
fn decryptTls13RecordImpl(
    key_ctx: ?*AesGcmKeyCtx,
    suite: CipherSuite,
    key: []const u8,
    iv: []const u8,
    seq: u64,
    record_data: []const u8,
    out: []u8,
) !DecryptedRecord {
    if (record_data.len < 5 + 16 + 1) return error.RecordTooShort;
    if (record_data[0] != 0x17 or record_data[1] != 0x03 or record_data[2] != 0x03) {
        return error.InvalidRecordHeader;
    }
    const rec_len = std.mem.readInt(u16, record_data[3..5], .big);
    if (record_data.len < 5 + rec_len) return error.RecordIncomplete;
    const header = record_data[0..5];
    const ciphertext = record_data[5 .. 5 + rec_len];

    // P2-7: 复用线程局部缓冲区，避免每次调用在栈上分配 ~16KB。
    const pt_slice = try decryptRecordWithAadImpl(key_ctx, suite, key, iv, seq, ciphertext, header, &TlsThreadCache.inner_buf);
    if (pt_slice.len == 0) return error.RecordEmpty;

    // RFC 8446 §5.4: 去除末尾 padding 0 字节，最后一个非零字节为真实 content_type
    var idx = pt_slice.len;
    while (idx > 0) {
        idx -= 1;
        if (pt_slice[idx] != 0) {
            const inner_ct = pt_slice[idx];
            const real_pt = pt_slice[0..idx];
            if (out.len < real_pt.len) return error.OutputBufferTooSmall;
            @memcpy(out[0..real_pt.len], real_pt);
            return .{
                .plaintext = out[0..real_pt.len],
                .content_type = inner_ct,
            };
        }
    }
    return error.InvalidRecordPadding;
}

test "tls_record: AES-128-GCM encrypt/decrypt roundtrip" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !build_options.enable_tls_test_stub) return error.SkipZigTest;

    const key = [_]u8{0xAA} ** 16;
    const iv = [_]u8{0xBB} ** 12;
    const plaintext = "Hello TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    const ct_len = try encryptRecord(.aes_128_gcm_sha256, &key, &iv, 0, plaintext, &ct_buf, 0);

    var pt_buf: [64]u8 = undefined;
    const result = try decryptRecord(.aes_128_gcm_sha256, &key, &iv, 0, ct_buf[0..ct_len], &pt_buf);

    try std.testing.expectEqualStrings(plaintext, result);
}

test "tls_record: SM4-GCM-SM3 encrypt/decrypt roundtrip" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !build_options.enable_tls_test_stub) return error.SkipZigTest;

    const key = [_]u8{0xAA} ** 16;
    const iv = [_]u8{0xBB} ** 12;
    const plaintext = "Hello SM4-GCM TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    const ct_len = try encryptRecord(.sm4_gcm_sm3, &key, &iv, 0, plaintext, &ct_buf, 0);

    var pt_buf: [64]u8 = undefined;
    const result = try decryptRecord(.sm4_gcm_sm3, &key, &iv, 0, ct_buf[0..ct_len], &pt_buf);

    try std.testing.expectEqualStrings(plaintext, result);
}

test "tls_record: MLKEM768-X25519-SHA256 (AES-128-GCM record) encrypt/decrypt roundtrip" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !build_options.enable_tls_test_stub) return error.SkipZigTest;

    const key = [_]u8{0xCC} ** 16;
    const iv = [_]u8{0xDD} ** 12;
    const plaintext = "Post-quantum TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    const ct_len = try encryptRecord(.mlkem768_x25519_sha256, &key, &iv, 0, plaintext, &ct_buf, 0);

    var pt_buf: [64]u8 = undefined;
    const result = try decryptRecord(.mlkem768_x25519_sha256, &key, &iv, 0, ct_buf[0..ct_len], &pt_buf);

    try std.testing.expectEqualStrings(plaintext, result);
}

test "tls_record: TLS 1.3 standard Record Layer frame and decrypt roundtrip" {
    const key = [_]u8{0x42} ** 16;
    const iv = [_]u8{0x24} ** 12;
    const plaintext = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n";

    var record_buf: [256]u8 = undefined;
    const record_len = try encryptTls13Record(.aes_128_gcm_sha256, &key, &iv, 1, 0x17, plaintext, &record_buf);

    // 验证 RFC 8446 5 字节头部
    try std.testing.expectEqual(@as(u8, 0x17), record_buf[0]);
    try std.testing.expectEqual(@as(u8, 0x03), record_buf[1]);
    try std.testing.expectEqual(@as(u8, 0x03), record_buf[2]);
    try std.testing.expectEqual(@as(usize, record_len - 5), @as(usize, std.mem.readInt(u16, record_buf[3..5], .big)));

    var out_pt: [256]u8 = undefined;
    const res = try decryptTls13Record(.aes_128_gcm_sha256, &key, &iv, 1, record_buf[0..record_len], &out_pt);
    try std.testing.expectEqual(@as(u8, 0x17), res.content_type);
    try std.testing.expectEqualStrings(plaintext, res.plaintext);
}

// P3-16: Release 模式测试覆盖——以下测试在所有构建模式下运行，
// 验证带 AAD 的标准 TLS 1.3 Record Layer 路径的正确性。
test "P3-16: AES-128-GCM with AAD roundtrip (all build modes)" {
    const key = [_]u8{0x42} ** 16;
    const iv = [_]u8{0x24} ** 12;
    const aad = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    const plaintext = "AEAD with AAD test payload!";

    var ct_buf: [128]u8 = undefined;
    const ct_len = try encryptRecordWithAad(.aes_128_gcm_sha256, &key, &iv, 5, plaintext, &aad, &ct_buf, 0);
    try std.testing.expectEqual(plaintext.len + 16, ct_len);

    var pt_buf: [128]u8 = undefined;
    const result = try decryptRecordWithAad(.aes_128_gcm_sha256, &key, &iv, 5, ct_buf[0..ct_len], &aad, &pt_buf);
    try std.testing.expectEqualStrings(plaintext, result);
}

test "P3-16: AES-256-GCM with AAD roundtrip (all build modes)" {
    const key = [_]u8{0x42} ** 32;
    const iv = [_]u8{0x24} ** 12;
    const aad = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    const plaintext = "AES-256-GCM AEAD payload";

    var ct_buf: [128]u8 = undefined;
    const ct_len = try encryptRecordWithAad(.aes_256_gcm_sha384, &key, &iv, 1, plaintext, &aad, &ct_buf, 0);
    try std.testing.expectEqual(plaintext.len + 16, ct_len);

    var pt_buf: [128]u8 = undefined;
    const result = try decryptRecordWithAad(.aes_256_gcm_sha384, &key, &iv, 1, ct_buf[0..ct_len], &aad, &pt_buf);
    try std.testing.expectEqualStrings(plaintext, result);
}

test "P3-16: ChaCha20-Poly1305 with AAD roundtrip (all build modes)" {
    const key = [_]u8{0x99} ** 32;
    const iv = [_]u8{0x88} ** 12;
    const aad = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    const plaintext = "ChaCha20-Poly1305 AEAD test";

    var ct_buf: [128]u8 = undefined;
    const ct_len = try encryptRecordWithAad(.chacha20_poly1305_sha256, &key, &iv, 1, plaintext, &aad, &ct_buf, 0);
    try std.testing.expectEqual(plaintext.len + 16, ct_len);

    var pt_buf: [128]u8 = undefined;
    const result = try decryptRecordWithAad(.chacha20_poly1305_sha256, &key, &iv, 1, ct_buf[0..ct_len], &aad, &pt_buf);
    try std.testing.expectEqualStrings(plaintext, result);
}

test "P3-16: SM4-GCM with AAD roundtrip (all build modes)" {
    const key = [_]u8{0x55} ** 16;
    const iv = [_]u8{0x66} ** 12;
    const aad = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    const plaintext = "SM4-GCM AEAD test payload!!";

    var ct_buf: [128]u8 = undefined;
    const ct_len = try encryptRecordWithAad(.sm4_gcm_sm3, &key, &iv, 1, plaintext, &aad, &ct_buf, 0);
    try std.testing.expectEqual(plaintext.len + 16, ct_len);

    var pt_buf: [128]u8 = undefined;
    const result = try decryptRecordWithAad(.sm4_gcm_sm3, &key, &iv, 1, ct_buf[0..ct_len], &aad, &pt_buf);
    try std.testing.expectEqualStrings(plaintext, result);
}

test "P3-16: tampered ciphertext fails authentication (all build modes)" {
    const key = [_]u8{0x42} ** 16;
    const iv = [_]u8{0x24} ** 12;
    const aad = [_]u8{ 0x17, 0x03, 0x03, 0x00, 0x20 };
    const plaintext = "tamper detection test";

    var ct_buf: [128]u8 = undefined;
    const ct_len = try encryptRecordWithAad(.aes_128_gcm_sha256, &key, &iv, 1, plaintext, &aad, &ct_buf, 0);

    // 篡改密文第 3 字节
    ct_buf[3] ^= 0xFF;

    var pt_buf: [128]u8 = undefined;
    try std.testing.expectError(error.DecryptFailed, decryptRecordWithAad(.aes_128_gcm_sha256, &key, &iv, 1, ct_buf[0..ct_len], &aad, &pt_buf));
}
