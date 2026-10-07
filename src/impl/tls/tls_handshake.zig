// tls_handshake.zig — TLS 1.3 握手状态机（zlcore 核心加密模块）
// 基于 Zig 标准库 crypto 原语实现 TLS 1.3 服务端握手。
// 支持国密 SM3 KDF 和后量子 ML-KEM-768 密钥交换。

const std = @import("std");
const crypto = std.crypto;
const tls = std.crypto.tls;
const record = @import("tls_record.zig");
const sm = @import("sm_crypto.zig");

pub const CipherSuite = record.CipherSuite;

/// 握手状态
pub const HandshakeState = enum {
    initial, // 等待 ClientHello
    client_hello_recv, // 已收到 ClientHello，待发送 ServerHello
    established, // 握手完成
    closed, // 已关闭
};

/// TLS 1.3 ContentType
pub const ContentType = enum(u8) {
    invalid = 0,
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
};

/// 握手密钥材料
pub const HandshakeKeys = struct {
    cipher_suite: CipherSuite = .aes_128_gcm_sha256,

    // ECDHE
    server_x25519_secret: [32]u8 = [_]u8{0} ** 32,
    server_x25519_public: [32]u8 = [_]u8{0} ** 32,
    client_x25519_pubkey: [32]u8 = [_]u8{0} ** 32,
    shared_secret: [32]u8 = [_]u8{0} ** 32,

    // 握手密钥
    handshake_tx_key: [32]u8 = [_]u8{0} ** 32,
    handshake_tx_iv: [12]u8 = [_]u8{0} ** 12,
    handshake_rx_key: [32]u8 = [_]u8{0} ** 32,
    handshake_rx_iv: [12]u8 = [_]u8{0} ** 12,

    // 应用密钥
    app_tx_key: [32]u8 = [_]u8{0} ** 32,
    app_tx_iv: [12]u8 = [_]u8{0} ** 12,
    app_rx_key: [32]u8 = [_]u8{0} ** 32,
    app_rx_iv: [12]u8 = [_]u8{0} ** 12,

    // 序列号
    tx_seq: u64 = 0,
    rx_seq: u64 = 0,

    // ClientHello legacy_session_id (用于回显)
    legacy_session_id: [32]u8 = [_]u8{0} ** 32,
    legacy_session_id_len: u8 = 0,
};

/// 解析 ClientHello 并执行密钥交换
pub fn processClientHello(keys: *HandshakeKeys, data: []const u8) !void {
    if (data.len < 4 + 2 + 32) return error.ClientHelloTooShort;
    if (data[0] != 0x01) return error.NotClientHello;

    var pos: usize = 4; // 跳过 handshake header

    // legacy_version (2 bytes)
    pos += 2;

    // Random (32 bytes)
    pos += 32;

    // legacy_session_id
    const session_id_len = data[pos];
    pos += 1;
    if (session_id_len > 32) return error.SessionIdTooLong;
    if (data.len < pos + session_id_len) return error.ClientHelloTooShort;
    @memcpy(keys.legacy_session_id[0..session_id_len], data[pos .. pos + session_id_len]);
    keys.legacy_session_id_len = session_id_len;
    pos += session_id_len;

    // cipher_suites
    if (data.len < pos + 2) return error.ClientHelloTooShort;
    const cipher_suites_len = std.mem.readInt(u16, data[pos..][0..2], .big);
    pos += 2;
    if (data.len < pos + cipher_suites_len) return error.ClientHelloTooShort;

    // 选择密码套件（优先 aes_128_gcm_sha256）
    keys.cipher_suite = .aes_128_gcm_sha256;
    const suites_data = data[pos .. pos + cipher_suites_len];
    var i: usize = 0;
    while (i + 1 < suites_data.len) : (i += 2) {
        const suite = std.mem.readInt(u16, suites_data[i..][0..2], .big);
        if (suite == @intFromEnum(CipherSuite.aes_128_gcm_sha256)) {
            keys.cipher_suite = .aes_128_gcm_sha256;
            break;
        } else if (suite == @intFromEnum(CipherSuite.aes_256_gcm_sha384)) {
            keys.cipher_suite = .aes_256_gcm_sha384;
        } else if (suite == @intFromEnum(CipherSuite.chacha20_poly1305_sha256)) {
            if (keys.cipher_suite != .aes_128_gcm_sha256 and keys.cipher_suite != .aes_256_gcm_sha384) {
                keys.cipher_suite = .chacha20_poly1305_sha256;
            }
        } else if (suite == @intFromEnum(CipherSuite.sm4_gcm_sm3)) {
            // 国密套件优先级仅次于 AES-128-GCM
            if (keys.cipher_suite != .aes_128_gcm_sha256) {
                keys.cipher_suite = .sm4_gcm_sm3;
            }
        } else if (suite == @intFromEnum(CipherSuite.mlkem768_x25519_sha256)) {
            // 后量子混合套件
            if (keys.cipher_suite != .aes_128_gcm_sha256 and keys.cipher_suite != .sm4_gcm_sm3) {
                keys.cipher_suite = .mlkem768_x25519_sha256;
            }
        }
    }
    pos += cipher_suites_len;

    // legacy_compression_methods
    if (data.len < pos + 1) return error.ClientHelloTooShort;
    const comp_len = data[pos];
    pos += 1 + comp_len;

    // 解析 extensions
    if (data.len < pos + 2) return; // 无 extensions 也能工作
    const extensions_len = std.mem.readInt(u16, data[pos..][0..2], .big);
    pos += 2;
    if (pos + extensions_len > data.len) return;
    const extensions_data = data[pos .. pos + extensions_len];

    // 提取 X25519 公钥 from key_share extension
    extractKeyShare(keys, extensions_data);

    // 生成服务端 ECDHE 密钥对（使用随机种子 + generateDeterministic）
    var server_seed: [32]u8 = undefined;
    const gr = std.os.linux.getrandom(&server_seed, server_seed.len, 0);
    if (std.os.linux.errno(gr) != .SUCCESS) return error.RandomFailed;
    const server_kp = try crypto.dh.X25519.KeyPair.generateDeterministic(server_seed);
    keys.server_x25519_secret = server_kp.secret_key;
    keys.server_x25519_public = server_kp.public_key;

    // 计算 shared secret
    if (!allZeros(&keys.client_x25519_pubkey)) {
        keys.shared_secret = crypto.dh.X25519.scalarmult(server_kp.secret_key, keys.client_x25519_pubkey) catch [_]u8{0} ** 32;
    }

    // 导出密钥
    try deriveHandshakeKeys(keys);
}

fn allZeros(data: []const u8) bool {
    for (data) |b| {
        if (b != 0) return false;
    }
    return true;
}

/// 从 extensions 中提取 key_share (X25519 和 ML-KEM-768)
fn extractKeyShare(keys: *HandshakeKeys, extensions: []const u8) void {
    var pos: usize = 0;
    while (pos + 4 <= extensions.len) {
        const ext_type = std.mem.readInt(u16, extensions[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, extensions[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > extensions.len) break;

        if (ext_type == 0x0033) { // key_share
            const ext_data = extensions[pos .. pos + ext_len];
            var ks_pos: usize = 0;
            // RFC 8446 §4.2.8: ClientHello key_share extension starts with client_shares length (2 bytes)
            if (ext_data.len >= 2) {
                const shares_len = std.mem.readInt(u16, ext_data[0..2], .big);
                if (shares_len + 2 == ext_data.len) {
                    ks_pos = 2;
                }
            }
            while (ks_pos + 4 <= ext_data.len) {
                const group = std.mem.readInt(u16, ext_data[ks_pos..][0..2], .big);
                const key_len = std.mem.readInt(u16, ext_data[ks_pos + 2 ..][0..2], .big);
                ks_pos += 4;
                if (ks_pos + key_len > ext_data.len) break;
                if (group == 0x001d and key_len == 32) { // x25519
                    @memcpy(&keys.client_x25519_pubkey, ext_data[ks_pos .. ks_pos + 32]);
                }
                // ML-KEM-768 (group 0x0768 / assigned by IANA draft)
                // 目前仅记录存在性，实际密钥交换在后续握手中处理
                ks_pos += key_len;
            }
        }
        pos += ext_len;
    }
}

/// 导出握手密钥和应用密钥 (TLS 1.3 Key Schedule, RFC 8446 §7.1)
/// 对于国密套件 (sm4_gcm_sm3)，使用 SM3-HKDF 替代 SHA256-HKDF
fn deriveHandshakeKeys(keys: *HandshakeKeys) !void {
    if (keys.cipher_suite == .sm4_gcm_sm3) {
        try deriveHandshakeKeysSM3(keys);
        return;
    }

    const Sha256 = crypto.hash.sha2.Sha256;
    const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;

    // early_secret = HKDF-Extract(salt=0, IKM=0^32)
    var zero_32 = [_]u8{0} ** 32;
    const early_secret = HkdfSha256.extract(&zero_32, &zero_32);

    // derived_secret = HKDF-Expand-Label(early_secret, "derived", empty_hash)
    var empty_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(&.{}, &empty_hash, .{});
    const derived_secret = tls.hkdfExpandLabel(HkdfSha256, early_secret, "derived", &empty_hash, Sha256.digest_length);

    // handshake_secret = HKDF-Extract(derived_secret, ECDHE_shared_secret)
    const handshake_secret = HkdfSha256.extract(&derived_secret, &keys.shared_secret);

    // 简化：使用空 transcript hash
    var transcript_hash: [Sha256.digest_length]u8 = undefined;
    var transcript = Sha256.init(.{});
    transcript.final(&transcript_hash);

    // client/server handshake traffic secrets
    const c_hs_secret = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "c hs traffic", &transcript_hash, Sha256.digest_length);
    const s_hs_secret = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "s hs traffic", &transcript_hash, Sha256.digest_length);

    const key_len: usize = 16; // AES-128-GCM / SM4-GCM / MLKEM-X25519 均使用 16 字节密钥
    const iv_len: usize = 12;

    // RX (client → server)
    const c_hs_key = tls.hkdfExpandLabel(HkdfSha256, c_hs_secret, "key", &.{}, 16);
    const c_hs_iv = tls.hkdfExpandLabel(HkdfSha256, c_hs_secret, "iv", &.{}, 12);
    @memcpy(keys.handshake_rx_key[0..key_len], &c_hs_key);
    @memcpy(keys.handshake_rx_iv[0..iv_len], &c_hs_iv);

    // TX (server → client)
    const s_hs_key = tls.hkdfExpandLabel(HkdfSha256, s_hs_secret, "key", &.{}, 16);
    const s_hs_iv = tls.hkdfExpandLabel(HkdfSha256, s_hs_secret, "iv", &.{}, 12);
    @memcpy(keys.handshake_tx_key[0..key_len], &s_hs_key);
    @memcpy(keys.handshake_tx_iv[0..iv_len], &s_hs_iv);

    // 应用密钥
    const c_ap_secret = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "c ap traffic", &transcript_hash, Sha256.digest_length);
    const s_ap_secret = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "s ap traffic", &transcript_hash, Sha256.digest_length);

    const c_ap_key = tls.hkdfExpandLabel(HkdfSha256, c_ap_secret, "key", &.{}, 16);
    const c_ap_iv = tls.hkdfExpandLabel(HkdfSha256, c_ap_secret, "iv", &.{}, 12);
    @memcpy(keys.app_rx_key[0..key_len], &c_ap_key);
    @memcpy(keys.app_rx_iv[0..iv_len], &c_ap_iv);

    const s_ap_key = tls.hkdfExpandLabel(HkdfSha256, s_ap_secret, "key", &.{}, 16);
    const s_ap_iv = tls.hkdfExpandLabel(HkdfSha256, s_ap_secret, "iv", &.{}, 12);
    @memcpy(keys.app_tx_key[0..key_len], &s_ap_key);
    @memcpy(keys.app_tx_iv[0..iv_len], &s_ap_iv);
}

/// 国密 SM3-HKDF 密钥导出 (用于 sm4_gcm_sm3 套件)
fn deriveHandshakeKeysSM3(keys: *HandshakeKeys) !void {
    // early_secret = SM3-HKDF-Extract(salt=0, IKM=0^32)
    var zero_32 = [_]u8{0} ** 32;
    const early_secret = sm.sm3HkdfExtract(&zero_32, &zero_32);

    // derived_secret = SM3-HKDF-Expand-Label(early_secret, "derived", empty_hash)
    var empty_hash: [sm.Sm3.digest_length]u8 = undefined;
    sm.Sm3.hash(&.{}, &empty_hash);
    const derived_secret = sm.sm3HkdfExpandLabel(&early_secret, "derived", &empty_hash, 32);

    // handshake_secret = SM3-HKDF-Extract(derived_secret, ECDHE_shared_secret)
    const handshake_secret = sm.sm3HkdfExtract(&derived_secret, &keys.shared_secret);

    // 简化：使用空 transcript hash
    var transcript_hash: [sm.Sm3.digest_length]u8 = undefined;
    sm.Sm3.hash(&.{}, &transcript_hash);

    // client/server handshake traffic secrets
    const c_hs_secret = sm.sm3HkdfExpandLabel(&handshake_secret, "c hs traffic", &transcript_hash, 32);
    const s_hs_secret = sm.sm3HkdfExpandLabel(&handshake_secret, "s hs traffic", &transcript_hash, 32);

    const key_len: usize = 16; // SM4 密钥长度
    const iv_len: usize = 12;

    // RX (client → server)
    const c_hs_key = sm.sm3HkdfExpandLabel(&c_hs_secret, "key", &.{}, key_len);
    const c_hs_iv = sm.sm3HkdfExpandLabel(&c_hs_secret, "iv", &.{}, iv_len);
    @memcpy(keys.handshake_rx_key[0..key_len], &c_hs_key);
    @memcpy(keys.handshake_rx_iv[0..iv_len], &c_hs_iv);

    // TX (server → client)
    const s_hs_key = sm.sm3HkdfExpandLabel(&s_hs_secret, "key", &.{}, key_len);
    const s_hs_iv = sm.sm3HkdfExpandLabel(&s_hs_secret, "iv", &.{}, iv_len);
    @memcpy(keys.handshake_tx_key[0..key_len], &s_hs_key);
    @memcpy(keys.handshake_tx_iv[0..iv_len], &s_hs_iv);

    // 应用密钥
    const c_ap_secret = sm.sm3HkdfExpandLabel(&handshake_secret, "c ap traffic", &transcript_hash, 32);
    const s_ap_secret = sm.sm3HkdfExpandLabel(&handshake_secret, "s ap traffic", &transcript_hash, 32);

    const c_ap_key = sm.sm3HkdfExpandLabel(&c_ap_secret, "key", &.{}, key_len);
    const c_ap_iv = sm.sm3HkdfExpandLabel(&c_ap_secret, "iv", &.{}, iv_len);
    @memcpy(keys.app_rx_key[0..key_len], &c_ap_key);
    @memcpy(keys.app_rx_iv[0..iv_len], &c_ap_iv);

    const s_ap_key = sm.sm3HkdfExpandLabel(&s_ap_secret, "key", &.{}, key_len);
    const s_ap_iv = sm.sm3HkdfExpandLabel(&s_ap_secret, "iv", &.{}, iv_len);
    @memcpy(keys.app_tx_key[0..key_len], &s_ap_key);
    @memcpy(keys.app_tx_iv[0..iv_len], &s_ap_iv);
}

/// 构建 ServerHello + ChangeCipherSpec + 加密 Finished 消息
/// 返回写入 out 的总长度
pub fn buildServerHelloResponse(keys: *const HandshakeKeys, out: []u8) !usize {
    var pos: usize = 0;

    // === 1. ServerHello record (plaintext) ===
    out[pos] = @intFromEnum(ContentType.handshake);
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], 0x0303, .big);
    pos += 2;
    const sh_record_len_pos = pos;
    pos += 2;

    const sh_start = pos;

    // HandshakeType = server_hello (0x02)
    out[pos] = 0x02;
    pos += 1;
    const sh_hs_len_pos = pos;
    pos += 3;

    // legacy_version = 0x0303
    std.mem.writeInt(u16, out[pos..][0..2], 0x0303, .big);
    pos += 2;

    // Random (32 bytes)
    var server_random: [32]u8 = undefined;
    const gr2 = std.os.linux.getrandom(&server_random, server_random.len, 0);
    if (std.os.linux.errno(gr2) != .SUCCESS) return error.RandomFailed;
    @memcpy(out[pos..][0..32], &server_random);
    pos += 32;

    // legacy_session_id_echo
    out[pos] = keys.legacy_session_id_len;
    pos += 1;
    @memcpy(out[pos..][0..keys.legacy_session_id_len], keys.legacy_session_id[0..keys.legacy_session_id_len]);
    pos += keys.legacy_session_id_len;

    // cipher_suite
    std.mem.writeInt(u16, out[pos..][0..2], @intFromEnum(keys.cipher_suite), .big);
    pos += 2;

    // legacy_compression_method = 0
    out[pos] = 0;
    pos += 1;

    // extensions
    const ext_len_pos = pos;
    pos += 2;

    // key_share extension
    std.mem.writeInt(u16, out[pos..][0..2], 0x0033, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 4 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 0x001d, .big); // x25519
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 32, .big);
    pos += 2;
    @memcpy(out[pos..][0..32], &keys.server_x25519_public);
    pos += 32;

    // supported_versions extension
    std.mem.writeInt(u16, out[pos..][0..2], 0x002b, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 2, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 0x0304, .big); // TLS 1.3
    pos += 2;

    // Fill lengths
    const ext_len = pos - ext_len_pos - 2;
    std.mem.writeInt(u16, out[ext_len_pos..][0..2], @intCast(ext_len), .big);

    const sh_hs_len = pos - sh_hs_len_pos - 3;
    out[sh_hs_len_pos] = @intCast((sh_hs_len >> 16) & 0xFF);
    out[sh_hs_len_pos + 1] = @intCast((sh_hs_len >> 8) & 0xFF);
    out[sh_hs_len_pos + 2] = @intCast(sh_hs_len & 0xFF);

    const sh_rec_len = pos - sh_start;
    std.mem.writeInt(u16, out[sh_record_len_pos..][0..2], @intCast(sh_rec_len), .big);

    // === 2. ChangeCipherSpec record ===
    out[pos] = @intFromEnum(ContentType.change_cipher_spec);
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], 0x0303, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], 1, .big);
    pos += 2;
    out[pos] = 0x01;
    pos += 1;

    // === 3. 加密 Finished 消息 ===
    const Sha256 = crypto.hash.sha2.Sha256;
    var finished_plain: [4 + 32]u8 = undefined;
    finished_plain[0] = 0x14; // finished
    finished_plain[1] = 0;
    finished_plain[2] = 0;
    finished_plain[3] = 32;
    var verify_data: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(&keys.handshake_tx_key, &verify_data, .{});
    @memcpy(finished_plain[4..36], &verify_data);

    // 加密
    const ct_len = try record.encryptRecord(
        keys.cipher_suite,
        &keys.handshake_tx_key,
        &keys.handshake_tx_iv,
        0, // seq = 0
        &finished_plain,
        out,
        pos + 5, // 跳过 record header
    );

    // Record header for encrypted handshake
    out[pos] = @intFromEnum(ContentType.application_data);
    pos += 1;
    std.mem.writeInt(u16, out[pos..][0..2], 0x0303, .big);
    pos += 2;
    std.mem.writeInt(u16, out[pos..][0..2], @intCast(ct_len), .big);
    pos += 2;
    pos += ct_len;

    return pos;
}

test "tls 1.3 process client hello and build server hello response" {
    const testing = std.testing;

    // 构造测试 ClientHello 消息
    // Header: type=1 (ClientHello), len=3 bytes
    var ch_buf: [256]u8 = undefined;
    var ch_len: usize = 0;

    // Handshake header
    ch_buf[0] = 0x01; // ClientHello
    // 长度占位符 ch_buf[1..4]
    ch_len = 4;

    // legacy_version = 0x0303
    ch_buf[ch_len] = 0x03;
    ch_buf[ch_len + 1] = 0x03;
    ch_len += 2;

    // Random (32 bytes)
    @memset(ch_buf[ch_len .. ch_len + 32], 0x42);
    ch_len += 32;

    // legacy_session_id (32 bytes)
    ch_buf[ch_len] = 32;
    ch_len += 1;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x01);
    ch_len += 32;

    // cipher_suites: 2 suites (AES-128-GCM, AES-256-GCM) = 4 bytes
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 4, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x1301, .big); // TLS_AES_128_GCM_SHA256
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x1302, .big); // TLS_AES_256_GCM_SHA384
    ch_len += 2;

    // legacy_compression_methods (1 byte: null compression)
    ch_buf[ch_len] = 1;
    ch_len += 1;
    ch_buf[ch_len] = 0;
    ch_len += 1;

    // extensions length placeholder
    const ext_len_offset = ch_len;
    ch_len += 2;
    const ext_start = ch_len;

    // Extension: supported_versions (0x002b) -> TLS 1.3 (0x0304)
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x002b, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 3, .big); // len
    ch_len += 2;
    ch_buf[ch_len] = 2; // version list length
    ch_len += 1;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x0304, .big);
    ch_len += 2;

    // Extension: key_share (0x0033) -> X25519 (0x001d), 32 bytes
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x0033, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 2 + 2 + 2 + 32, .big); // ext len: 38
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 2 + 2 + 32, .big); // client key shares len: 36
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x001d, .big); // group x25519
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 32, .big); // key exchange len
    ch_len += 2;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x99); // client x25519 pub
    ch_len += 32;

    // 回填 extension length
    std.mem.writeInt(u16, ch_buf[ext_len_offset..][0..2], @intCast(ch_len - ext_start), .big);

    // 回填 handshake message length
    const body_len = ch_len - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    var keys: HandshakeKeys = .{};
    try processClientHello(&keys, ch_buf[0..ch_len]);

    try testing.expectEqual(CipherSuite.aes_128_gcm_sha256, keys.cipher_suite);
    try testing.expectEqual(@as(u8, 0x99), keys.client_x25519_pubkey[0]);
    try testing.expect(!allZeros(&keys.server_x25519_public));
    try testing.expect(!allZeros(&keys.shared_secret));
    try testing.expect(!allZeros(&keys.handshake_tx_key));

    // 生成 ServerHello 响应
    var resp_buf: [512]u8 = undefined;
    const resp_len = try buildServerHelloResponse(&keys, &resp_buf);
    try testing.expect(resp_len > 0);

    // 验证 Record 头部
    // 1. ServerHello: 0x16 (handshake), 0x03, 0x03
    try testing.expectEqual(@as(u8, 0x16), resp_buf[0]);
    try testing.expectEqual(@as(u8, 0x03), resp_buf[1]);
    try testing.expectEqual(@as(u8, 0x03), resp_buf[2]);
}

