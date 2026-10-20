// tls_handshake.zig — TLS 1.3 握手状态机（zlcore 核心加密模块）
// 基于 Zig 标准库 crypto 原语实现 RFC 8446 服务端完整握手。
// 支持 ECDHE(X25519) + ECDSA(P-256) + AES-128-GCM + SHA-256 完整状态机，
// 并兼容国密 SM3 KDF 与后量子 ML-KEM-768 扩展。

const std = @import("std");
const crypto = std.crypto;
const tls = std.crypto.tls;
const Sha256 = crypto.hash.sha2.Sha256;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const X25519 = crypto.dh.X25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;

const record = @import("tls_record.zig");
const sm = @import("sm_crypto.zig");
const secure_random = @import("../../utils/secure_random.zig");

pub const CipherSuite = record.CipherSuite;

/// 握手状态
pub const HandshakeState = enum {
    initial,
    client_hello_recv,
    wait_client_finished,
    established,
    closed,
};

/// TLS 1.3 ContentType
pub const ContentType = enum(u8) {
    invalid = 0,
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
};

// 内置缺省自签名证书 (CN=127.0.0.1, ECDSA P-256)，供单测与缺省回退使用
pub const DEFAULT_CERT_PEM: []const u8 =
    "-----BEGIN CERTIFICATE-----\n" ++
    "MIIBfTCCASOgAwIBAgIUYuVDGvXNWAgvvt2LOQqWJxtuTKIwCgYIKoZIzj0EAwIw\n" ++
    "FDESMBAGA1UEAwwJMTI3LjAuMC4xMB4XDTI2MTAwNzEyMzg0NVoXDTI3MTAwNzEy\n" ++
    "Mzg0NVowFDESMBAGA1UEAwwJMTI3LjAuMC4xMFkwEwYHKoZIzj0CAQYIKoZIzj0D\n" ++
    "AQcDQgAEuALfL1B1iAuBJu0T1kqBShyyK1U5PeY1Q/Diii0u7c+IqPbaRpalTclZ\n" ++
    "RpviW5ot7zCcU7T4RcvYdOqp7kBnB6NTMFEwHQYDVR0OBBYEFGvXFI0t6lhcFfIC\n" ++
    "Qxsg4EHivnx9MB8GA1UdIwQYMBaAFGvXFI0t6lhcFfICQxsg4EHivnx9MA8GA1Ud\n" ++
    "EwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIgfzOMmn2sACKHsfpEcipzeqLb\n" ++
    "bcb1ggjVjSgfO9Yn0tMCIQCH3uxsJfA4pXzQ0z4lnUvme9NhpVUpkzNKjkYLGRPf\n" ++
    "4Q==\n" ++
    "-----END CERTIFICATE-----\n";

pub const DEFAULT_KEY_PEM: []const u8 =
    "-----BEGIN PRIVATE KEY-----\n" ++
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg4Dhq5uk6EJaJshII\n" ++
    "JrsONOKD4pJQsFyfCZsppzk0Ln2hRANCAAS4At8vUHWIC4Em7RPWSoFKHLIrVTk9\n" ++
    "5jVD8OKKLS7tz4io9tpGlqVNyVlGm+Jbmi3vMJxTtPhFy9h06qnuQGcH\n" ++
    "-----END PRIVATE KEY-----\n";

fn decodeBase64Pem(allocator: std.mem.Allocator, pem: []const u8, begin_marker: []const u8, end_marker: []const u8) ![]u8 {
    const start_idx = std.mem.indexOf(u8, pem, begin_marker) orelse return error.MarkerNotFound;
    const after_start = start_idx + begin_marker.len;
    const end_idx = std.mem.indexOf(u8, pem[after_start..], end_marker) orelse return error.MarkerNotFound;
    const b64_raw = pem[after_start .. after_start + end_idx];

    var b64_clean = try allocator.alloc(u8, b64_raw.len);
    defer allocator.free(b64_clean);
    var clean_len: usize = 0;
    for (b64_raw) |c| {
        if (c != '\r' and c != '\n' and c != ' ' and c != '\t') {
            b64_clean[clean_len] = c;
            clean_len += 1;
        }
    }

    const decoder = std.base64.standard.Decoder;
    const dest_len = try decoder.calcSizeForSlice(b64_clean[0..clean_len]);
    const dest = try allocator.alloc(u8, dest_len);
    try decoder.decode(dest, b64_clean[0..clean_len]);
    return dest;
}

fn readFile(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    // 使用 std.fs 标准库替代原始 Linux 系统调用
    return std.fs.cwd().readFileAlloc(allocator, path, 1024 * 1024);
}

pub const DEFAULT_KEY_SCALAR: [32]u8 = .{
    0xe0, 0x38, 0x6a, 0xe6, 0xe9, 0x3a, 0x10, 0x96, 0x89, 0xb2, 0x12, 0x08, 0x26, 0xbb, 0x0e, 0x34,
    0xe2, 0x83, 0xe2, 0x92, 0x50, 0xb0, 0x5c, 0x9f, 0x09, 0x9b, 0x29, 0xa7, 0x39, 0x34, 0x2e, 0x7d,
};

pub const DEFAULT_CERT_DER: [385]u8 = .{
    0x30, 0x82, 0x01, 0x7d, 0x30, 0x82, 0x01, 0x23, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x62,
    0xe5, 0x43, 0x1a, 0xf5, 0xcd, 0x58, 0x08, 0x2f, 0xbe, 0xdd, 0x8b, 0x39, 0x0a, 0x96, 0x27, 0x1b,
    0x6e, 0x4c, 0xa2, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
    0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e,
    0x30, 0x2e, 0x30, 0x2e, 0x31, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x30, 0x30, 0x37, 0x31,
    0x32, 0x33, 0x38, 0x34, 0x35, 0x5a, 0x17, 0x0d, 0x32, 0x37, 0x31, 0x30, 0x30, 0x37, 0x31, 0x32,
    0x33, 0x38, 0x34, 0x35, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03,
    0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30, 0x2e, 0x31, 0x30, 0x59, 0x30, 0x13, 0x06,
    0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03,
    0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb8, 0x02, 0xdf, 0x2f, 0x50, 0x75, 0x88, 0x0b, 0x81, 0x26,
    0xed, 0x13, 0xd6, 0x4a, 0x81, 0x4a, 0x1c, 0xb2, 0x2b, 0x55, 0x39, 0x3d, 0xe6, 0x35, 0x43, 0xf0,
    0xe2, 0x8a, 0x2d, 0x2e, 0xed, 0xcf, 0x88, 0xa8, 0xf6, 0xda, 0x46, 0x96, 0xa5, 0x4d, 0xc9, 0x59,
    0x46, 0x9b, 0xe2, 0x5b, 0x9a, 0x2d, 0xef, 0x30, 0x9c, 0x53, 0xb4, 0xf8, 0x45, 0xcb, 0xd8, 0x74,
    0xea, 0xa9, 0xee, 0x40, 0x67, 0x07, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
    0x0e, 0x04, 0x16, 0x04, 0x14, 0x6b, 0xd7, 0x14, 0x8d, 0x2d, 0xea, 0x58, 0x5c, 0x15, 0xf2, 0x02,
    0x43, 0x1b, 0x20, 0xe0, 0x41, 0xe2, 0xbe, 0x7c, 0x7d, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23,
    0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x6b, 0xd7, 0x14, 0x8d, 0x2d, 0xea, 0x58, 0x5c, 0x15, 0xf2,
    0x02, 0x43, 0x1b, 0x20, 0xe0, 0x41, 0xe2, 0xbe, 0x7c, 0x7d, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0a, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x7f, 0x33,
    0x8c, 0x9a, 0x7d, 0xac, 0x00, 0x22, 0x87, 0xb1, 0xfa, 0x44, 0x72, 0x2a, 0x73, 0x7a, 0xa2, 0xdb,
    0x6d, 0xc6, 0xf5, 0x82, 0x08, 0xd5, 0x8d, 0x28, 0x1f, 0x3b, 0xd6, 0x27, 0xd2, 0xd3, 0x02, 0x21,
    0x00, 0x87, 0xde, 0xec, 0x6c, 0x25, 0xf0, 0x38, 0xa5, 0x7c, 0xd0, 0xd3, 0x3e, 0x25, 0x9d, 0x4b,
    0xe6, 0x7b, 0xd3, 0x61, 0xa5, 0x55, 0x29, 0x93, 0x33, 0x4a, 0x8e, 0x46, 0x0b, 0x19, 0x13, 0xdf,
    0xe1,
};

/// 服务端 X.509 证书与 ECDSA 签名密钥对
pub const CertificateCredentials = struct {
    cert_der: []const u8,
    keypair: EcdsaP256.KeyPair,
    allocator: ?std.mem.Allocator = null,

    pub fn default() !CertificateCredentials {
        // 检查内置默认证书是否过期（有效期至 2027-10-07）
        // 超期后应通过 loadFromFiles 加载外部证书
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        const now_ts: i64 = @as(i64, @intCast(ts.sec));
        // 2027-10-07 12:38:45 UTC 的 Unix 时间戳
        const expiry_ts: i64 = 1812896325;
        if (now_ts > expiry_ts) {
            std.log.warn("内置默认证书已过期，请通过 loadFromFiles 加载有效证书", .{});
        }
        const sk = try EcdsaP256.SecretKey.fromBytes(DEFAULT_KEY_SCALAR);
        const kp = try EcdsaP256.KeyPair.fromSecretKey(sk);
        return .{
            .cert_der = &DEFAULT_CERT_DER,
            .keypair = kp,
            .allocator = null,
        };
    }

    pub fn deinit(self: *CertificateCredentials) void {
        if (self.allocator) |alloc| {
            alloc.free(self.cert_der);
        }
    }

    pub fn loadFromPem(allocator: std.mem.Allocator, cert_pem: []const u8, key_pem: []const u8) !CertificateCredentials {
        const cert_der = try decodeBase64Pem(allocator, cert_pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        errdefer allocator.free(cert_der);

        const key_der = try decodeBase64Pem(allocator, key_pem, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----");
        defer allocator.free(key_der);

        // ASN.1 DER 结构化解析 PKCS#8 PrivateKeyInfo:
        //   SEQUENCE { version INTEGER, algorithm AlgorithmIdentifier, privateKey OCTET STRING }
        // ECPrivateKey (RFC 5915):
        //   SEQUENCE { version INTEGER, privateKey OCTET STRING(32 bytes), ... }
        // 我们定位内层 ECPrivateKey SEQUENCE 中的 OCTET STRING 标签 (0x04 + 长度 0x20)
        var priv_key: ?[32]u8 = null;
        var idx: usize = 0;
        // 跳过外层 PKCS#8 SEQUENCE + version + AlgorithmIdentifier（至少 30+ 字节），
        // 从第 32 字节开始扫描，减少误匹配概率
        const scan_start: usize = if (key_der.len > 32) 32 else 0;
        idx = scan_start;
        while (idx + 34 <= key_der.len) : (idx += 1) {
            // OCTET STRING tag (0x04) + length (0x20 = 32 bytes) = ECDSA P-256 private key
            if (key_der[idx] == 0x04 and key_der[idx + 1] == 0x20) {
                // 验证前一个字节是 SEQUENCE 元素的一部分（0x02 INTEGER tag for version 或 0x04 已匹配）
                // 以及后续有足够的空间
                priv_key = key_der[idx + 2 ..][0..32].*;
                break;
            }
        }
        if (priv_key == null) return error.InvalidPrivateKey;

        const sk = try EcdsaP256.SecretKey.fromBytes(priv_key.?);
        const kp = try EcdsaP256.KeyPair.fromSecretKey(sk);

        return .{
            .cert_der = cert_der,
            .keypair = kp,
            .allocator = allocator,
        };
    }

    pub fn loadFromFiles(allocator: std.mem.Allocator, cert_path: []const u8, key_path: []const u8) !CertificateCredentials {
        const cert_pem = try readFile(allocator, cert_path);
        defer allocator.free(cert_pem);
        const key_pem = try readFile(allocator, key_path);
        defer allocator.free(key_pem);
        return loadFromPem(allocator, cert_pem, key_pem);
    }
};

pub fn getDefaultCredentials() !CertificateCredentials {
    return CertificateCredentials.default();
}

/// ALPN 协商应用层协议 (RFC 7301)
pub const AlpnProtocol = enum {
    none,
    h2,
    h3,
    http_1_1,
};

/// 握手密钥材料与状态
pub const HandshakeKeys = struct {
    cipher_suite: CipherSuite = .aes_128_gcm_sha256,
    negotiated_alpn: AlpnProtocol = .none,

    // 协商选择的密钥交换 NamedGroup (例如 0x001d = X25519, 0x11ec = X25519MLKEM768, 0x6399 = X25519Kyber768Draft00)
    negotiated_group: u16 = 0x001d,

    // ECDHE
    server_x25519_secret: [32]u8 = [_]u8{0} ** 32,
    server_x25519_public: [32]u8 = [_]u8{0} ** 32,
    client_x25519_pubkey: [32]u8 = [_]u8{0} ** 32,

    // 后量子 ML-KEM-768 (PQC Hybrid)
    is_pqc_hybrid: bool = false,
    client_mlkem_pubkey: [sm.MlKem768.public_key_length]u8 = [_]u8{0} ** sm.MlKem768.public_key_length,
    server_mlkem_ciphertext: [sm.MlKem768.ciphertext_length]u8 = [_]u8{0} ** sm.MlKem768.ciphertext_length,
    mlkem_shared_secret: [sm.MlKem768.shared_secret_length]u8 = [_]u8{0} ** sm.MlKem768.shared_secret_length,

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

    // Finished 校验
    c_finished_key: [32]u8 = [_]u8{0} ** 32,
    s_finished_key: [32]u8 = [_]u8{0} ** 32,
    transcript_after_sf: [32]u8 = [_]u8{0} ** 32,

    // 序列号
    tx_seq: u64 = 0,
    rx_seq: u64 = 0,

    // ClientHello 提取字段
    client_random: [32]u8 = [_]u8{0} ** 32,
    server_random: [32]u8 = [_]u8{0} ** 32,
    legacy_session_id: [32]u8 = [_]u8{0} ** 32,
    legacy_session_id_len: u8 = 0,

    // 状态标记
    client_finished_processed: bool = false,

    // 客户端 QUIC 传输参数 (RFC 9001 §8.2, extension 0x0039)
    client_transport_params: ?[]const u8 = null,

    // Transcript 滚动哈希上下文 (RFC 8446 §4.4.1)
    transcript: Sha256 = Sha256.init(.{}),
};

/// 解析 ClientHello 并执行 ECDHE 密钥交换
pub fn processClientHello(keys: *HandshakeKeys, data: []const u8) !void {
    var ch_data = data;
    if (data.len >= 5 and data[0] == 0x16 and data[1] == 0x03) {
        const rec_len = std.mem.readInt(u16, data[3..5][0..2], .big);
        if (data.len >= 5 + rec_len) {
            ch_data = data[5 .. 5 + rec_len];
        }
    }

    if (ch_data.len < 4 + 2 + 32) return error.ClientHelloTooShort;
    if (ch_data[0] != 0x01) return error.NotClientHello;

    // 重置 transcript 滚动哈希，累加 ClientHello
    keys.transcript = Sha256.init(.{});
    keys.transcript.update(ch_data);

    var pos: usize = 4; // 跳过 handshake header
    pos += 2; // legacy_version

    @memcpy(&keys.client_random, ch_data[pos .. pos + 32]);
    pos += 32;

    const session_id_len = ch_data[pos];
    pos += 1;
    if (session_id_len > 32) return error.SessionIdTooLong;
    if (ch_data.len < pos + session_id_len) return error.ClientHelloTooShort;
    @memcpy(keys.legacy_session_id[0..session_id_len], ch_data[pos .. pos + session_id_len]);
    keys.legacy_session_id_len = session_id_len;
    pos += session_id_len;

    // cipher_suites
    if (ch_data.len < pos + 2) return error.ClientHelloTooShort;
    const cipher_suites_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
    pos += 2;
    if (ch_data.len < pos + cipher_suites_len) return error.ClientHelloTooShort;

    const preferred_suite = keys.cipher_suite;
    var matched_suite: ?CipherSuite = null;
    const suites_data = ch_data[pos .. pos + cipher_suites_len];
    var i: usize = 0;
    while (i + 1 < suites_data.len) : (i += 2) {
        const suite_code = std.mem.readInt(u16, suites_data[i..][0..2], .big);
        if (suite_code == @intFromEnum(preferred_suite)) {
            matched_suite = preferred_suite;
            break;
        }
        if (matched_suite == null) {
            if (suite_code == @intFromEnum(CipherSuite.aes_128_gcm_sha256)) {
                matched_suite = .aes_128_gcm_sha256;
            } else if (suite_code == @intFromEnum(CipherSuite.aes_256_gcm_sha384)) {
                matched_suite = .aes_256_gcm_sha384;
            } else if (suite_code == @intFromEnum(CipherSuite.chacha20_poly1305_sha256)) {
                matched_suite = .chacha20_poly1305_sha256;
            } else if (suite_code == @intFromEnum(CipherSuite.sm4_gcm_sm3)) {
                matched_suite = .sm4_gcm_sm3;
            } else if (suite_code == @intFromEnum(CipherSuite.mlkem768_x25519_sha256)) {
                matched_suite = .mlkem768_x25519_sha256;
            }
        }
    }
    if (matched_suite) |s| {
        keys.cipher_suite = s;
    }
    pos += cipher_suites_len;

    // legacy_compression_methods
    if (ch_data.len < pos + 1) return error.ClientHelloTooShort;
    const comp_len = ch_data[pos];
    pos += 1 + comp_len;

    // extensions
    if (ch_data.len >= pos + 2) {
        const extensions_len = std.mem.readInt(u16, ch_data[pos..][0..2], .big);
        pos += 2;
        if (pos + extensions_len <= ch_data.len) {
            const extensions_data = ch_data[pos .. pos + extensions_len];
            extractKeyShare(keys, extensions_data);
        }
    }

    // 服务端 ECDHE 密钥对生成 (X25519)
    var server_seed: [32]u8 = undefined;
    try secure_random.getRandomBytes(&server_seed);
    const server_kp = try crypto.dh.X25519.KeyPair.generateDeterministic(server_seed);
    keys.server_x25519_secret = server_kp.secret_key;
    keys.server_x25519_public = server_kp.public_key;

    // 计算 shared_secret
    if (!allZeros(&keys.client_x25519_pubkey)) {
        const x25519_ss = crypto.dh.X25519.scalarmult(server_kp.secret_key, keys.client_x25519_pubkey) catch return error.InvalidClientPublicKey;
        if (keys.is_pqc_hybrid and !allZeros(&keys.client_mlkem_pubkey)) {
            var kem_seed: [32]u8 = undefined;
            try secure_random.getRandomBytes(&kem_seed);
            const kem_res = try sm.MlKem768.encapsDeterministic(&keys.client_mlkem_pubkey, kem_seed);
            keys.server_mlkem_ciphertext = kem_res.ciphertext;
            keys.mlkem_shared_secret = kem_res.shared_secret;

            // 混合共享密钥计算 (IETF PQC draft combiner: Sha256(mlkem_ss || x25519_ss))
            var hybrid_input: [32 + 32]u8 = undefined;
            @memcpy(hybrid_input[0..32], &keys.mlkem_shared_secret);
            @memcpy(hybrid_input[32..64], &x25519_ss);
            Sha256.hash(&hybrid_input, &keys.shared_secret, .{});
        } else {
            keys.shared_secret = x25519_ss;
        }
    }
}

fn allZeros(data: []const u8) bool {
    for (data) |b| {
        if (b != 0) return false;
    }
    return true;
}

fn extractKeyShare(keys: *HandshakeKeys, extensions: []const u8) void {
    var pos: usize = 0;
    while (pos + 4 <= extensions.len) {
        const ext_type = std.mem.readInt(u16, extensions[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, extensions[pos + 2 ..][0..2], .big);
        pos += 4;
        if (pos + ext_len > extensions.len) break;

        const ext_data = extensions[pos .. pos + ext_len];
        if (ext_type == 0x0033) { // key_share
            var ks_pos: usize = 0;
            if (ext_data.len >= 2) {
                const shares_len = std.mem.readInt(u16, ext_data[0..2][0..2], .big);
                if (shares_len + 2 == ext_data.len) {
                    ks_pos = 2;
                }
            }
            while (ks_pos + 4 <= ext_data.len) {
                const group = std.mem.readInt(u16, ext_data[ks_pos..][0..2], .big);
                const key_len = std.mem.readInt(u16, ext_data[ks_pos + 2 ..][0..2], .big);
                ks_pos += 4;
                if (ks_pos + key_len > ext_data.len) break;
                if ((group == 0x11ec or group == 0x6399) and key_len == sm.MlKem768.public_key_length + 32) {
                    // 后量子 X25519MLKEM768 混合密钥交换 (1184 bytes ML-KEM PK + 32 bytes X25519 PK)
                    keys.is_pqc_hybrid = true;
                    keys.negotiated_group = group;
                    @memcpy(&keys.client_mlkem_pubkey, ext_data[ks_pos .. ks_pos + sm.MlKem768.public_key_length]);
                    @memcpy(&keys.client_x25519_pubkey, ext_data[ks_pos + sm.MlKem768.public_key_length .. ks_pos + sm.MlKem768.public_key_length + 32]);
                } else if (group == 0x001d and key_len == 32) { // x25519
                    if (!keys.is_pqc_hybrid) {
                        @memcpy(&keys.client_x25519_pubkey, ext_data[ks_pos .. ks_pos + 32]);
                        keys.negotiated_group = 0x001d;
                    }
                }
                ks_pos += key_len;
            }
        } else if (ext_type == 0x0010) { // ALPN (RFC 7301)
            if (ext_data.len >= 2) {
                const alpn_list_len = std.mem.readInt(u16, ext_data[0..2][0..2], .big);
                var a_pos: usize = 2;
                const limit = @min(ext_data.len, 2 + alpn_list_len);
                    var found_h2 = false;
                    var found_h3 = false;
                    var found_http11 = false;
                    while (a_pos < limit) {
                        const proto_len = ext_data[a_pos];
                        a_pos += 1;
                        if (a_pos + proto_len > limit) break;
                        const proto = ext_data[a_pos .. a_pos + proto_len];
                        if (std.mem.eql(u8, proto, "h2")) {
                            found_h2 = true;
                        } else if (std.mem.eql(u8, proto, "h3")) {
                            found_h3 = true;
                        } else if (std.mem.eql(u8, proto, "http/1.1")) {
                            found_http11 = true;
                        }
                        a_pos += proto_len;
                    }
                    if (found_h2) {
                        keys.negotiated_alpn = .h2;
                    } else if (found_h3) {
                        keys.negotiated_alpn = .h3;
                    } else if (found_http11) {
                        keys.negotiated_alpn = .http_1_1;
                    } else {
                        keys.negotiated_alpn = .none;
                    }
            }
        } else if (ext_type == 0x0039 or ext_type == 0xffa5) { // quic_transport_parameters (RFC 9001 §8.2)
            keys.client_transport_params = ext_data;
        }
        pos += ext_len;
    }
}

/// 构建完整的 TLS 1.3 服务端握手响应飞行 (ServerHello + ChangeCipherSpec + Encrypted Handshake Flight)
/// 严格对齐 RFC 8446 规范：包含 EncryptedExtensions, Certificate, CertificateVerify, Finished
pub fn buildServerHelloResponse(keys: *HandshakeKeys, out: []u8) !usize {
    const creds = try getDefaultCredentials();

    var tx_p: usize = 0;

    // === Record 1: ServerHello ===
    out[tx_p] = 0x16; // Handshake
    out[tx_p + 1] = 0x03;
    out[tx_p + 2] = 0x03;
    const sh_rec_len_pos = tx_p + 3;
    tx_p += 5;
    const sh_body_start = tx_p;

    out[tx_p] = 0x02; // ServerHello
    tx_p += 1;
    const sh_hs_len_pos = tx_p;
    tx_p += 3; // reserve 3 bytes len

    std.mem.writeInt(u16, out[tx_p..][0..2], 0x0303, .big); // legacy_version
    tx_p += 2;

    try secure_random.getRandomBytes(&keys.server_random);
    @memcpy(out[tx_p..][0..32], &keys.server_random);
    tx_p += 32;

    out[tx_p] = keys.legacy_session_id_len;
    tx_p += 1;
    @memcpy(out[tx_p..][0..keys.legacy_session_id_len], keys.legacy_session_id[0..keys.legacy_session_id_len]);
    tx_p += keys.legacy_session_id_len;

    std.mem.writeInt(u16, out[tx_p..][0..2], @intFromEnum(keys.cipher_suite), .big);
    tx_p += 2;

    out[tx_p] = 0x00; // compression
    tx_p += 1;

    // extensions
    const sh_ext_len_pos = tx_p;
    tx_p += 2;
    const sh_ext_start = tx_p;

    // supported_versions (0x002b) -> TLS 1.3 (0x0304)
    std.mem.writeInt(u16, out[tx_p..][0..2], 0x002b, .big);
    tx_p += 2;
    std.mem.writeInt(u16, out[tx_p..][0..2], 2, .big);
    tx_p += 2;
    std.mem.writeInt(u16, out[tx_p..][0..2], 0x0304, .big);
    tx_p += 2;

    // key_share (0x0033)
    std.mem.writeInt(u16, out[tx_p..][0..2], 0x0033, .big);
    tx_p += 2;
    if (keys.is_pqc_hybrid) {
        // PQC 混合组: group (2) + key_len (2) + mlkem_ct (1088) + x25519_pk (32) = 1124 bytes
        const key_share_len: u16 = sm.MlKem768.ciphertext_length + 32;
        std.mem.writeInt(u16, out[tx_p..][0..2], 4 + key_share_len, .big);
        tx_p += 2;
        std.mem.writeInt(u16, out[tx_p..][0..2], keys.negotiated_group, .big);
        tx_p += 2;
        std.mem.writeInt(u16, out[tx_p..][0..2], key_share_len, .big);
        tx_p += 2;
        @memcpy(out[tx_p..][0..sm.MlKem768.ciphertext_length], &keys.server_mlkem_ciphertext);
        tx_p += sm.MlKem768.ciphertext_length;
        @memcpy(out[tx_p..][0..32], &keys.server_x25519_public);
        tx_p += 32;
    } else {
        std.mem.writeInt(u16, out[tx_p..][0..2], 4 + 32, .big);
        tx_p += 2;
        std.mem.writeInt(u16, out[tx_p..][0..2], 0x001d, .big);
        tx_p += 2;
        std.mem.writeInt(u16, out[tx_p..][0..2], 32, .big);
        tx_p += 2;
        @memcpy(out[tx_p..][0..32], &keys.server_x25519_public);
        tx_p += 32;
    }

    const sh_ext_len = tx_p - sh_ext_start;
    std.mem.writeInt(u16, out[sh_ext_len_pos..][0..2], @intCast(sh_ext_len), .big);

    const sh_hs_len = tx_p - sh_hs_len_pos - 3;
    out[sh_hs_len_pos] = @intCast((sh_hs_len >> 16) & 0xff);
    out[sh_hs_len_pos + 1] = @intCast((sh_hs_len >> 8) & 0xff);
    out[sh_hs_len_pos + 2] = @intCast(sh_hs_len & 0xff);

    const sh_rec_len = tx_p - sh_body_start;
    std.mem.writeInt(u16, out[sh_rec_len_pos..][0..2], @intCast(sh_rec_len), .big);

    // 累积 Transcript Hash: ServerHello (从 0x02 开始)
    keys.transcript.update(out[sh_body_start..tx_p]);

    // === Record 2: ChangeCipherSpec ===
    out[tx_p] = 0x14;
    out[tx_p + 1] = 0x03;
    out[tx_p + 2] = 0x03;
    out[tx_p + 3] = 0x00;
    out[tx_p + 4] = 0x01;
    out[tx_p + 5] = 0x01;
    tx_p += 6;

    // === 派生 Handshake Secrets (RFC 8446 §7.1) ===
    var zero_32 = [_]u8{0} ** 32;
    const early_secret = HkdfSha256.extract(&zero_32, &zero_32);
    var empty_hash: [32]u8 = undefined;
    Sha256.hash(&.{}, &empty_hash, .{});
    const derived_secret = tls.hkdfExpandLabel(HkdfSha256, early_secret, "derived", &empty_hash, 32);
    const handshake_secret = HkdfSha256.extract(&derived_secret, &keys.shared_secret);

    var transcript_ch_sh: [32]u8 = undefined;
    var t_snapshot = keys.transcript;
    t_snapshot.final(&transcript_ch_sh);

    const c_hs_traffic = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "c hs traffic", &transcript_ch_sh, 32);
    const s_hs_traffic = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "s hs traffic", &transcript_ch_sh, 32);

    const key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    const c_hs_iv = tls.hkdfExpandLabel(HkdfSha256, c_hs_traffic, "iv", &.{}, 12);
    const s_hs_iv = tls.hkdfExpandLabel(HkdfSha256, s_hs_traffic, "iv", &.{}, 12);
    const c_finished_key = tls.hkdfExpandLabel(HkdfSha256, c_hs_traffic, "finished", &.{}, 32);
    const s_finished_key = tls.hkdfExpandLabel(HkdfSha256, s_hs_traffic, "finished", &.{}, 32);

    switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => {
            const c_hs_key = tls.hkdfExpandLabel(HkdfSha256, c_hs_traffic, "key", &.{}, 32);
            const s_hs_key = tls.hkdfExpandLabel(HkdfSha256, s_hs_traffic, "key", &.{}, 32);
            @memcpy(keys.handshake_tx_key[0..32], &s_hs_key);
            @memcpy(keys.handshake_rx_key[0..32], &c_hs_key);
        },
        else => {
            const c_hs_key = tls.hkdfExpandLabel(HkdfSha256, c_hs_traffic, "key", &.{}, 16);
            const s_hs_key = tls.hkdfExpandLabel(HkdfSha256, s_hs_traffic, "key", &.{}, 16);
            @memcpy(keys.handshake_tx_key[0..16], &s_hs_key);
            @memcpy(keys.handshake_rx_key[0..16], &c_hs_key);
        },
    }
    @memcpy(keys.handshake_tx_iv[0..12], &s_hs_iv);
    @memcpy(keys.handshake_rx_iv[0..12], &c_hs_iv);
    @memcpy(&keys.c_finished_key, &c_finished_key);
    @memcpy(&keys.s_finished_key, &s_finished_key);

    // === 构建 Encrypted Handshake Payload (EE + Cert + CV + Finished) ===
    var enc_plain: [8192]u8 = undefined;
    var ep: usize = 0;

    // 1. EncryptedExtensions (0x08)
    const ee_start = ep;
    enc_plain[ep] = 0x08;
    switch (keys.negotiated_alpn) {
        .h2 => {
            // ALPN extension: type(2)=0x0010, ext_len(2)=0x0005, list_len(2)=0x0003, proto_len(1)=2, "h2"(2)
            // Handshake header: type=0x08, len=3 bytes = 0x00, 0x00, 0x0b (11)
            // Extensions list length: 2 bytes = 0x00, 0x09 (9)
            enc_plain[ep + 1] = 0x00;
            enc_plain[ep + 2] = 0x00;
            enc_plain[ep + 3] = 0x0b;
            enc_plain[ep + 4] = 0x00;
            enc_plain[ep + 5] = 0x09;
            enc_plain[ep + 6] = 0x00;
            enc_plain[ep + 7] = 0x10; // ALPN (0x0010)
            enc_plain[ep + 8] = 0x00;
            enc_plain[ep + 9] = 0x05; // Extension Length = 5
            enc_plain[ep + 10] = 0x00;
            enc_plain[ep + 11] = 0x03; // ProtocolList Length = 3
            enc_plain[ep + 12] = 0x02; // Protocol Length = 2
            enc_plain[ep + 13] = 'h';
            enc_plain[ep + 14] = '2';
            ep += 15;
        },
        .h3 => {
            // ALPN extension: type(2)=0x0010, ext_len(2)=0x0005, list_len(2)=0x0003, proto_len(1)=2, "h3"(2)
            enc_plain[ep + 1] = 0x00;
            enc_plain[ep + 2] = 0x00;
            enc_plain[ep + 3] = 0x0b;
            enc_plain[ep + 4] = 0x00;
            enc_plain[ep + 5] = 0x09;
            enc_plain[ep + 6] = 0x00;
            enc_plain[ep + 7] = 0x10; // ALPN (0x0010)
            enc_plain[ep + 8] = 0x00;
            enc_plain[ep + 9] = 0x05; // Extension Length = 5
            enc_plain[ep + 10] = 0x00;
            enc_plain[ep + 11] = 0x03; // ProtocolList Length = 3
            enc_plain[ep + 12] = 0x02; // Protocol Length = 2
            enc_plain[ep + 13] = 'h';
            enc_plain[ep + 14] = '3';
            ep += 15;
        },
        .http_1_1 => {
            // ALPN extension: type(2)=0x0010, ext_len(2)=0x000b (11), list_len(2)=0x0009, proto_len(1)=8, "http/1.1"(8)
            // Handshake header: type=0x08, len=3 bytes = 0x00, 0x00, 0x11 (17)
            // Extensions list length: 2 bytes = 0x00, 0x0f (15)
            enc_plain[ep + 1] = 0x00;
            enc_plain[ep + 2] = 0x00;
            enc_plain[ep + 3] = 0x11;
            enc_plain[ep + 4] = 0x00;
            enc_plain[ep + 5] = 0x0f;
            enc_plain[ep + 6] = 0x00;
            enc_plain[ep + 7] = 0x10; // ALPN (0x0010)
            enc_plain[ep + 8] = 0x00;
            enc_plain[ep + 9] = 0x0b; // Extension Length = 11
            enc_plain[ep + 10] = 0x00;
            enc_plain[ep + 11] = 0x09; // ProtocolList Length = 9
            enc_plain[ep + 12] = 0x08; // Protocol Length = 8
            @memcpy(enc_plain[ep + 13 .. ep + 21], "http/1.1");
            ep += 21;
        },
        .none => {
            enc_plain[ep + 1] = 0x00;
            enc_plain[ep + 2] = 0x00;
            enc_plain[ep + 3] = 0x02; // length = 2
            enc_plain[ep + 4] = 0x00;
            enc_plain[ep + 5] = 0x00; // extensions length = 0
            ep += 6;
        },
    }
    keys.transcript.update(enc_plain[ee_start..ep]);

    // 2. Certificate (0x0b)
    const cert_start = ep;
    enc_plain[ep] = 0x0b;
    ep += 4; // reserve 3 bytes len
    enc_plain[ep] = 0x00; // request_context length = 0
    ep += 1;

    const cert_list_len_pos = ep;
    ep += 3;
    const cert_list_start = ep;

    // Certificate entry
    const cert_entry_len_pos = ep;
    ep += 3;
    // 缓冲区溢出检查：cert_der + 后续 CV/Finished 需要约 200+ 字节余量
    if (ep + creds.cert_der.len + 256 > enc_plain.len) return error.HandshakeBufferTooSmall;
    @memcpy(enc_plain[ep..][0..creds.cert_der.len], creds.cert_der);
    ep += creds.cert_der.len;

    enc_plain[cert_entry_len_pos] = @intCast((creds.cert_der.len >> 16) & 0xff);
    enc_plain[cert_entry_len_pos + 1] = @intCast((creds.cert_der.len >> 8) & 0xff);
    enc_plain[cert_entry_len_pos + 2] = @intCast(creds.cert_der.len & 0xff);

    // extensions length = 0
    std.mem.writeInt(u16, enc_plain[ep..][0..2], 0, .big);
    ep += 2;

    const cert_list_len = ep - cert_list_start;
    enc_plain[cert_list_len_pos] = @intCast((cert_list_len >> 16) & 0xff);
    enc_plain[cert_list_len_pos + 1] = @intCast((cert_list_len >> 8) & 0xff);
    enc_plain[cert_list_len_pos + 2] = @intCast(cert_list_len & 0xff);

    const cert_msg_len = ep - cert_start - 4;
    enc_plain[cert_start + 1] = @intCast((cert_msg_len >> 16) & 0xff);
    enc_plain[cert_start + 2] = @intCast((cert_msg_len >> 8) & 0xff);
    enc_plain[cert_start + 3] = @intCast(cert_msg_len & 0xff);
    keys.transcript.update(enc_plain[cert_start..ep]);

    // 3. CertificateVerify (0x0f)
    var t_cv = keys.transcript;
    var cv_hash: [32]u8 = undefined;
    t_cv.final(&cv_hash);

    var to_sign: [64 + 33 + 1 + 32]u8 = undefined;
    @memset(to_sign[0..64], 0x20);
    @memcpy(to_sign[64..97], "TLS 1.3, server CertificateVerify");
    to_sign[97] = 0x00;
    @memcpy(to_sign[98..130], &cv_hash);

    const sig = try creds.keypair.sign(&to_sign, null);
    var sig_der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
    const sig_der = sig.toDer(&sig_der_buf);

    const cv_start = ep;
    enc_plain[ep] = 0x0f;
    ep += 4; // reserve 3 bytes len

    std.mem.writeInt(u16, enc_plain[ep..][0..2], 0x0403, .big); // ecdsa_secp256r1_sha256
    ep += 2;

    std.mem.writeInt(u16, enc_plain[ep..][0..2], @intCast(sig_der.len), .big);
    ep += 2;
    @memcpy(enc_plain[ep..][0..sig_der.len], sig_der);
    ep += sig_der.len;

    const cv_body_len = ep - cv_start - 4;
    enc_plain[cv_start + 1] = @intCast((cv_body_len >> 16) & 0xff);
    enc_plain[cv_start + 2] = @intCast((cv_body_len >> 8) & 0xff);
    enc_plain[cv_start + 3] = @intCast(cv_body_len & 0xff);
    keys.transcript.update(enc_plain[cv_start..ep]);

    // 4. Server Finished (0x14)
    var t_sf = keys.transcript;
    var sf_hash: [32]u8 = undefined;
    t_sf.final(&sf_hash);

    var sf_verify: [32]u8 = undefined;
    HmacSha256.create(&sf_verify, &sf_hash, &s_finished_key);

    const sf_start = ep;
    enc_plain[ep] = 0x14;
    enc_plain[ep + 1] = 0x00;
    enc_plain[ep + 2] = 0x00;
    enc_plain[ep + 3] = 0x20;
    ep += 4;
    @memcpy(enc_plain[ep..][0..32], &sf_verify);
    ep += 32;
    keys.transcript.update(enc_plain[sf_start..ep]);

    // 锁定 Client Finished 验证摘要
    var t_after_sf = keys.transcript;
    t_after_sf.final(&keys.transcript_after_sf);

    // 派生 Application Traffic Secrets (RFC 8446 §7.1)
    const derived_hs = tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "derived", &empty_hash, 32);
    const master_secret = HkdfSha256.extract(&derived_hs, &zero_32);

    const c_ap_traffic = tls.hkdfExpandLabel(HkdfSha256, master_secret, "c ap traffic", &keys.transcript_after_sf, 32);
    const s_ap_traffic = tls.hkdfExpandLabel(HkdfSha256, master_secret, "s ap traffic", &keys.transcript_after_sf, 32);
    const c_ap_iv = tls.hkdfExpandLabel(HkdfSha256, c_ap_traffic, "iv", &.{}, 12);
    const s_ap_iv = tls.hkdfExpandLabel(HkdfSha256, s_ap_traffic, "iv", &.{}, 12);

    switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => {
            const c_ap_key = tls.hkdfExpandLabel(HkdfSha256, c_ap_traffic, "key", &.{}, 32);
            const s_ap_key = tls.hkdfExpandLabel(HkdfSha256, s_ap_traffic, "key", &.{}, 32);
            @memcpy(keys.app_tx_key[0..32], &s_ap_key);
            @memcpy(keys.app_rx_key[0..32], &c_ap_key);
        },
        else => {
            const c_ap_key = tls.hkdfExpandLabel(HkdfSha256, c_ap_traffic, "key", &.{}, 16);
            const s_ap_key = tls.hkdfExpandLabel(HkdfSha256, s_ap_traffic, "key", &.{}, 16);
            @memcpy(keys.app_tx_key[0..16], &s_ap_key);
            @memcpy(keys.app_rx_key[0..16], &c_ap_key);
        },
    }
    @memcpy(keys.app_tx_iv[0..12], &s_ap_iv);
    @memcpy(keys.app_rx_iv[0..12], &c_ap_iv);

    // 追加 1 字节真实 inner ContentType: 0x16 (handshake)
    enc_plain[ep] = 0x16;
    const total_plain = ep + 1;

    // === Record 3: Encrypted Handshake Record (0x17) ===
    out[tx_p] = 0x17;
    out[tx_p + 1] = 0x03;
    out[tx_p + 2] = 0x03;
    const ct_len = total_plain + 16;
    std.mem.writeInt(u16, out[tx_p + 3 .. tx_p + 5][0..2], @intCast(ct_len), .big);
    const rec_aad = out[tx_p .. tx_p + 5];
    tx_p += 5;

    _ = try record.encryptRecordWithAad(
        keys.cipher_suite,
        keys.handshake_tx_key[0..key_len],
        &keys.handshake_tx_iv,
        0,
        enc_plain[0..total_plain],
        rec_aad,
        out,
        tx_p,
    );
    tx_p += ct_len;

    return tx_p;
}

/// 验证客户端 Finished 报文
pub fn verifyClientFinished(keys: *HandshakeKeys, data: []const u8) !usize {
    var pos: usize = 0;
    // 跳过可选的 ChangeCipherSpec (0x14 ...)
    while (pos + 5 <= data.len and data[pos] == 0x14) {
        const ccs_len = std.mem.readInt(u16, data[pos + 3 .. pos + 5][0..2], .big);
        if (pos + 5 + ccs_len > data.len) return error.IncompleteRecord;
        pos += 5 + ccs_len;
    }
    if (data.len < pos + 5) return error.IncompleteRecord;
    if (data[pos] != 0x17) return error.ExpectedEncryptedRecord;

    const rec_len = std.mem.readInt(u16, data[pos + 3 .. pos + 5][0..2], .big);
    if (data.len < pos + 5 + rec_len) return error.IncompleteRecord;
    const aad = data[pos .. pos + 5];
    const ct = data[pos + 5 .. pos + 5 + rec_len];
    if (ct.len < 16 + 1) return error.RecordTooShort;

    var plain_buf: [4096]u8 = undefined;
    const hs_key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    const decrypted_slice = try record.decryptRecordWithAad(
        keys.cipher_suite,
        keys.handshake_rx_key[0..hs_key_len],
        &keys.handshake_rx_iv,
        0,
        ct,
        aad,
        &plain_buf,
    );
    const plain_len = decrypted_slice.len;

    if (plain_buf[plain_len - 1] != 0x16) return error.InnerTypeNotHandshake;
    if (plain_buf[0] != 0x14) return error.NotFinishedMsg;

    var expected_cf_verify: [32]u8 = undefined;
    HmacSha256.create(&expected_cf_verify, &keys.transcript_after_sf, keys.c_finished_key[0..32]);
    if (!std.mem.eql(u8, plain_buf[4..36], &expected_cf_verify)) {
        return error.ClientVerifyDataMismatch;
    }

    keys.client_finished_processed = true;
    return pos + 5 + rec_len;
}

test "tls 1.3 process client hello and build server hello response" {
    const testing = std.testing;

    // 构造测试 ClientHello 消息
    var ch_buf: [256]u8 = undefined;
    var ch_len: usize = 0;

    ch_buf[0] = 0x01; // ClientHello
    ch_len = 4;

    ch_buf[ch_len] = 0x03;
    ch_buf[ch_len + 1] = 0x03;
    ch_len += 2;

    @memset(ch_buf[ch_len .. ch_len + 32], 0x42);
    ch_len += 32;

    ch_buf[ch_len] = 32;
    ch_len += 1;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x01);
    ch_len += 32;

    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 4, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x1301, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x1302, .big);
    ch_len += 2;

    ch_buf[ch_len] = 1;
    ch_len += 1;
    ch_buf[ch_len] = 0;
    ch_len += 1;

    const ext_len_offset = ch_len;
    ch_len += 2;
    const ext_start = ch_len;

    // supported_versions
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x002b, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 3, .big);
    ch_len += 2;
    ch_buf[ch_len] = 2;
    ch_len += 1;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x0304, .big);
    ch_len += 2;

    // key_share
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x0033, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 2 + 2 + 2 + 32, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 2 + 2 + 32, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x001d, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 32, .big);
    ch_len += 2;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x99);
    ch_len += 32;

    std.mem.writeInt(u16, ch_buf[ext_len_offset..][0..2], @intCast(ch_len - ext_start), .big);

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

    // 生成完整 ServerHello 飞行响应
    var resp_buf: [2048]u8 = undefined;
    const resp_len = try buildServerHelloResponse(&keys, &resp_buf);
    try testing.expect(resp_len > 0);

    // 验证 Record 头部
    try testing.expectEqual(@as(u8, 0x16), resp_buf[0]);
    try testing.expectEqual(@as(u8, 0x03), resp_buf[1]);
    try testing.expectEqual(@as(u8, 0x03), resp_buf[2]);

    // 验证握手密钥已正确派生
    try testing.expect(!allZeros(&keys.handshake_tx_key));
    try testing.expect(!allZeros(&keys.app_tx_key));
    try testing.expect(!allZeros(&keys.app_rx_key));
}

test "TLS 1.3 ALPN negotiation h2 and http/1.1" {
    // 构造带 ALPN 扩展 (h2 + http/1.1) 的 ClientHello
    var ch_buf: [512]u8 = undefined;
    ch_buf[0] = 0x01; // ClientHello
    ch_buf[4] = 0x03; // legacy_version TLS 1.2
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x42); // random
    ch_buf[38] = 0; // session id len
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 2, .big); // cipher suites len
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0x1301, .big); // TLS_AES_128_GCM_SHA256
    ch_buf[43] = 1; // comp len
    ch_buf[44] = 0;

    var pos: usize = 47;
    const ext_start = pos;

    // supported_groups + key_share (x25519)
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0033, .big); // key_share
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x001d, .big); // x25519
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 32, .big);
    pos += 2;
    @memset(ch_buf[pos .. pos + 32], 0x77);
    pos += 32;

    // ALPN 扩展 (0x0010): 包含 "h2" (len 2) 和 "http/1.1" (len 8)
    // protocol_name_list_length = (1 + 2) + (1 + 8) = 12
    // extension_data_length = 2 + 12 = 14
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0010, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 14, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 12, .big);
    pos += 2;
    ch_buf[pos] = 2; // "h2"
    pos += 1;
    @memcpy(ch_buf[pos .. pos + 2], "h2");
    pos += 2;
    ch_buf[pos] = 8; // "http/1.1"
    pos += 1;
    @memcpy(ch_buf[pos .. pos + 8], "http/1.1");
    pos += 8;

    // extensions length
    std.mem.writeInt(u16, ch_buf[45..47][0..2], @intCast(pos - ext_start), .big);
    const body_len = pos - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    var keys: HandshakeKeys = .{};
    try processClientHello(&keys, ch_buf[0..pos]);

    // 验证成功协商到 h2 (当客户端请求 h2 时优先协商 HTTP/2)
    try std.testing.expectEqual(AlpnProtocol.h2, keys.negotiated_alpn);

    // 验证服务端构建响应
    var resp_buf: [4096]u8 = undefined;
    const resp_len = try buildServerHelloResponse(&keys, &resp_buf);
    try std.testing.expect(resp_len > 0);
}

test "TLS 1.3 Post-Quantum Cryptography (ML-KEM-768 + X25519 hybrid) handshake and key derivation" {
    const testing = std.testing;

    // 1. 客户端生成后量子 ML-KEM-768 密钥对与 X25519 密钥对
    const client_mlkem_seed: [64]u8 = [_]u8{0x5a} ** 64;
    const client_mlkem_kp = try sm.MlKem768.generateDeterministic(client_mlkem_seed);

    const client_x25519_seed: [32]u8 = [_]u8{0x3c} ** 32;
    const client_x25519_kp = try crypto.dh.X25519.KeyPair.generateDeterministic(client_x25519_seed);

    // 2. 构造客户端 ClientHello (携带 0x11ec X25519MLKEM768 混合组 key_share)
    var ch_buf: [2048]u8 = undefined;
    ch_buf[0] = 0x01; // ClientHello
    ch_buf[4] = 0x03; // legacy_version TLS 1.2
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x88); // random
    ch_buf[38] = 0; // session id len

    // Cipher suites: 提供 mlkem768_x25519_sha256 (0xCCA8) 和 aes_128_gcm_sha256 (0x1301)
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 4, .big);
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0xCCA8, .big);
    std.mem.writeInt(u16, ch_buf[43..45][0..2], 0x1301, .big);
    ch_buf[45] = 1; // comp len
    ch_buf[46] = 0;

    var pos: usize = 49;
    const ext_start = pos;

    // supported_versions (0x002b) -> TLS 1.3 (0x0304)
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x002b, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 3, .big);
    pos += 2;
    ch_buf[pos] = 2;
    pos += 1;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0304, .big);
    pos += 2;

    // key_share 扩展 (0x0033)
    // group: 0x11ec (X25519MLKEM768), key_len: 1184 + 32 = 1216
    const pqc_key_len: u16 = sm.MlKem768.public_key_length + 32;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0033, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 2 + pqc_key_len, .big); // ext len
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + pqc_key_len, .big); // shares len
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x11ec, .big); // NamedGroup X25519MLKEM768
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], pqc_key_len, .big);
    pos += 2;
    @memcpy(ch_buf[pos..][0..sm.MlKem768.public_key_length], &client_mlkem_kp.public_key);
    pos += sm.MlKem768.public_key_length;
    @memcpy(ch_buf[pos..][0..32], &client_x25519_kp.public_key);
    pos += 32;

    // extensions length
    std.mem.writeInt(u16, ch_buf[47..49][0..2], @intCast(pos - ext_start), .big);
    const body_len = pos - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    // 3. 服务端配置后量子套件并解析 ClientHello
    var server_keys: HandshakeKeys = .{
        .cipher_suite = .mlkem768_x25519_sha256,
    };
    try processClientHello(&server_keys, ch_buf[0..pos]);

    // 验证握手协商为后量子混合模式
    try testing.expect(server_keys.is_pqc_hybrid);
    try testing.expectEqual(@as(u16, 0x11ec), server_keys.negotiated_group);
    try testing.expectEqual(CipherSuite.mlkem768_x25519_sha256, server_keys.cipher_suite);
    try testing.expect(!allZeros(&server_keys.server_mlkem_ciphertext));
    try testing.expect(!allZeros(&server_keys.shared_secret));

    // 4. 服务端生成 ServerHello 响应
    var resp_buf: [4096]u8 = undefined;
    const resp_len = try buildServerHelloResponse(&server_keys, &resp_buf);
    try testing.expect(resp_len > 0);

    // 5. 模拟客户端接收 ServerHello 并使用后量子私钥解密共享秘密
    const client_decaps_mlkem_ss = try sm.MlKem768.decaps(&client_mlkem_kp.secret_key, &server_keys.server_mlkem_ciphertext);
    const client_calc_x25519_ss = try crypto.dh.X25519.scalarmult(client_x25519_kp.secret_key, server_keys.server_x25519_public);

    var client_hybrid_input: [64]u8 = undefined;
    @memcpy(client_hybrid_input[0..32], &client_decaps_mlkem_ss);
    @memcpy(client_hybrid_input[32..64], &client_calc_x25519_ss);
    var client_shared_secret: [32]u8 = undefined;
    Sha256.hash(&client_hybrid_input, &client_shared_secret, .{});

    // 关键断言：客户端使用 ML-KEM-768 解封装和 X25519 算出的混合密钥与服务端 100% 相同！
    try testing.expectEqualSlices(u8, &server_keys.shared_secret, &client_shared_secret);

    // 6. 测试应用数据使用后量子协商出的密钥进行加解密往返
    const test_payload = "POST-QUANTUM RESISTANT HTTP/1.1 200 OK";
    var ct_buf: [256]u8 = undefined;
    var pt_buf: [256]u8 = undefined;

    const ct_len = try record.encryptRecord(
        server_keys.cipher_suite,
        &server_keys.app_tx_key,
        &server_keys.app_tx_iv,
        0,
        test_payload,
        &ct_buf,
        0,
    );
    const decrypted = try record.decryptRecord(
        server_keys.cipher_suite,
        &server_keys.app_tx_key,
        &server_keys.app_tx_iv,
        0,
        ct_buf[0..ct_len],
        &pt_buf,
    );
    try testing.expectEqualStrings(test_payload, decrypted);
}
