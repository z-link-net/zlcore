//! TLS 1.3 握手状态机（zlcore 核心加密模块）。
// 基于 Zig 标准库 crypto 原语实现 RFC 8446 服务端完整握手。
// 支持 ECDHE(X25519) + ECDSA(P-256) 完整状态机：
//   - TLS_AES_128_GCM_SHA256 / TLS_CHACHA20_POLY1305_SHA256 / 0xCCA8 -> HKDF-SHA256
//   - TLS_AES_256_GCM_SHA384 (0x1302) -> 全链路 HKDF/HMAC/Transcript 使用 SHA-384
// 并兼容国密 SM4-GCM 套件（KDF 暂沿用 SHA-256）与后量子 ML-KEM-768 扩展。

const std = @import("std");
const crypto = std.crypto;
const tls = std.crypto.tls;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HkdfSha384 = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.sha2.HmacSha384);
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = crypto.auth.hmac.sha2.HmacSha384;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const X25519 = crypto.dh.X25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;

const record = @import("tls_record.zig");
const tls_sni = @import("tls_sni.zig");
const tls_client_auth = @import("tls_client_auth.zig");
const sm = @import("sm_crypto.zig");
const tls_cert = @import("tls_cert.zig");
const secure_random = @import("../../utils/secure_random.zig");

pub const CipherSuite = record.CipherSuite;

/// 服务端加密握手飞行上限：ML-DSA-65 叶+CA 链 + OCSP staple 约 18 KiB。
pub const MAX_ENCRYPTED_FLIGHT: usize = 32768;
/// 单条 TLS 记录可承载的最大明文（RFC 8446 §5.2）。
pub const MAX_RECORD_PLAIN: usize = 16000;

pub const tls_crypto = @import("tls_crypto.zig");
pub const HashKind = tls_crypto.HashKind;
pub const hashKindFor = tls_crypto.hashKindFor;
pub const hashLenOf = tls_crypto.hashLenOf;
pub const hashLenFor = tls_crypto.hashLenFor;
pub const hashData = tls_crypto.hashData;
pub const hkdfExtract = tls_crypto.hkdfExtract;
pub const expandLabel = tls_crypto.expandLabel;
pub const hmacDigest = tls_crypto.hmacDigest;

/// 滚动 Transcript Hash（RFC 8446 §4.4.1）。
/// 哈希算法在密码套件协商完成后确定，之后所有握手消息用同一算法累加。
pub const TranscriptHash = union(enum) {
    sha256: Sha256,
    sha384: Sha384,

    pub fn initFor(suite: CipherSuite) TranscriptHash {
        return switch (hashKindFor(suite)) {
            .sha256 => .{ .sha256 = Sha256.init(.{}) },
            .sha384 => .{ .sha384 = Sha384.init(.{}) },
        };
    }

    pub fn kind(self: TranscriptHash) HashKind {
        return switch (self) {
            .sha256 => .sha256,
            .sha384 => .sha384,
        };
    }

    pub fn update(self: *TranscriptHash, data: []const u8) void {
        switch (self.*) {
            .sha256 => |*h| h.update(data),
            .sha384 => |*h| h.update(data),
        }
    }

    /// 非破坏性取摘要快照：克隆状态后 final，不推进滚动累加。
    pub fn final(self: TranscriptHash, out: []u8) void {
        std.debug.assert(out.len >= hashLenOf(@as(TranscriptHash, self).kind()));
        switch (self) {
            .sha256 => |h| {
                var hc = h;
                var d: [32]u8 = undefined;
                hc.final(&d);
                @memcpy(out[0..32], &d);
            },
            .sha384 => |h| {
                var hc = h;
                var d: [48]u8 = undefined;
                hc.final(&d);
                @memcpy(out[0..48], &d);
            },
        }
    }
};

/// 握手状态
pub const HandshakeState = enum {
    initial,
    client_hello_recv,
    wait_client_finished,
    established,
    closed,
};

/// TLS 1.3 内容类型。
pub const ContentType = enum(u8) {
    invalid = 0,
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
};

// 内置缺省自签名证书 (CN=127.0.0.1, ECDSA P-256)，供单测与缺省回退使用
// ============================================================================
// 证书/凭据域已拆分至 tls_cert.zig（P2-2）。以下别名保持既有引用路径兼容：
// 外部消费端（sw_engine / quic_tls_handshake / tests）继续经
// tls_handshake.CertificateCredentials 等名字访问。
// ============================================================================
pub const DEFAULT_CERT_PEM = tls_cert.DEFAULT_CERT_PEM;
pub const DEFAULT_KEY_PEM = tls_cert.DEFAULT_KEY_PEM;
pub const DEFAULT_KEY_SCALAR = tls_cert.DEFAULT_KEY_SCALAR;
pub const DEFAULT_CERT_DER = tls_cert.DEFAULT_CERT_DER;
pub const DEFAULT_CERT_EXPIRY_TS = tls_cert.DEFAULT_CERT_EXPIRY_TS;
pub const CertificateCredentials = tls_cert.CertificateCredentials;
pub const getDefaultCredentials = tls_cert.getDefaultCredentials;

/// ALPN 协商应用层协议 (RFC 7301)
pub const AlpnProtocol = enum {
    none,
    h2,
    h3,
    http_1_1,
    dot,
    doq,
};

/// 会话票据查询结果（RFC 8446 §4.6.1；由上层会话缓存填充）。
pub const PskOffer = struct {
    psk: [48]u8 = [_]u8{0} ** 48,
    psk_len: usize = 0,
    cipher_suite: CipherSuite = .aes_128_gcm_sha256,
    /// 票据允许的 0-RTT 早期数据上限（0 表示不支持 0-RTT）。
    max_early_data: u32 = 0,
    ticket_age_add: u32 = 0,
    issued_at_ms: u64 = 0,
    /// binder 校验通过后调用：票据消费回调；返回 false 表示重放/已消费，拒绝 PSK 回落完整握手。
    accept_ctx: ?*anyopaque = null,
    accept_fn: ?*const fn (ctx: ?*anyopaque, identity: []const u8) bool = null,
};

/// PSK 票据查询回调：返回 null 表示未知/过期票据，回落完整握手。
pub const PskLookupFn = *const fn (ctx: ?*anyopaque, identity: []const u8) ?PskOffer;

/// 握手密钥材料与状态
pub const HandshakeKeys = struct {
    cipher_suite: CipherSuite = .aes_128_gcm_sha256,
    negotiated_alpn: AlpnProtocol = .none,
    client_offers_h3: bool = false,
    client_offers_dot: bool = false,
    client_offers_doq: bool = false,
    /// mTLS：服务端要求客户端证书（发送 CertificateRequest）。
    client_auth_required: bool = false,

    /// ClientHello SNI（指向输入缓冲，仅在握手解析期间有效）；未提供时为 null。
    sni: ?[]const u8 = null,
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
    /// X25519MLKEM768 为 64B 拼接（mlkem_ss || x25519_ss），纯 X25519 为 32B。
    shared_secret: [64]u8 = [_]u8{0} ** 64,
    shared_secret_len: usize = 0,

    // 握手密钥（数组按最大哈希长度 48 分配；0x1302 用满 48B，其余套件用前 32B）
    handshake_tx_key: [48]u8 = [_]u8{0} ** 48,
    handshake_tx_iv: [12]u8 = [_]u8{0} ** 12,
    handshake_rx_key: [48]u8 = [_]u8{0} ** 48,
    handshake_rx_iv: [12]u8 = [_]u8{0} ** 12,

    // 应用 traffic secret 按服务端收发方向保存，仅使用套件 Hash.length 字节。
    app_rx_secret: [48]u8 = [_]u8{0} ** 48,
    app_tx_secret: [48]u8 = [_]u8{0} ** 48,

    // 应用密钥
    app_tx_key: [48]u8 = [_]u8{0} ** 48,
    app_tx_iv: [12]u8 = [_]u8{0} ** 12,
    app_rx_key: [48]u8 = [_]u8{0} ** 48,
    app_rx_iv: [12]u8 = [_]u8{0} ** 12,

    // Finished 校验（finished_key 与 transcript hash 长度 = 哈希长度）
    c_finished_key: [48]u8 = [_]u8{0} ** 48,
    s_finished_key: [48]u8 = [_]u8{0} ** 48,
    transcript_after_sf: [48]u8 = [_]u8{0} ** 48,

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

    // RFC 8446 §4.2.11 / §4.6.1：会话恢复（PSK）与 NewSessionTicket
    psk_resolver: ?PskLookupFn = null,
    psk_ctx: ?*anyopaque = null,
    psk_identity_buf: [128]u8 = [_]u8{0} ** 128,
    psk_identity_len: usize = 0,
    psk_binder_buf: [48]u8 = [_]u8{0} ** 48,
    psk_binder_len: usize = 0,
    psk_binder_start: usize = 0,
    psk_age: u32 = 0,
    psk_dhe_ke: bool = false,
    psk_early_data_requested: bool = false,
    psk_early_data_accepted: bool = false,
    early_data_max: u32 = 0,
    using_psk: bool = false,
    psk: [48]u8 = [_]u8{0} ** 48,
    psk_len: usize = 0,
    master_secret: [48]u8 = [_]u8{0} ** 48,
    master_secret_ready: bool = false,
    resumption_master_secret: [48]u8 = [_]u8{0} ** 48,
    resumption_ready: bool = false,

    // 0-RTT early data（client_early_traffic_secret 派生）
    early_data_secret: [48]u8 = [_]u8{0} ** 48,
    early_data_key: [48]u8 = [_]u8{0} ** 48,
    early_data_iv: [12]u8 = [_]u8{0} ** 12,
    early_data_key_ready: bool = false,

    // Transcript 滚动哈希上下文 (RFC 8446 §4.4.1)
    // 0x1302 为 SHA-384，其余套件为 SHA-256，用 union 承载避免两套状态机。
    transcript: TranscriptHash = .{ .sha256 = Sha256.init(.{}) },
};

/// 解析 ClientHello 并执行 ECDHE 密钥交换
pub fn processClientHello(keys: *HandshakeKeys, data: []const u8) !void {
    keys.client_offers_h3 = false;
    var ch_data = data;
    if (data.len >= 5 and data[0] == 0x16 and data[1] == 0x03) {
        const rec_len: usize = std.mem.readInt(u16, data[3..5][0..2], .big);
        if (rec_len <= data.len - 5) {
            ch_data = data[5 .. 5 + rec_len];
        }
    }

    if (ch_data.len < 4 + 2 + 32) return error.ClientHelloTooShort;
    if (ch_data[0] != 0x01) return error.NotClientHello;
    keys.sni = tls_sni.extractFromClientHello(ch_data);

    // transcript 的哈希算法由协商后的密码套件决定，故在套件协商完成后统一初始化。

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
    // RFC 8446 §9.1：无共同支持套件必须 fatal abort，禁止静默回退默认套件
    // （否则会以客户端未提供的套件继续握手，且 KDF 哈希选择失去依据）。
    keys.cipher_suite = matched_suite orelse return error.NoSupportedCipherSuite;
    // 套件确定后初始化 transcript（哈希算法随套件变化），并累加完整 ClientHello。
    keys.transcript = TranscriptHash.initFor(keys.cipher_suite);
    keys.transcript.update(ch_data);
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
            extractPskMeta(keys, extensions_data, pos);
            resolvePsk(keys, ch_data);
        }
    }

    if (allZeros(&keys.client_x25519_pubkey)) return error.InvalidClientPublicKey;
    if (keys.is_pqc_hybrid and allZeros(&keys.client_mlkem_pubkey)) return error.InvalidClientPublicKey;

    // 服务端 ECDHE 密钥对生成 (X25519)
    var server_seed: [32]u8 = undefined;
    try secure_random.getRandomBytes(&server_seed);
    const server_kp = try crypto.dh.X25519.KeyPair.generateDeterministic(server_seed);
    keys.server_x25519_secret = server_kp.secret_key;
    keys.server_x25519_public = server_kp.public_key;

    // 计算 shared_secret
    const x25519_ss = crypto.dh.X25519.scalarmult(server_kp.secret_key, keys.client_x25519_pubkey) catch return error.InvalidClientPublicKey;
    if (keys.is_pqc_hybrid) {
        var kem_seed: [32]u8 = undefined;
        try secure_random.getRandomBytes(&kem_seed);
        const kem_res = try sm.MlKem768.encapsDeterministic(&keys.client_mlkem_pubkey, kem_seed);
        keys.server_mlkem_ciphertext = kem_res.ciphertext;
        keys.mlkem_shared_secret = kem_res.shared_secret;

        // RFC 10024 §4.3：X25519MLKEM768 共享密钥 = mlkem_ss || x25519_ss（64B），
        // 直接作为 HKDF-Extract 的 IKM，不能再做 SHA-256，否则与 OpenSSL/Go 不互通。
        @memcpy(keys.shared_secret[0..32], &keys.mlkem_shared_secret);
        @memcpy(keys.shared_secret[32..64], &x25519_ss);
        keys.shared_secret_len = 64;
    } else {
        @memcpy(keys.shared_secret[0..32], &x25519_ss);
        keys.shared_secret_len = 32;
    }
    if (keys.shared_secret_len == 0) return error.InvalidClientPublicKey;
}

/// 提取 PSK 相关扩展：pre_shared_key(41)、psk_key_exchange_modes(45)、early_data(42)。
fn extractPskMeta(keys: *HandshakeKeys, extensions: []const u8, ext_abs_start: usize) void {
    keys.psk_identity_len = 0;
    keys.psk_binder_len = 0;
    keys.psk_dhe_ke = false;
    keys.psk_early_data_requested = false;
    var pos: usize = 0;
    while (pos + 4 <= extensions.len) {
        const ext_type = std.mem.readInt(u16, extensions[pos..][0..2], .big);
        const ext_len = std.mem.readInt(u16, extensions[pos + 2 ..][0..2], .big);
        const data_start = pos + 4;
        if (data_start + ext_len > extensions.len) break;
        const ext_data = extensions[data_start .. data_start + ext_len];
        switch (ext_type) {
            0x002d => { // psk_key_exchange_modes
                if (ext_data.len >= 1 and ext_data[0] >= 1 and 1 + ext_data[0] == ext_data.len) {
                    for (ext_data[1..]) |mode| {
                        if (mode == 1) keys.psk_dhe_ke = true; // psk_dhe_ke
                    }
                }
            },
            0x002a => { // early_data（ClientHello 为空扩展）
                if (ext_data.len == 0) keys.psk_early_data_requested = true;
            },
            0x0029 => { // pre_shared_key
                if (ext_data.len < 2) break;
                const ids_len = std.mem.readInt(u16, ext_data[0..2], .big);
                const binders_off = 2 + ids_len;
                if (binders_off + 2 > ext_data.len) break;
                if (ids_len >= 2) {
                    const id_len = std.mem.readInt(u16, ext_data[2..4], .big);
                    if (id_len > 0 and id_len <= 128 and 4 + id_len + 4 <= binders_off) {
                        @memcpy(keys.psk_identity_buf[0..id_len], ext_data[4 .. 4 + id_len]);
                        keys.psk_identity_len = id_len;
                        keys.psk_age = std.mem.readInt(u32, ext_data[4 + id_len ..][0..4], .big);
                    }
                }
                keys.psk_binder_start = ext_abs_start + data_start + binders_off;
                if (binders_off + 3 <= ext_data.len) {
                    const binder_len = ext_data[binders_off + 2];
                    if (binder_len > 0 and binder_len <= 48 and binders_off + 3 + binder_len <= ext_data.len) {
                        @memcpy(keys.psk_binder_buf[0..binder_len], ext_data[binders_off + 3 ..][0..binder_len]);
                        keys.psk_binder_len = binder_len;
                    }
                }
            },
            else => {},
        }
        pos = data_start + ext_len;
    }
}

/// 校验客户端 PSK 票据与 binder；失败静默回落完整握手。
fn resolvePsk(keys: *HandshakeKeys, ch_data: []const u8) void {
    keys.using_psk = false;
    if (keys.client_auth_required) return;
    if (keys.psk_identity_len == 0 or keys.psk_binder_len == 0 or !keys.psk_dhe_ke) return;
    const resolver = keys.psk_resolver orelse return;
    const offer = resolver(keys.psk_ctx, keys.psk_identity_buf[0..keys.psk_identity_len]) orelse return;
    if (offer.cipher_suite != keys.cipher_suite) return;
    const kind = hashKindFor(keys.cipher_suite);
    const hlen = hashLenOf(kind);
    if (offer.psk_len == 0 or offer.psk_len > 48) return;
    if (keys.psk_binder_len != hlen or keys.psk_binder_start > ch_data.len) return;
    var zeros: [48]u8 = [_]u8{0} ** 48;
    var empty_hash: [48]u8 = undefined;
    hashData(kind, &.{}, empty_hash[0..hlen]);
    var early_secret: [48]u8 = undefined;
    hkdfExtract(kind, zeros[0..hlen], offer.psk[0..offer.psk_len], early_secret[0..hlen]);
    var binder_key: [48]u8 = undefined;
    expandLabel(kind, early_secret[0..hlen], "res binder", empty_hash[0..hlen], binder_key[0..hlen]);
    var finished_key: [48]u8 = undefined;
    expandLabel(kind, binder_key[0..hlen], "finished", &.{}, finished_key[0..hlen]);
    var prefix_hash: [48]u8 = undefined;
    hashData(kind, ch_data[0..keys.psk_binder_start], prefix_hash[0..hlen]);
    var expected: [48]u8 = undefined;
    hmacDigest(kind, finished_key[0..hlen], prefix_hash[0..hlen], expected[0..hlen]);
    defer crypto.secureZero(u8, &expected);
    if (!constantTimeEql(keys.psk_binder_buf[0..hlen], expected[0..hlen])) return;
    // 单次票据消费：binder 校验通过后才核销，重放/并发第二连接回落完整握手。
    if (offer.accept_fn) |accept| {
        if (!accept(offer.accept_ctx, keys.psk_identity_buf[0..keys.psk_identity_len])) return;
    }
    keys.using_psk = true;
    keys.psk = offer.psk;
    keys.psk_len = offer.psk_len;
    keys.early_data_max = offer.max_early_data;
    keys.psk_early_data_accepted = offer.max_early_data > 0 and keys.psk_early_data_requested;
    // 只要使用 PSK 且客户端请求了 0-RTT，就派生 early traffic 密钥用于解密/丢弃早期记录。
    if (keys.psk_early_data_requested) {
        const key_len: usize = switch (keys.cipher_suite) {
            .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
            else => 16,
        };
        var ch_hash: [48]u8 = undefined;
        keys.transcript.final(ch_hash[0..hlen]);
        expandLabel(kind, early_secret[0..hlen], "c e traffic", ch_hash[0..hlen], keys.early_data_secret[0..hlen]);
        expandLabel(kind, keys.early_data_secret[0..hlen], "key", &.{}, keys.early_data_key[0..key_len]);
        @memset(keys.early_data_iv[0..], 0);
        expandLabel(kind, keys.early_data_secret[0..hlen], "iv", &.{}, &keys.early_data_iv);
        keys.early_data_key_ready = true;
    }
}

fn allZeros(data: []const u8) bool {
    for (data) |b| {
        if (b != 0) return false;
    }
    return true;
}

pub fn extractKeyShare(keys: *HandshakeKeys, extensions: []const u8) void {
    var saw_x25519 = false;
    var saw_hybrid = false;
    var hybrid_group: u16 = 0x11ec;
    var x25519_pub: [32]u8 = undefined;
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
                    saw_hybrid = true;
                    hybrid_group = group;
                    @memcpy(&keys.client_mlkem_pubkey, ext_data[ks_pos .. ks_pos + sm.MlKem768.public_key_length]);
                    @memcpy(&keys.client_x25519_pubkey, ext_data[ks_pos + sm.MlKem768.public_key_length .. ks_pos + sm.MlKem768.public_key_length + 32]);
                } else if (group == 0x001d and key_len == 32) { // x25519
                    saw_x25519 = true;
                    @memcpy(&x25519_pub, ext_data[ks_pos .. ks_pos + 32]);
                }
                ks_pos += key_len;
            }
        } else if (ext_type == 0x0010) { // ALPN (RFC 7301)
            keys.client_offers_h3 = false;
            if (ext_data.len >= 2) {
                const alpn_list_len = std.mem.readInt(u16, ext_data[0..2][0..2], .big);
                var a_pos: usize = 2;
                const limit = ext_data.len;
                var found_h2 = false;
                var found_h3 = false;
                var found_http11 = false;
                var found_dot = false;
                var found_doq = false;
                var malformed = false;
                while (alpn_list_len != 0 and 2 + alpn_list_len == limit and a_pos < limit) {
                    const proto_len = ext_data[a_pos];
                    a_pos += 1;
                    if (proto_len == 0 or a_pos + proto_len > limit) {
                        malformed = true;
                        break;
                    }
                    const proto = ext_data[a_pos .. a_pos + proto_len];
                    if (std.mem.eql(u8, proto, "h2")) {
                        found_h2 = true;
                    } else if (std.mem.eql(u8, proto, "h3")) {
                        found_h3 = true;
                    } else if (std.mem.eql(u8, proto, "http/1.1")) {
                        found_http11 = true;
                    } else if (std.mem.eql(u8, proto, "dot")) {
                        found_dot = true;
                    } else if (std.mem.eql(u8, proto, "doq")) {
                        found_doq = true;
                    }
                    a_pos += proto_len;
                }
                if (!malformed and a_pos == limit and alpn_list_len != 0 and 2 + alpn_list_len == limit) {
                    keys.client_offers_h3 = found_h3;
                    keys.client_offers_dot = found_dot;
                    keys.client_offers_doq = found_doq;
                } else {
                    keys.client_offers_dot = false;
                    keys.client_offers_doq = false;
                    found_h2 = false;
                    found_h3 = false;
                    found_http11 = false;
                    found_dot = false;
                    found_doq = false;
                }
                if (found_h2) {
                    keys.negotiated_alpn = .h2;
                } else if (found_h3) {
                    keys.negotiated_alpn = .h3;
                } else if (found_http11) {
                    keys.negotiated_alpn = .http_1_1;
                } else if (found_dot) {
                    keys.negotiated_alpn = .dot;
                } else if (found_doq) {
                    keys.negotiated_alpn = .doq;
                } else {
                    keys.negotiated_alpn = .none;
                }
            }
        } else if (ext_type == 0x0039 or ext_type == 0xffa5) { // quic_transport_parameters (RFC 9001 §8.2)
            keys.client_transport_params = ext_data;
        }
        pos += ext_len;
    }
    // 标准客户端同时提供混合组与 X25519；仅在显式选择 MLKEM 套件时走混合路径。
    if (saw_x25519 and keys.cipher_suite != .mlkem768_x25519_sha256) {
        @memcpy(&keys.client_x25519_pubkey, &x25519_pub);
        @memset(&keys.client_mlkem_pubkey, 0);
        keys.is_pqc_hybrid = false;
        keys.negotiated_group = 0x001d;
    } else if (saw_hybrid) {
        keys.is_pqc_hybrid = true;
        keys.negotiated_group = hybrid_group;
    }
}
/// 构建完整的 TLS 1.3 服务端握手响应飞行 (ServerHello + ChangeCipherSpec + Encrypted Handshake Flight)
/// 严格对齐 RFC 8446 规范：包含 EncryptedExtensions, Certificate, CertificateVerify, Finished
pub fn buildServerHelloResponse(keys: *HandshakeKeys, out: []u8) !usize {
    var creds = try getDefaultCredentials();
    defer creds.deinit();
    return buildServerHelloResponseWithCreds(keys, &creds, out);
}

// ============================================================================
// P1 拆分：以下 helper 全部由 buildServerHelloResponseWithCreds 机械搬移
// ============================================================================
// 拆分原则：按 RFC 8446 服务端飞行（ServerHello / Handshake Secrets / EE / Cert /
// CertificateVerify / Finished / Application Secrets）划分边界，代码段字节级不变，
// 仅函数化并参数化跨段引用的局部量；transcript.update 调用点与顺序保持原样。

/// Record 1: ServerHello 明文记录（含扩展与三级长度回填），并累积 Transcript。
fn writeServerHelloRecord(keys: *HandshakeKeys, out: []u8) !usize {
    if (out.len < 2048) return error.HandshakeBufferTooSmall;
    var tx_p: usize = 0;

    // ============================================================================
    // Record 1: ServerHello
    // ============================================================================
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

    // supported_versions（0x002b）-> TLS 1.3（0x0304）
    std.mem.writeInt(u16, out[tx_p..][0..2], 0x002b, .big);
    tx_p += 2;
    std.mem.writeInt(u16, out[tx_p..][0..2], 2, .big);
    tx_p += 2;
    std.mem.writeInt(u16, out[tx_p..][0..2], 0x0304, .big);
    tx_p += 2;

    // key_share（0x0033）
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

    // pre_shared_key（0x0029）：会话恢复选中 identity 0（ServerHello 最后一个扩展）
    if (keys.using_psk) {
        std.mem.writeInt(u16, out[tx_p..][0..2], 0x0029, .big);
        tx_p += 2;
        std.mem.writeInt(u16, out[tx_p..][0..2], 2, .big);
        tx_p += 2;
        std.mem.writeInt(u16, out[tx_p..][0..2], 0, .big);
        tx_p += 2;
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
    return tx_p;
}

/// 服务端飞行密码学上下文的跨段共享量（派生函数产出，后续消息构建消费）。
const ServerFlightCrypto = struct {
    kind: HashKind,
    hlen: usize,
    key_len: usize,
    handshake_secret: [48]u8,
    empty_hash: [48]u8,
    zeros: [48]u8,
    s_finished_key: [48]u8,
};

/// 派生 Handshake 流量密钥并写入 keys（RFC 8446 §7.1）。
fn deriveHandshakeCrypto(keys: *HandshakeKeys) ServerFlightCrypto {
    // ============================================================================
    // 派生 Handshake Secrets (RFC 8446 §7.1)
    // ============================================================================
    // 哈希算法由协商套件决定：0x1302(AES-256-GCM-SHA384) → SHA-384，其余 → SHA-256。
    // 所有秘密长度均取 Hash.length，禁止硬编码 32。
    const kind = hashKindFor(keys.cipher_suite);
    const hlen = hashLenOf(kind);

    var zeros: [48]u8 = [_]u8{0} ** 48;
    var empty_hash: [48]u8 = undefined;
    hashData(kind, &.{}, empty_hash[0..hlen]);

    var early_secret: [48]u8 = undefined;
    if (keys.using_psk) {
        // RFC 8446 §7.1：PSK 恢复路径 Early Secret = HKDF-Extract(0, PSK)
        hkdfExtract(kind, zeros[0..hlen], keys.psk[0..keys.psk_len], early_secret[0..hlen]);
    } else {
        hkdfExtract(kind, zeros[0..hlen], zeros[0..hlen], early_secret[0..hlen]);
    }
    var derived_secret: [48]u8 = undefined;
    expandLabel(kind, early_secret[0..hlen], "derived", empty_hash[0..hlen], derived_secret[0..hlen]);
    var handshake_secret: [48]u8 = undefined;
    hkdfExtract(kind, derived_secret[0..hlen], keys.shared_secret[0..keys.shared_secret_len], handshake_secret[0..hlen]);

    var transcript_ch_sh: [48]u8 = undefined;
    keys.transcript.final(transcript_ch_sh[0..hlen]);

    var c_hs_traffic: [48]u8 = undefined;
    var s_hs_traffic: [48]u8 = undefined;
    expandLabel(kind, handshake_secret[0..hlen], "c hs traffic", transcript_ch_sh[0..hlen], c_hs_traffic[0..hlen]);
    expandLabel(kind, handshake_secret[0..hlen], "s hs traffic", transcript_ch_sh[0..hlen], s_hs_traffic[0..hlen]);

    const key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    var c_hs_iv: [12]u8 = undefined;
    var s_hs_iv: [12]u8 = undefined;
    expandLabel(kind, c_hs_traffic[0..hlen], "iv", &.{}, &c_hs_iv);
    expandLabel(kind, s_hs_traffic[0..hlen], "iv", &.{}, &s_hs_iv);

    // Finished key 长度 == Hash.length（SHA-256=32 / SHA-384=48）
    var c_finished_key: [48]u8 = undefined;
    var s_finished_key: [48]u8 = undefined;
    expandLabel(kind, c_hs_traffic[0..hlen], "finished", &.{}, c_finished_key[0..hlen]);
    expandLabel(kind, s_hs_traffic[0..hlen], "finished", &.{}, s_finished_key[0..hlen]);

    var c_hs_key: [32]u8 = undefined;
    var s_hs_key: [32]u8 = undefined;
    expandLabel(kind, c_hs_traffic[0..hlen], "key", &.{}, c_hs_key[0..key_len]);
    expandLabel(kind, s_hs_traffic[0..hlen], "key", &.{}, s_hs_key[0..key_len]);

    @memset(keys.handshake_tx_key[0..], 0);
    @memset(keys.handshake_rx_key[0..], 0);
    @memcpy(keys.handshake_tx_key[0..key_len], s_hs_key[0..key_len]);
    @memcpy(keys.handshake_rx_key[0..key_len], c_hs_key[0..key_len]);
    @memcpy(&keys.handshake_tx_iv, &s_hs_iv);
    @memcpy(&keys.handshake_rx_iv, &c_hs_iv);
    @memset(keys.c_finished_key[0..], 0);
    @memset(keys.s_finished_key[0..], 0);
    @memcpy(keys.c_finished_key[0..hlen], c_finished_key[0..hlen]);
    @memcpy(keys.s_finished_key[0..hlen], s_finished_key[0..hlen]);
    return .{
        .kind = kind,
        .hlen = hlen,
        .key_len = key_len,
        .handshake_secret = handshake_secret,
        .empty_hash = empty_hash,
        .zeros = zeros,
        .s_finished_key = s_finished_key,
    };
}

/// 加密载荷消息 1: EncryptedExtensions（含 ALPN 协商结果），并累积 Transcript。
fn appendEncryptedExtensions(keys: *HandshakeKeys, enc_plain: []u8) usize {
    var ep: usize = 0;
    // 1. EncryptedExtensions（0x08）
    const ee_start = ep;
    enc_plain[ep] = 0x08;
    switch (keys.negotiated_alpn) {
        .h2 => {
            // ALPN 扩展：type(2)=0x0010, ext_len(2)=0x0005, list_len(2)=0x0003, proto_len(1)=2, "h2"(2)
            // 握手首部：type=0x08, len=3 字节 = 0x00, 0x00, 0x0b (11)
            // 扩展列表长度：2 字节 = 0x00, 0x09 (9)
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
            // ALPN 扩展：type(2)=0x0010, ext_len(2)=0x0005, list_len(2)=0x0003, proto_len(1)=2, "h3"(2)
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
            // ALPN 扩展：type(2)=0x0010, ext_len(2)=0x000b (11), list_len(2)=0x0009, proto_len(1)=8, "http/1.1"(8)
            // 握手首部：type=0x08, len=3 字节 = 0x00, 0x00, 0x11 (17)
            // 扩展列表长度：2 字节 = 0x00, 0x0f (15)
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
        .dot, .doq => {
            const proto: []const u8 = if (keys.negotiated_alpn == .dot) "dot" else "doq";
            enc_plain[ep + 1] = 0x00;
            enc_plain[ep + 2] = 0x00;
            enc_plain[ep + 3] = 0x0c; // EE body length = 12
            enc_plain[ep + 4] = 0x00;
            enc_plain[ep + 5] = 0x0a; // extensions length = 10
            enc_plain[ep + 6] = 0x00;
            enc_plain[ep + 7] = 0x10; // ALPN (0x0010)
            enc_plain[ep + 8] = 0x00;
            enc_plain[ep + 9] = 0x06; // Extension Length = 6
            enc_plain[ep + 10] = 0x00;
            enc_plain[ep + 11] = 0x04; // ProtocolList Length = 4
            enc_plain[ep + 12] = 0x03; // Protocol Length = 3
            @memcpy(enc_plain[ep + 13 .. ep + 16], proto);
            ep += 16;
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
    if (keys.psk_early_data_accepted and ep + 4 <= enc_plain.len) {
        const old_body: usize = (@as(usize, enc_plain[ee_start + 1]) << 16) |
            (@as(usize, enc_plain[ee_start + 2]) << 8) | enc_plain[ee_start + 3];
        const old_ext = std.mem.readInt(u16, enc_plain[ee_start + 4 .. ee_start + 6][0..2], .big);
        enc_plain[ep] = 0x00;
        enc_plain[ep + 1] = 0x2a;
        enc_plain[ep + 2] = 0x00;
        enc_plain[ep + 3] = 0x00;
        ep += 4;
        const new_body = old_body + 4;
        enc_plain[ee_start + 1] = @intCast((new_body >> 16) & 0xff);
        enc_plain[ee_start + 2] = @intCast((new_body >> 8) & 0xff);
        enc_plain[ee_start + 3] = @intCast(new_body & 0xff);
        std.mem.writeInt(u16, enc_plain[ee_start + 4 .. ee_start + 6][0..2], old_ext + 4, .big);
    }
    keys.transcript.update(enc_plain[ee_start..ep]);
    return ep;
}

/// 加密载荷消息 2: Certificate（单证书 entry），并累积 Transcript。
fn appendCertificateMessage(keys: *HandshakeKeys, creds: *const CertificateCredentials, entries: ?[]const u8, enc_plain: []u8, start_ep: usize) !usize {
    var ep = start_ep;
    // 2. Certificate（0x0b）
    const cert_start = ep;
    enc_plain[ep] = 0x0b;
    ep += 4; // reserve 3 bytes len
    enc_plain[ep] = 0x00; // request_context length = 0
    ep += 1;

    const cert_list_len_pos = ep;
    ep += 3;
    const cert_list_start = ep;

    var ext_buf: [8192]u8 = undefined;
    var ext_len: usize = 0;
    if (creds.ocsp_response) |der| {
        const value_len = 1 + 3 + der.len;
        if (value_len > 0xffff or 4 + value_len > ext_buf.len) return error.HandshakeBufferTooSmall;
        std.mem.writeInt(u16, ext_buf[0..2], 0x0005, .big);
        std.mem.writeInt(u16, ext_buf[2..4], @intCast(value_len), .big);
        ext_buf[4] = 1;
        ext_buf[5] = @intCast((der.len >> 16) & 0xff);
        ext_buf[6] = @intCast((der.len >> 8) & 0xff);
        ext_buf[7] = @intCast(der.len & 0xff);
        @memcpy(ext_buf[8..][0..der.len], der);
        ext_len = 4 + value_len;
    }

    if (entries) |chain| {
        if (ep + chain.len + 256 > enc_plain.len) return error.HandshakeBufferTooSmall;
        @memcpy(enc_plain[ep..][0..chain.len], chain);
        ep += chain.len;
    } else {
        // 证书条目
        const cert_entry_len_pos = ep;
        ep += 3;
        // 缓冲区溢出检查：cert_der + OCSP 扩展 + 后续 CV/Finished 需要约 200+ 字节余量
        if (ep + creds.cert_der.len + 2 + ext_len + 256 > enc_plain.len) return error.HandshakeBufferTooSmall;
        @memcpy(enc_plain[ep..][0..creds.cert_der.len], creds.cert_der);
        ep += creds.cert_der.len;

        enc_plain[cert_entry_len_pos] = @intCast((creds.cert_der.len >> 16) & 0xff);
        enc_plain[cert_entry_len_pos + 1] = @intCast((creds.cert_der.len >> 8) & 0xff);
        enc_plain[cert_entry_len_pos + 2] = @intCast(creds.cert_der.len & 0xff);

        std.mem.writeInt(u16, enc_plain[ep..][0..2], @intCast(ext_len), .big);
        ep += 2;
        if (ext_len > 0) {
            @memcpy(enc_plain[ep..][0..ext_len], ext_buf[0..ext_len]);
            ep += ext_len;
        }
    }

    const cert_list_len = ep - cert_list_start;
    enc_plain[cert_list_len_pos] = @intCast((cert_list_len >> 16) & 0xff);
    enc_plain[cert_list_len_pos + 1] = @intCast((cert_list_len >> 8) & 0xff);
    enc_plain[cert_list_len_pos + 2] = @intCast(cert_list_len & 0xff);

    const cert_msg_len = ep - cert_start - 4;
    enc_plain[cert_start + 1] = @intCast((cert_msg_len >> 16) & 0xff);
    enc_plain[cert_start + 2] = @intCast((cert_msg_len >> 8) & 0xff);
    enc_plain[cert_start + 3] = @intCast(cert_msg_len & 0xff);
    keys.transcript.update(enc_plain[cert_start..ep]);
    return ep;
}

/// 加密载荷消息 3: CertificateVerify（ECDSA-P256 over 握手摘要），并累积 Transcript。
fn appendCertificateVerify(keys: *HandshakeKeys, creds: *const CertificateCredentials, enc_plain: []u8, start_ep: usize, hlen: usize) !usize {
    var ep = start_ep;
    // 3. CertificateVerify (0x0f) — 签名输入含 64 空格 + 上下文串 + 0x00 + Transcript-Hash
    var cv_hash: [48]u8 = undefined;
    keys.transcript.final(cv_hash[0..hlen]);

    var to_sign: [64 + 33 + 1 + 48]u8 = undefined;
    @memset(to_sign[0..64], 0x20);
    @memcpy(to_sign[64..97], "TLS 1.3, server CertificateVerify");
    to_sign[97] = 0x00;
    @memcpy(to_sign[98..][0..hlen], cv_hash[0..hlen]);

    const signature = try creds.sign(to_sign[0 .. 98 + hlen]);
    if (ep + 4 + 2 + 2 + signature.len > enc_plain.len) return error.HandshakeBufferTooSmall;

    const cv_start = ep;
    enc_plain[ep] = 0x0f;
    ep += 4; // reserve 3 bytes len

    std.mem.writeInt(u16, enc_plain[ep..][0..2], signature.scheme, .big);
    ep += 2;

    std.mem.writeInt(u16, enc_plain[ep..][0..2], @intCast(signature.len), .big);
    ep += 2;
    @memcpy(enc_plain[ep..][0..signature.len], signature.slice());
    ep += signature.len;

    const cv_body_len = ep - cv_start - 4;
    enc_plain[cv_start + 1] = @intCast((cv_body_len >> 16) & 0xff);
    enc_plain[cv_start + 2] = @intCast((cv_body_len >> 8) & 0xff);
    enc_plain[cv_start + 3] = @intCast(cv_body_len & 0xff);
    keys.transcript.update(enc_plain[cv_start..ep]);
    return ep;
}

/// 加密载荷消息 4: server Finished，并锁定 client Finished 验证摘要。
fn appendServerFinished(keys: *HandshakeKeys, enc_plain: []u8, start_ep: usize, kind: HashKind, hlen: usize, s_finished_key: []const u8) usize {
    var ep = start_ep;
    // 4. Server Finished (0x14) — verify_data 长度与 HMAC 均取 Hash.length
    var sf_hash: [48]u8 = undefined;
    keys.transcript.final(sf_hash[0..hlen]);

    var sf_verify: [48]u8 = undefined;
    hmacDigest(kind, s_finished_key[0..hlen], sf_hash[0..hlen], sf_verify[0..hlen]);

    const sf_start = ep;
    enc_plain[ep] = 0x14;
    enc_plain[ep + 1] = 0x00;
    enc_plain[ep + 2] = 0x00;
    enc_plain[ep + 3] = @intCast(hlen);
    ep += 4;
    @memcpy(enc_plain[ep..][0..hlen], sf_verify[0..hlen]);
    ep += hlen;
    keys.transcript.update(enc_plain[sf_start..ep]);

    // 锁定 Client Finished 验证摘要（长度随协商哈希变化）
    @memset(keys.transcript_after_sf[0..], 0);
    keys.transcript.final(keys.transcript_after_sf[0..hlen]);
    return ep;
}

/// 基于 server Finished 后摘要派生 Application Traffic 密钥并写入 keys。
fn deriveApplicationCrypto(keys: *HandshakeKeys, flight: *const ServerFlightCrypto) void {
    const kind = flight.kind;
    const hlen = flight.hlen;
    const key_len = flight.key_len;
    var handshake_secret = flight.handshake_secret;
    var empty_hash = flight.empty_hash;
    var zeros = flight.zeros;
    // 派生 Application Traffic Secrets (RFC 8446 §7.1)
    var derived_hs: [48]u8 = undefined;
    expandLabel(kind, handshake_secret[0..hlen], "derived", empty_hash[0..hlen], derived_hs[0..hlen]);
    var master_secret: [48]u8 = undefined;
    hkdfExtract(kind, derived_hs[0..hlen], zeros[0..hlen], master_secret[0..hlen]);

    var c_ap_traffic: [48]u8 = [_]u8{0} ** 48;
    var s_ap_traffic: [48]u8 = [_]u8{0} ** 48;
    defer crypto.secureZero(u8, &c_ap_traffic);
    defer crypto.secureZero(u8, &s_ap_traffic);
    expandLabel(kind, master_secret[0..hlen], "c ap traffic", keys.transcript_after_sf[0..hlen], c_ap_traffic[0..hlen]);
    expandLabel(kind, master_secret[0..hlen], "s ap traffic", keys.transcript_after_sf[0..hlen], s_ap_traffic[0..hlen]);
    var c_ap_iv: [12]u8 = undefined;
    var s_ap_iv: [12]u8 = undefined;
    expandLabel(kind, c_ap_traffic[0..hlen], "iv", &.{}, &c_ap_iv);
    expandLabel(kind, s_ap_traffic[0..hlen], "iv", &.{}, &s_ap_iv);

    var c_ap_key: [32]u8 = undefined;
    var s_ap_key: [32]u8 = undefined;
    expandLabel(kind, c_ap_traffic[0..hlen], "key", &.{}, c_ap_key[0..key_len]);
    expandLabel(kind, s_ap_traffic[0..hlen], "key", &.{}, s_ap_key[0..key_len]);

    @memset(keys.app_tx_key[0..], 0);
    @memset(keys.app_rx_key[0..], 0);
    @memcpy(keys.app_tx_key[0..key_len], s_ap_key[0..key_len]);
    @memcpy(keys.app_rx_key[0..key_len], c_ap_key[0..key_len]);
    @memcpy(&keys.app_tx_iv, &s_ap_iv);
    @memcpy(&keys.app_rx_iv, &c_ap_iv);
    keys.app_rx_secret = c_ap_traffic;
    keys.app_tx_secret = s_ap_traffic;
    @memset(keys.master_secret[0..], 0);
    @memcpy(keys.master_secret[0..hlen], master_secret[0..hlen]);
    keys.master_secret_ready = true;
    crypto.secureZero(u8, &master_secret);
}

fn updateApplicationTraffic(suite: CipherSuite, secret: *[48]u8, key: *[48]u8, iv: *[12]u8) void {
    const kind = hashKindFor(suite);
    const hlen = hashLenOf(kind);
    const key_len: usize = switch (suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    var next_secret: [48]u8 = [_]u8{0} ** 48;
    defer crypto.secureZero(u8, &next_secret);
    // RFC 8446 §7.2：只 Expand，不重新 Extract，也不涉及 transcript。
    expandLabel(kind, secret[0..hlen], "traffic upd", &.{}, next_secret[0..hlen]);
    crypto.secureZero(u8, secret);
    secret.* = next_secret;
    crypto.secureZero(u8, key);
    expandLabel(kind, secret[0..hlen], "key", &.{}, key[0..key_len]);
    expandLabel(kind, secret[0..hlen], "iv", &.{}, iv);
}

/// 消费完整 KeyUpdate 所在旧 epoch record 后更新服务端 RX，重置序列号。
pub fn updateApplicationRx(keys: *HandshakeKeys) void {
    updateApplicationTraffic(keys.cipher_suite, &keys.app_rx_secret, &keys.app_rx_key, &keys.app_rx_iv);
    keys.rx_seq = 0;
}

/// 用旧 TX 完整发送 KeyUpdate 后更新服务端 TX，重置序列号。
pub fn updateApplicationTx(keys: *HandshakeKeys) void {
    updateApplicationTraffic(keys.cipher_suite, &keys.app_tx_secret, &keys.app_tx_key, &keys.app_tx_iv);
    keys.tx_seq = 0;
}

/// 使用调用方提供的证书/私钥构建服务端握手飞行。
/// 供 sw_engine 等上层注入 TlsConfig.cert_file/key_file 加载的凭据，
/// 避免"配置了证书却始终使用内置自签名证书"的行为偏差。
/// P1 重构：原 374 行巨型函数按 RFC 8446 消息边界拆分为上方 helper，
/// 输出字节流与 transcript 累积顺序与原实现完全一致。
pub fn buildServerHelloResponseWithCreds(keys: *HandshakeKeys, creds: *const CertificateCredentials, out: []u8) !usize {
    return buildServerHelloResponseWithChain(keys, creds, null, out);
}

pub fn buildServerHelloResponseWithChain(keys: *HandshakeKeys, creds: *const CertificateCredentials, entries: ?[]const u8, out: []u8) !usize {
    var tx_p: usize = try writeServerHelloRecord(keys, out);

    // ============================================================================
    // Record 2: ChangeCipherSpec
    // ============================================================================
    out[tx_p] = 0x14;
    out[tx_p + 1] = 0x03;
    out[tx_p + 2] = 0x03;
    out[tx_p + 3] = 0x00;
    out[tx_p + 4] = 0x01;
    out[tx_p + 5] = 0x01;
    tx_p += 6;

    const flight = deriveHandshakeCrypto(keys);

    // ============================================================================
    // 构建 Encrypted Handshake Payload (EE + Cert + CV + Finished)
    // ============================================================================
    var enc_plain: [MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    var ep: usize = appendEncryptedExtensions(keys, &enc_plain);
    if (!keys.using_psk) {
        if (keys.client_auth_required) ep = try tls_client_auth.appendCertificateRequest(keys, &enc_plain, ep);
        ep = try appendCertificateMessage(keys, creds, entries, &enc_plain, ep);
        ep = try appendCertificateVerify(keys, creds, &enc_plain, ep, flight.hlen);
    }
    if (ep + 4 + flight.hlen + 1 > enc_plain.len) return error.HandshakeBufferTooSmall;
    ep = appendServerFinished(keys, &enc_plain, ep, flight.kind, flight.hlen, flight.s_finished_key[0..flight.hlen]);

    deriveApplicationCrypto(keys, &flight);

    const key_len = flight.key_len;

    // ============================================================================
    // Record 3+: Encrypted Handshake Records (0x17)
    // ============================================================================
    // 大证书链 + OCSP staple 可能超过单条 TLS record 的 16 KiB 限制，按 16000B 分片；
    // 每片追加 inner ContentType 0x16，接收端按顺序拼接握手消息。
    var offset: usize = 0;
    var seq: u64 = 0;
    while (offset < ep) : (seq += 1) {
        const chunk_len = @min(ep - offset, MAX_RECORD_PLAIN);
        const total_plain = chunk_len + 1;
        if (out.len < tx_p + 5 + total_plain + 16) return error.HandshakeBufferTooSmall;
        out[tx_p] = 0x17;
        out[tx_p + 1] = 0x03;
        out[tx_p + 2] = 0x03;
        const ct_len = total_plain + 16;
        std.mem.writeInt(u16, out[tx_p + 3 .. tx_p + 5][0..2], @intCast(ct_len), .big);
        const rec_aad = out[tx_p .. tx_p + 5];
        tx_p += 5;

        var plain_buf: [MAX_RECORD_PLAIN + 1]u8 = undefined;
        @memcpy(plain_buf[0..chunk_len], enc_plain[offset..][0..chunk_len]);
        plain_buf[chunk_len] = 0x16;
        _ = try record.encryptRecordWithAad(
            keys.cipher_suite,
            keys.handshake_tx_key[0..key_len],
            &keys.handshake_tx_iv,
            seq,
            plain_buf[0..total_plain],
            rec_aad,
            out,
            tx_p,
        );
        tx_p += ct_len;
        offset += chunk_len;
    }

    return tx_p;
}

/// 验证客户端 Finished 报文（支持 0-RTT 的 EndOfEarlyData 前缀消息）
pub fn verifyClientFinished(keys: *HandshakeKeys, data: []const u8) !usize {
    const kind = hashKindFor(keys.cipher_suite);
    const hlen = hashLenOf(kind);
    const hs_key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    var pos: usize = 0;
    var rec_seq: u64 = 0;
    var plain_buf: [4096]u8 = undefined;
    var transcript = keys.transcript;
    while (true) {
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

        const decrypted_slice = try record.decryptRecordWithAad(
            keys.cipher_suite,
            keys.handshake_rx_key[0..hs_key_len],
            &keys.handshake_rx_iv,
            rec_seq,
            ct,
            aad,
            &plain_buf,
        );
        rec_seq += 1;
        const plain_len = decrypted_slice.len;
        if (plain_buf[plain_len - 1] != 0x16) return error.InnerTypeNotHandshake;

        // 单条 record 内可连续承载 EndOfEarlyData + Finished，逐消息解析。
        const msg_end = plain_len - 1;
        var mp: usize = 0;
        var saw_finished = false;
        while (mp + 4 <= msg_end) {
            const msg_type = plain_buf[mp];
            const body_len: usize = (@as(usize, plain_buf[mp + 1]) << 16) |
                (@as(usize, plain_buf[mp + 2]) << 8) | plain_buf[mp + 3];
            if (mp + 4 + body_len > msg_end) return error.RecordTooShort;
            if (msg_type == 0x05) { // EndOfEarlyData
                if (!keys.psk_early_data_accepted or body_len != 0) return error.NotFinishedMsg;
                transcript.update(plain_buf[mp .. mp + 4]);
                mp += 4;
                continue;
            }
            if (msg_type != 0x14) return error.NotFinishedMsg;
            if (body_len != hlen) return error.FinishedLengthMismatch;
            var expected_cf_verify: [48]u8 = undefined;
            var th: [48]u8 = undefined;
            transcript.final(th[0..hlen]);
            hmacDigest(kind, keys.c_finished_key[0..hlen], th[0..hlen], expected_cf_verify[0..hlen]);
            // P3-16: 常量时间比较，避免逐字节短路泄漏。
            if (!constantTimeEql(plain_buf[mp + 4 .. mp + 4 + hlen], expected_cf_verify[0..hlen])) {
                return error.ClientVerifyDataMismatch;
            }
            transcript.update(plain_buf[mp .. mp + 4 + hlen]);
            mp += 4 + hlen;
            if (mp != msg_end) return error.NotFinishedMsg;
            saw_finished = true;
            break;
        }
        if (saw_finished) {
            keys.transcript = transcript;
            keys.client_finished_processed = true;
            // NewSessionTicket 的 resumption_master_secret 需要包含 Client Finished 的 transcript。
            if (keys.master_secret_ready) {
                var th: [48]u8 = undefined;
                keys.transcript.final(th[0..hlen]);
                expandLabel(kind, keys.master_secret[0..hlen], "res master", th[0..hlen], keys.resumption_master_secret[0..hlen]);
                keys.resumption_ready = true;
            }
            return pos + 5 + rec_len;
        }
        pos += 5 + rec_len;
    }
}

/// 由 resumption_master_secret + ticket_nonce 派生 PSK（RFC 8446 §4.6.1）。
pub fn deriveResumptionPsk(keys: *const HandshakeKeys, nonce: []const u8, out: *[48]u8) usize {
    const kind = hashKindFor(keys.cipher_suite);
    const hlen = hashLenOf(kind);
    expandLabel(kind, keys.resumption_master_secret[0..hlen], "resumption", nonce, out[0..hlen]);
    return hlen;
}

/// 构造加密的 NewSessionTicket 后握手记录（应用流量密钥，inner content type=0x16）。
/// 调用方负责在发送成功后推进 keys.tx_seq。
pub fn buildNewSessionTicketRecord(
    keys: *const HandshakeKeys,
    ticket: []const u8,
    nonce: []const u8,
    lifetime_secs: u32,
    age_add: u32,
    max_early_data: u32,
    seq: u64,
    out: []u8,
) !usize {
    if (ticket.len == 0 or ticket.len > 0xffff or nonce.len > 255) return error.InvalidTicketParams;
    var msg: [512]u8 = undefined;
    var mp: usize = 0;
    msg[mp] = 0x04; // NewSessionTicket
    mp += 4; // reserve handshake length
    const body_start = mp;
    std.mem.writeInt(u32, msg[mp..][0..4], lifetime_secs, .big);
    mp += 4;
    std.mem.writeInt(u32, msg[mp..][0..4], age_add, .big);
    mp += 4;
    msg[mp] = @intCast(nonce.len);
    mp += 1;
    @memcpy(msg[mp..][0..nonce.len], nonce);
    mp += nonce.len;
    std.mem.writeInt(u16, msg[mp..][0..2], @intCast(ticket.len), .big);
    mp += 2;
    @memcpy(msg[mp..][0..ticket.len], ticket);
    mp += ticket.len;
    const ext_len: u16 = if (max_early_data > 0) 8 else 0;
    std.mem.writeInt(u16, msg[mp..][0..2], ext_len, .big);
    mp += 2;
    if (max_early_data > 0) {
        std.mem.writeInt(u16, msg[mp..][0..2], 0x002a, .big);
        mp += 2;
        std.mem.writeInt(u16, msg[mp..][0..2], 4, .big);
        mp += 2;
        std.mem.writeInt(u32, msg[mp..][0..4], max_early_data, .big);
        mp += 4;
    }
    const body_len = mp - body_start;
    msg[1] = @intCast((body_len >> 16) & 0xff);
    msg[2] = @intCast((body_len >> 8) & 0xff);
    msg[3] = @intCast(body_len & 0xff);
    if (out.len < 5 + mp + 1 + 16) return error.BufferTooSmall;
    const ct_len = mp + 1 + 16;
    out[0] = 0x17;
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5][0..2], @intCast(ct_len), .big);
    var inner: [513]u8 = undefined;
    @memcpy(inner[0..mp], msg[0..mp]);
    inner[mp] = 0x16;
    _ = try record.encryptRecordWithAad(
        keys.cipher_suite,
        keys.app_tx_key[0..],
        &keys.app_tx_iv,
        seq,
        inner[0 .. mp + 1],
        out[0..5],
        out,
        5,
    );
    return 5 + ct_len;
}

/// 常量时间比较：长度不等直接返回 false，否则累积全部字节差异后一次性判定。
/// 不用 std.mem.eql 是为了避免首字节失配即短路的时序泄漏。
fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

test "tls_handshake: constantTimeEql matches semantics of mem.eql" {
    try std.testing.expect(constantTimeEql("abcd", "abcd"));
    try std.testing.expect(!constantTimeEql("abcd", "abce"));
    try std.testing.expect(!constantTimeEql("abcd", "abc"));
    try std.testing.expect(constantTimeEql("", ""));
}

test "tls_handshake: tls 1.3 process client hello and build server hello response" {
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

test "tls_handshake: reject missing and all-zero key_share" {
    const testing = std.testing;
    var ch = [_]u8{0} ** 128;
    var pos: usize = 0;
    ch[pos] = 0x01;
    pos += 4;
    ch[pos] = 0x03;
    ch[pos + 1] = 0x03;
    pos += 2;
    @memset(ch[pos .. pos + 32], 0x42);
    pos += 32;
    ch[pos] = 0;
    pos += 1;
    std.mem.writeInt(u16, ch[pos..][0..2], 2, .big);
    pos += 2;
    std.mem.writeInt(u16, ch[pos..][0..2], 0x1301, .big);
    pos += 2;
    ch[pos] = 1;
    pos += 1;
    ch[pos] = 0;
    pos += 1;
    const ext_len_pos = pos;
    std.mem.writeInt(u16, ch[pos..][0..2], 0, .big);
    pos += 2;
    var body_len = pos - 4;
    ch[1] = @intCast((body_len >> 16) & 0xFF);
    ch[2] = @intCast((body_len >> 8) & 0xFF);
    ch[3] = @intCast(body_len & 0xFF);

    var keys: HandshakeKeys = .{};
    try testing.expectError(error.InvalidClientPublicKey, processClientHello(&keys, ch[0..pos]));

    pos = ext_len_pos;
    std.mem.writeInt(u16, ch[pos..][0..2], 4 + 2 + 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch[pos..][0..2], 0x0033, .big);
    pos += 2;
    std.mem.writeInt(u16, ch[pos..][0..2], 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch[pos..][0..2], 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch[pos..][0..2], 0x001d, .big);
    pos += 2;
    std.mem.writeInt(u16, ch[pos..][0..2], 32, .big);
    pos += 2;
    pos += 32;
    body_len = pos - 4;
    ch[1] = @intCast((body_len >> 16) & 0xFF);
    ch[2] = @intCast((body_len >> 8) & 0xFF);
    ch[3] = @intCast(body_len & 0xFF);
    var keys2: HandshakeKeys = .{};
    try testing.expectError(error.InvalidClientPublicKey, processClientHello(&keys2, ch[0..pos]));
}

test "tls_handshake: TLS 1.3 ALPN negotiation h2 and http/1.1" { // 构造带 ALPN 扩展 (h2 + http/1.1) 的 ClientHello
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

    // supported_groups + key_share（x25519）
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

    // 扩展长度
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

test "tls_handshake: TLS 1.3 Post-Quantum Cryptography (ML-KEM-768 + X25519 hybrid) handshake and key derivation" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !@import("build_options").enable_tls_test_stub) return error.SkipZigTest;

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

    // supported_versions（0x002b）-> TLS 1.3（0x0304）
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

    // 扩展长度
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

    var client_shared_secret: [64]u8 = undefined;
    @memcpy(client_shared_secret[0..32], &client_decaps_mlkem_ss);
    @memcpy(client_shared_secret[32..64], &client_calc_x25519_ss);

    // 关键断言：客户端 ML-KEM 解封装 + X25519 的 64B 拼接与服务端完全一致（RFC 10024）。
    try testing.expectEqualSlices(u8, server_keys.shared_secret[0..server_keys.shared_secret_len], &client_shared_secret);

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

test "tls_handshake: TLS 1.3 0x1302 (AES-256-GCM-SHA384) derives SHA-384 material and 48-byte Finished" {
    const testing = std.testing;

    // ClientHello: 唯一套件 0x1302 + X25519 key_share
    var ch_buf: [512]u8 = undefined;
    ch_buf[0] = 0x01;
    ch_buf[4] = 0x03;
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x42);
    ch_buf[38] = 0;
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 2, .big);
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0x1302, .big);
    ch_buf[43] = 1;
    ch_buf[44] = 0;

    var pos: usize = 47;
    const ext_start = pos;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0033, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x001d, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 32, .big);
    pos += 2;
    @memset(ch_buf[pos .. pos + 32], 0x77);
    pos += 32;
    std.mem.writeInt(u16, ch_buf[45..47][0..2], @intCast(pos - ext_start), .big);
    const body_len = pos - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    var keys: HandshakeKeys = .{};
    try processClientHello(&keys, ch_buf[0..pos]);
    try testing.expectEqual(CipherSuite.aes_256_gcm_sha384, keys.cipher_suite);
    try testing.expectEqual(@as(usize, 48), hashLenFor(keys.cipher_suite));
    try testing.expectEqual(HashKind.sha384, keys.transcript.kind());

    var resp_buf: [4096]u8 = undefined;
    const resp_len = try buildServerHelloResponse(&keys, &resp_buf);
    try testing.expect(resp_len > 0);

    // 流量密钥 = AES-256 的 32B；Finished key 与 Transcript-Hash 长度 == Hash.length = 48，
    // 故 32..48 区间必须被 SHA-384 输出填充（SHA-256 路径该区间恒为 0）。
    try testing.expect(!allZeros(keys.handshake_tx_key[0..32]));
    try testing.expect(allZeros(keys.handshake_tx_key[32..48]));
    try testing.expect(!allZeros(keys.app_tx_key[0..32]));
    try testing.expect(!allZeros(keys.app_rx_key[0..32]));
    try testing.expect(!allZeros(keys.c_finished_key[32..48]));
    try testing.expect(!allZeros(keys.s_finished_key[32..48]));
    try testing.expect(!allZeros(keys.transcript_after_sf[32..48]));

    // 解密服务端加密飞行，确认 Finished verify_data 长度为 48（而非 32）
    const sh_len = std.mem.readInt(u16, resp_buf[3..5], .big);
    var cursor: usize = 5 + sh_len;
    try testing.expectEqual(@as(u8, 0x14), resp_buf[cursor]); // ChangeCipherSpec
    cursor += 6;
    try testing.expectEqual(@as(u8, 0x17), resp_buf[cursor]);
    const ct_len = std.mem.readInt(u16, resp_buf[cursor + 3 ..][0..2], .big);
    var plain: [4096]u8 = undefined;
    const dec = try record.decryptRecordWithAad(
        keys.cipher_suite,
        keys.handshake_tx_key[0..32],
        &keys.handshake_tx_iv,
        0,
        resp_buf[cursor + 5 .. cursor + 5 + ct_len],
        resp_buf[cursor .. cursor + 5],
        &plain,
    );
    try testing.expectEqual(@as(u8, 0x16), dec[dec.len - 1]); // inner ContentType
    const inner = dec[0 .. dec.len - 1];
    const fin_off = inner.len - (4 + 48);
    try testing.expectEqual(@as(u8, 0x14), inner[fin_off]);
    const fin_len = (@as(usize, inner[fin_off + 1]) << 16) | (@as(usize, inner[fin_off + 2]) << 8) | @as(usize, inner[fin_off + 3]);
    try testing.expectEqual(@as(usize, 48), fin_len);
}

test "tls_handshake: TLS 1.3 client hello without any supported cipher suite fails closed" {
    const testing = std.testing;

    var ch_buf: [128]u8 = undefined;
    ch_buf[0] = 0x01;
    ch_buf[4] = 0x03;
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x11);
    ch_buf[38] = 0;
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 2, .big);
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0x1305, .big); // 未支持的套件
    ch_buf[43] = 1;
    ch_buf[44] = 0;
    std.mem.writeInt(u16, ch_buf[45..47][0..2], 0, .big); // 无扩展
    const body_len = 49 - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    var keys: HandshakeKeys = .{};
    try testing.expectError(error.NoSupportedCipherSuite, processClientHello(&keys, ch_buf[0..49]));
}
