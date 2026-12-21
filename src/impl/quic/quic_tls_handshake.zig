//! QUIC TLS 1.3 握手实现，实现 zlquic 的 TlsHandshakeProvider 接口。
// QUIC TLS 1.3 握手实现 — 实现 zlquic 的 TlsHandshakeProvider 接口
//
// 职责边界：
//   - 本文件属于 zlcore，是 QUIC 握手的**唯一实现位置**
//   - 复用 tls_handshake.zig 的 ClientHello 解析与 ECDHE 原语
//   - 产出 QUIC 规范的原始握手消息（无 TLS 记录层、无 ChangeCipherSpec）
//   - 密钥标签使用 QUIC 规范（"quic key"/"quic iv"/"quic hp"）
//
// 依赖方向：
//   zlcore ──引用──▶ zlquic（定义 TlsHandshakeProvider 接口）
//   zlcore 实现该接口，在初始化 zlquic 引擎时注入

const std = @import("std");
const crypto = std.crypto;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;

const tls_handshake = @import("../tls/tls_handshake.zig");
const tls_client_auth = @import("../tls/tls_client_auth.zig");
const sm = @import("../tls/sm_crypto.zig");
const secure_random = @import("../../utils/secure_random.zig");

// 导入 zlquic 的 TlsHandshakeProvider 接口定义
const zlquic = @import("zlquic");
const tp = zlquic.tls_provider;
const peer_verify = zlquic.client_peer_verify;
const Mutex = @import("../../utils/mutex.zig").Mutex;

/// QUIC 服务端会话票据缓存（stateful PSK 恢复 + 0-RTT early data）。
/// 每个 Worker 一份，由上层 SwappableProvider 共享给默认/站点 provider。
pub const SessionCache = struct {
    allocator: std.mem.Allocator,
    lock: Mutex = .{},
    sessions: [session_cache_capacity]SessionEntry = [_]SessionEntry{.{}} ** session_cache_capacity,
    cursor: usize = 0,
    /// 0-RTT early data 开关（关闭时票据仍可 1-RTT PSK 恢复，但票据不开放 early_data）。
    early_data_enabled: bool = false,
    max_early_data: u32 = 0,

    pub const session_cache_capacity: usize = 256;
    pub const session_ticket_lifetime_secs: u32 = 24 * 60 * 60;
    /// RFC 9001 §4.6.1：QUIC 的 NewSessionTicket early_data 上限固定为 0xffffffff。
    pub const quic_early_data_max_advertised: u32 = 0xffffffff;

    pub const SessionEntry = struct {
        valid: bool = false,
        id: [32]u8 = [_]u8{0} ** 32,
        psk: [48]u8 = [_]u8{0} ** 48,
        psk_len: u8 = 0,
        cipher: tls_handshake.CipherSuite = .mlkem768_x25519_sha256,
        expires_ns: u64 = 0,
        max_early_data: u32 = 0,
        age_add: u32 = 0,
        issued_ms: u64 = 0,
    };

    pub fn create(allocator: std.mem.Allocator) !*SessionCache {
        const self = try allocator.create(SessionCache);
        self.* = .{ .allocator = allocator };
        return self;
    }

    pub fn destroy(self: *SessionCache) void {
        self.lock.lock();
        @memset(@as([*]u8, @ptrCast(&self.sessions))[0..@sizeOf(@TypeOf(self.sessions))], 0);
        self.lock.unlock();
        self.allocator.destroy(self);
    }

    pub fn configureEarlyData(self: *SessionCache, enabled: bool, max_bytes: u32) void {
        self.lock.lock();
        defer self.lock.unlock();
        self.early_data_enabled = enabled;
        self.max_early_data = if (enabled) max_bytes else 0;
    }

    fn nowMonoNs() u64 {
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
    }

    fn lookupPsk(ctx: ?*anyopaque, identity: []const u8) ?tls_handshake.PskOffer {
        const self: *SessionCache = @ptrCast(@alignCast(ctx orelse return null));
        if (identity.len != 32) return null;
        const now = nowMonoNs();
        self.lock.lock();
        defer self.lock.unlock();
        for (&self.sessions) |*s| {
            if (!s.valid or s.expires_ns <= now) continue;
            if (!std.mem.eql(u8, s.id[0..32], identity)) continue;
            var offer: tls_handshake.PskOffer = .{};
            offer.psk = s.psk;
            offer.psk_len = s.psk_len;
            offer.cipher_suite = s.cipher;
            offer.max_early_data = s.max_early_data;
            offer.ticket_age_add = s.age_add;
            offer.issued_at_ms = s.issued_ms;
            offer.accept_ctx = @ptrCast(self);
            offer.accept_fn = &acceptPsk;
            return offer;
        }
        return null;
    }

    /// binder 校验通过后消费票据（单次使用，抵御 0-RTT/会话票据重放）。
    fn acceptPsk(ctx: ?*anyopaque, identity: []const u8) bool {
        const self: *SessionCache = @ptrCast(@alignCast(ctx orelse return false));
        if (identity.len != 32) return false;
        const now = nowMonoNs();
        self.lock.lock();
        defer self.lock.unlock();
        for (&self.sessions) |*s| {
            if (!s.valid or s.expires_ns <= now) continue;
            if (!std.mem.eql(u8, s.id[0..32], identity)) continue;
            s.valid = false;
            @memset(s.psk[0..], 0);
            s.psk_len = 0;
            return true;
        }
        return false;
    }

    fn issue(
        self: *SessionCache,
        id: *const [32]u8,
        psk: []const u8,
        cipher: tls_handshake.CipherSuite,
        max_early_data: u32,
        age_add: u32,
    ) void {
        const now = nowMonoNs();
        self.lock.lock();
        defer self.lock.unlock();
        var slot_idx: usize = 0;
        var placed = false;
        const start = self.cursor % self.sessions.len;
        var probe: usize = 0;
        while (probe < self.sessions.len) : (probe += 1) {
            const idx = (start + probe) % self.sessions.len;
            if (!self.sessions[idx].valid or self.sessions[idx].expires_ns <= now) {
                slot_idx = idx;
                placed = true;
                break;
            }
        }
        if (!placed) slot_idx = start;
        const entry = &self.sessions[slot_idx];
        entry.* = .{
            .valid = true,
            .id = id.*,
            .psk_len = @intCast(@min(psk.len, 48)),
            .cipher = cipher,
            .expires_ns = now + @as(u64, session_ticket_lifetime_secs) * std.time.ns_per_s,
            .max_early_data = max_early_data,
            .age_add = age_add,
            .issued_ms = now / std.time.ns_per_ms,
        };
        @memcpy(entry.psk[0..entry.psk_len], psk[0..entry.psk_len]);
        self.cursor = (slot_idx + 1) % self.sessions.len;
    }
};

/// QUIC TLS 握手提供者 — 基于 zlcore 的 TLS 1.3 原语实现
pub const QuicTlsHandshakeProvider = struct {
    allocator: std.mem.Allocator,
    creds: ?tls_handshake.CertificateCredentials = null,
    alpn: tls_handshake.AlpnProtocol = .h3,
    /// 编码后的 TLS CertificateEntry 列表，由 provider 拥有。
    cert_entries: ?[]u8 = null,
    /// QUIC mTLS 客户端认证配置（启动期设置；对通过 SNI 选中的 provider 生效）。
    client_auth_required: bool = false,
    client_ca_buf: [std.fs.max_path_bytes]u8 = undefined,
    client_ca_len: usize = 0,
    client_trust: ?*peer_verify.TrustStore = null,
    /// 会话票据缓存（PSK 恢复 + 0-RTT）；为 null 时不签发/不恢复票据。
    session_cache: ?*SessionCache = null,
    /// 服务端首选密码套件：默认后量子混合 0xCCA8，经典套件仅显式配置启用。
    cipher_suite: tls_handshake.CipherSuite = .mlkem768_x25519_sha256,

    pub fn setCipherSuite(self: *QuicTlsHandshakeProvider, suite: tls_handshake.CipherSuite) void {
        self.cipher_suite = suite;
    }

    pub fn attachSessionCache(self: *QuicTlsHandshakeProvider, cache: ?*SessionCache) void {
        self.session_cache = cache;
    }

    /// 配置客户端证书认证：required 时预加载 client_ca_file 信任库。
    pub fn setClientAuth(self: *QuicTlsHandshakeProvider, required: bool, ca_file: []const u8) !void {
        if (self.client_trust) |t| {
            t.deinit();
            self.allocator.destroy(t);
            self.client_trust = null;
        }
        self.client_auth_required = required;
        const n = @min(ca_file.len, self.client_ca_buf.len);
        if (n > 0) @memcpy(self.client_ca_buf[0..n], ca_file[0..n]);
        self.client_ca_len = n;
        if (required) {
            if (n == 0) return error.ClientCaRequired;
            const trust = try self.allocator.create(peer_verify.TrustStore);
            errdefer self.allocator.destroy(trust);
            const io = std.Io.Threaded.global_single_threaded.io();
            trust.* = try peer_verify.loadTrust(io, self.allocator, self.client_ca_buf[0..n]);
            self.client_trust = trust;
        }
    }

    pub fn create(allocator: std.mem.Allocator) !*QuicTlsHandshakeProvider {
        const self = try allocator.create(QuicTlsHandshakeProvider);
        const creds = tls_handshake.getDefaultCredentials() catch null;
        self.* = .{ .allocator = allocator, .creds = creds };
        return self;
    }

    /// 调用方必须校验证书及其匹配的 P-256 密钥。
    pub fn createWithValidatedCertificateChain(allocator: std.mem.Allocator, chain: []const []const u8, scalar: [32]u8) !*QuicTlsHandshakeProvider {
        if (chain.len == 0 or chain.len > 16) return error.InvalidCertificateChain;
        var total: usize = 0;
        for (chain) |cert| {
            if (cert.len == 0 or cert.len > 65536 - 5 or total > 65536 - cert.len - 5) return error.CertificateChainTooLarge;
            total += cert.len + 5;
        }
        const sk = try EcdsaP256.SecretKey.fromBytes(scalar);
        const keypair = try EcdsaP256.KeyPair.fromSecretKey(sk);
        const cert = try allocator.dupe(u8, chain[0]);
        errdefer allocator.free(cert);
        const entries = try allocator.alloc(u8, total);
        errdefer allocator.free(entries);
        var pos: usize = 0;
        for (chain) |entry| {
            entries[pos] = @intCast((entry.len >> 16) & 0xff);
            entries[pos + 1] = @intCast((entry.len >> 8) & 0xff);
            entries[pos + 2] = @intCast(entry.len & 0xff);
            pos += 3;
            @memcpy(entries[pos..][0..entry.len], entry);
            pos += entry.len;
            entries[pos] = 0;
            entries[pos + 1] = 0;
            pos += 2;
        }
        const self = try allocator.create(QuicTlsHandshakeProvider);
        self.* = .{ .allocator = allocator, .creds = .{ .cert_der = cert, .keypair = .{ .p256 = keypair }, .allocator = allocator }, .cert_entries = entries };
        return self;
    }

    /// 从已加载凭据创建 provider（P-256 或实验性 ML-DSA-65）。
    pub fn createFromCredentials(allocator: std.mem.Allocator, source: *const tls_handshake.CertificateCredentials) !*QuicTlsHandshakeProvider {
        const cert = try allocator.dupe(u8, source.cert_der);
        errdefer allocator.free(cert);
        const entries = if (source.cert_entries) |encoded| try allocator.dupe(u8, encoded) else null;
        errdefer if (entries) |encoded| allocator.free(encoded);
        const ocsp = if (source.ocsp_response) |response| try allocator.dupe(u8, response) else null;
        errdefer if (ocsp) |response| allocator.free(response);
        const self = try allocator.create(QuicTlsHandshakeProvider);
        self.* = .{
            .allocator = allocator,
            .creds = .{
                .cert_der = cert,
                .keypair = source.keypair,
                .allocator = allocator,
                .ocsp_response = ocsp,
            },
            .cert_entries = entries,
        };
        return self;
    }

    pub fn destroy(self: *QuicTlsHandshakeProvider) void {
        if (self.creds) |*c| c.deinit();
        if (self.cert_entries) |entries| self.allocator.free(entries);
        if (self.client_trust) |t| {
            t.deinit();
            self.allocator.destroy(t);
            self.client_trust = null;
        }
        self.allocator.destroy(self);
    }

    pub fn provider(self: *QuicTlsHandshakeProvider) tp.TlsHandshakeProvider {
        return .{
            .ptr = self,
            .vtable = &vtable,
        };
    }

    const vtable = tp.TlsHandshakeProvider.VTable{
        .processClientHello = processClientHello,
        .processClientFinished = processClientFinished,
        .freeFlight = freeFlight,
        .freeSecrets = freeSecrets,
    };

    /// TLS 1.3 CertificateVerify 必须使用 ClientHello 中提供的方案。
    pub fn clientOffersScheme(ch: []const u8, scheme: u16) bool {
        if (ch.len < 39 or ch[0] != 1) return false;
        const body_len = (@as(usize, ch[1]) << 16) | (@as(usize, ch[2]) << 8) | ch[3];
        if (body_len != ch.len - 4) return false;
        var pos: usize = 38;
        const sid_len = ch[pos];
        pos += 1;
        if (sid_len > ch.len - pos) return false;
        pos += sid_len;
        if (ch.len - pos < 2) return false;
        const suites_len = std.mem.readInt(u16, ch[pos..][0..2], .big);
        pos += 2;
        if (suites_len > ch.len - pos) return false;
        pos += suites_len;
        if (pos >= ch.len) return false;
        const compression_len = ch[pos];
        pos += 1;
        if (compression_len > ch.len - pos) return false;
        pos += compression_len;
        if (ch.len - pos < 2) return false;
        const ext_len = std.mem.readInt(u16, ch[pos..][0..2], .big);
        pos += 2;
        if (ext_len != ch.len - pos) return false;
        var found = false;
        var seen = false;
        while (pos < ch.len) {
            if (ch.len - pos < 4) return false;
            const typ = std.mem.readInt(u16, ch[pos..][0..2], .big);
            const len = std.mem.readInt(u16, ch[pos + 2 ..][0..2], .big);
            pos += 4;
            if (len > ch.len - pos) return false;
            if (typ == 0x000d) {
                if (seen or len < 4) return false;
                seen = true;
                const list_len = std.mem.readInt(u16, ch[pos..][0..2], .big);
                if (list_len != len - 2 or list_len % 2 != 0) return false;
                var i: usize = pos + 2;
                while (i < pos + len) : (i += 2) {
                    if (std.mem.readInt(u16, ch[i..][0..2], .big) == scheme) found = true;
                }
            }
            pos += len;
        }
        return seen and found;
    }

    pub fn clientOffersP256(ch: []const u8) bool {
        return clientOffersScheme(ch, 0x0403);
    }

    fn toQuicCipherSuite(cs: tls_handshake.CipherSuite) tp.CipherSuite {
        return switch (cs) {
            .aes_128_gcm_sha256 => .aes_128_gcm,
            .aes_256_gcm_sha384 => .aes_256_gcm,
            .chacha20_poly1305_sha256 => .chacha20_poly1305,
            else => .aes_128_gcm,
        };
    }

    // ============================================================================
    // 握手状态（跨 CRYPTO 帧，由 ServerFlight.state 持有）
    // ============================================================================

    const HandshakeState = struct {
        /// 创建该握手状态的 provider（SNI 站点/默认），供 processClientFinished
        /// 与票据签发使用同一 provider 的会话缓存/early data 配置。
        owner: ?*QuicTlsHandshakeProvider = null,
        keys: tls_handshake.HandshakeKeys = .{},

        // P1-4: 密钥材料扩展为 [48]u8 以支持 SHA-384（0x1302 套件需要 48B）。
        // SHA-256 套件只用前 32B，剩余清零。
        s_hs_traffic: [48]u8 = [_]u8{0} ** 48,
        c_hs_traffic: [48]u8 = [_]u8{0} ** 48,
        c_finished_key: [48]u8 = [_]u8{0} ** 48,
        master_secret: [48]u8 = [_]u8{0} ** 48,
        handshake_secret: [48]u8 = [_]u8{0} ** 48,
        empty_hash: [48]u8 = [_]u8{0} ** 48,
        transcript_after_sf: [48]u8 = [_]u8{0} ** 48,
        // 运行时哈希算法（由密码套件决定）
        hash_kind: tls_handshake.HashKind = .sha256,

        // ============================================================================
        // 释放
        // ============================================================================
        // P0-2: 密钥材料安全清零——destroy 前先 @memset 整个结构体为 0，
        // 防止密钥材料留在 freed heap chunk 上被复用（侧信道/内存回收攻击）。
        fn deinit(self: *HandshakeState, allocator: std.mem.Allocator) void {
            @memset(@as([*]u8, @ptrCast(self))[0..@sizeOf(HandshakeState)], 0);
            allocator.destroy(self);
        }
    };

    // ============================================================================
    // ClientHello 处理
    // ============================================================================

    // ==== P1 拆分：以下 helper 由 processClientHello 机械搬移（QUIC 无记录层，
    // 直接产出 HANDSHAKE 级原始握手消息；transcript.update 调用点与顺序不变）。

    /// ServerHello 原始握手消息（含扩展与长度回填），并累积 Transcript。返回写入字节数。
    fn writeQuicServerHelloMessage(state: *HandshakeState, sh_buf: []u8) !usize {
        var tx_p: usize = 0;
        // ============================================================================
        // ServerHello (原始握手消息，无记录层)
        // ============================================================================
        sh_buf[tx_p] = 0x02; // ServerHello
        tx_p += 1;
        const sh_hs_len_pos = tx_p;
        tx_p += 3;

        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x0303, .big); // legacy_version
        tx_p += 2;

        try secure_random.getRandomBytes(&state.keys.server_random);
        @memcpy(sh_buf[tx_p..][0..32], &state.keys.server_random);
        tx_p += 32;

        sh_buf[tx_p] = state.keys.legacy_session_id_len;
        tx_p += 1;
        @memcpy(sh_buf[tx_p..][0..state.keys.legacy_session_id_len], state.keys.legacy_session_id[0..state.keys.legacy_session_id_len]);
        tx_p += state.keys.legacy_session_id_len;

        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], @intFromEnum(state.keys.cipher_suite), .big);
        tx_p += 2;

        sh_buf[tx_p] = 0x00; // compression
        tx_p += 1;

        // extensions
        const sh_ext_len_pos = tx_p;
        tx_p += 2;
        const sh_ext_start = tx_p;

        // supported_versions（0x002b）-> TLS 1.3（0x0304）
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x002b, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 2, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x0304, .big);
        tx_p += 2;

        // key_share（0x0033）：请求时用 X25519MLKEM768，否则 X25519
        const hybrid = state.keys.is_pqc_hybrid;
        const group: u16 = if (hybrid) 0x11ec else 0x001d;
        const share_len: u16 = if (hybrid) sm.MlKem768.ciphertext_length + 32 else 32;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x0033, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 4 + share_len, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], group, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], share_len, .big);
        tx_p += 2;
        if (hybrid) {
            @memcpy(sh_buf[tx_p..][0..sm.MlKem768.ciphertext_length], &state.keys.server_mlkem_ciphertext);
            tx_p += sm.MlKem768.ciphertext_length;
        }
        @memcpy(sh_buf[tx_p..][0..32], &state.keys.server_x25519_public);
        tx_p += 32;

        // pre_shared_key（0x0029）：接受 PSK 恢复时选 identity 0（RFC 8446 §4.2.11，
        // 必须为 ServerHello 最后一个扩展）。
        if (state.keys.using_psk) {
            std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x0029, .big);
            tx_p += 2;
            std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 2, .big);
            tx_p += 2;
            std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0, .big);
            tx_p += 2;
        }

        const sh_ext_len = tx_p - sh_ext_start;
        std.mem.writeInt(u16, sh_buf[sh_ext_len_pos..][0..2], @intCast(sh_ext_len), .big);

        const sh_hs_len = tx_p - sh_hs_len_pos - 3;
        sh_buf[sh_hs_len_pos] = @intCast((sh_hs_len >> 16) & 0xff);
        sh_buf[sh_hs_len_pos + 1] = @intCast((sh_hs_len >> 8) & 0xff);
        sh_buf[sh_hs_len_pos + 2] = @intCast(sh_hs_len & 0xff);

        // 累积 Transcript: ServerHello（含 4 字节 handshake header，与 ClientHello/EE/Cert 一致）
        state.keys.transcript.update(sh_buf[0..tx_p]);
        return tx_p;
    }

    /// 加密载荷消息 1: EncryptedExtensions（ALPN + quic_transport_parameters）。返回新写位点。
    fn buildQuicEncryptedExtensions(state: *HandshakeState, flight_buf: []u8, transport_params: []const u8) usize {
        var fp: usize = 0;
        // 1. EncryptedExtensions（0x08）
        const ee_start = fp;
        flight_buf[fp] = 0x08;
        fp += 4; // reserve 3 bytes len

        // 扩展列表长度 = ALPN 扩展(2+2+2+1+proto_len) + transport_params 扩展(2+2+len)
        const tp_len: u16 = @intCast(transport_params.len);
        const alpn_proto: []const u8 = switch (state.keys.negotiated_alpn) {
            .h3 => "h3",
            .dot => "dot",
            .doq => "doq",
            else => "h3",
        };
        const alpn_total: u16 = @intCast(@as(u16, 2 + 2 + 2 + 1) + alpn_proto.len);
        const early_total: u16 = if (state.keys.psk_early_data_accepted) 4 else 0;
        std.mem.writeInt(u16, flight_buf[fp..][0..2], alpn_total + early_total + @as(u16, 2 + 2) + tp_len, .big);
        fp += 2;

        // ALPN (0x0010) — 使用 ClientHello 中协商出的 ALPN 协议
        std.mem.writeInt(u16, flight_buf[fp..][0..2], 0x0010, .big);
        fp += 2;
        const alpn_ext_len: u16 = @intCast(2 + 1 + alpn_proto.len);
        std.mem.writeInt(u16, flight_buf[fp..][0..2], alpn_ext_len, .big); // ext len
        fp += 2;
        const alpn_list_len: u16 = @intCast(1 + alpn_proto.len);
        std.mem.writeInt(u16, flight_buf[fp..][0..2], alpn_list_len, .big); // list len
        fp += 2;
        flight_buf[fp] = @intCast(alpn_proto.len); // proto len
        fp += 1;
        @memcpy(flight_buf[fp..][0..alpn_proto.len], alpn_proto);
        fp += alpn_proto.len;

        // early_data（0x002a）：接受 0-RTT 时在 EncryptedExtensions 中回空扩展。
        if (state.keys.psk_early_data_accepted) {
            std.mem.writeInt(u16, flight_buf[fp..][0..2], 0x002a, .big);
            fp += 2;
            std.mem.writeInt(u16, flight_buf[fp..][0..2], 0, .big);
            fp += 2;
        }

        // quic_transport_parameters（0x0039）
        std.mem.writeInt(u16, flight_buf[fp..][0..2], 0x0039, .big);
        fp += 2;
        std.mem.writeInt(u16, flight_buf[fp..][0..2], tp_len, .big);
        fp += 2;
        @memcpy(flight_buf[fp..][0..transport_params.len], transport_params);
        fp += transport_params.len;

        const ee_body_len = fp - ee_start - 4;
        flight_buf[ee_start + 1] = @intCast((ee_body_len >> 16) & 0xff);
        flight_buf[ee_start + 2] = @intCast((ee_body_len >> 8) & 0xff);
        flight_buf[ee_start + 3] = @intCast(ee_body_len & 0xff);
        state.keys.transcript.update(flight_buf[ee_start..fp]);
        return fp;
    }

    /// 加密载荷消息 2: Certificate（单证书 entry）。返回新写位点。
    fn appendQuicCertificateMessage(state: *HandshakeState, creds: *const tls_handshake.CertificateCredentials, entries: ?[]const u8, flight_buf: []u8, start_fp: usize) usize {
        var fp = start_fp;
        // 2. Certificate（0x0b）
        const cert_start = fp;
        flight_buf[fp] = 0x0b;
        fp += 4;
        flight_buf[fp] = 0x00; // request_context len = 0
        fp += 1;

        const cert_list_len_pos = fp;
        fp += 3;
        const cert_list_start = fp;

        var ext_buf: [8192]u8 = undefined;
        var ext_len: usize = 0;
        if (creds.ocsp_response) |der| {
            const value_len = 1 + 3 + der.len;
            if (value_len > 0xffff or 4 + value_len > ext_buf.len) return fp;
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
            @memcpy(flight_buf[fp..][0..chain.len], chain);
            fp += chain.len;
        } else {
            const cert_entry_len_pos = fp;
            fp += 3;
            @memcpy(flight_buf[fp..][0..creds.cert_der.len], creds.cert_der);
            fp += creds.cert_der.len;

            flight_buf[cert_entry_len_pos] = @intCast((creds.cert_der.len >> 16) & 0xff);
            flight_buf[cert_entry_len_pos + 1] = @intCast((creds.cert_der.len >> 8) & 0xff);
            flight_buf[cert_entry_len_pos + 2] = @intCast(creds.cert_der.len & 0xff);

            std.mem.writeInt(u16, flight_buf[fp..][0..2], @intCast(ext_len), .big);
            fp += 2;
            if (ext_len > 0) {
                @memcpy(flight_buf[fp..][0..ext_len], ext_buf[0..ext_len]);
                fp += ext_len;
            }
        }

        const cert_list_len = fp - cert_list_start;
        flight_buf[cert_list_len_pos] = @intCast((cert_list_len >> 16) & 0xff);
        flight_buf[cert_list_len_pos + 1] = @intCast((cert_list_len >> 8) & 0xff);
        flight_buf[cert_list_len_pos + 2] = @intCast(cert_list_len & 0xff);

        const cert_msg_len = fp - cert_start - 4;
        flight_buf[cert_start + 1] = @intCast((cert_msg_len >> 16) & 0xff);
        flight_buf[cert_start + 2] = @intCast((cert_msg_len >> 8) & 0xff);
        flight_buf[cert_start + 3] = @intCast(cert_msg_len & 0xff);
        state.keys.transcript.update(flight_buf[cert_start..fp]);
        return fp;
    }

    /// 加密载荷消息 3: CertificateVerify（ECDSA-P256 over 握手摘要）。返回新写位点。
    fn appendQuicCertificateVerify(state: *HandshakeState, creds: *const tls_handshake.CertificateCredentials, flight_buf: []u8, start_fp: usize, hlen: usize) !usize {
        var fp = start_fp;
        // 3. CertificateVerify（0x0f）
        var t_cv = state.keys.transcript;
        var cv_hash: [48]u8 = undefined;
        t_cv.final(cv_hash[0..hlen]);

        var to_sign: [64 + 33 + 1 + 48]u8 = undefined;
        @memset(to_sign[0..64], 0x20);
        @memcpy(to_sign[64..97], "TLS 1.3, server CertificateVerify");
        to_sign[97] = 0x00;
        @memcpy(to_sign[98 .. 98 + hlen], cv_hash[0..hlen]);

        const signature = try creds.sign(to_sign[0 .. 98 + hlen]);

        const cv_start = fp;
        flight_buf[fp] = 0x0f;
        fp += 4;

        std.mem.writeInt(u16, flight_buf[fp..][0..2], signature.scheme, .big);
        fp += 2;
        std.mem.writeInt(u16, flight_buf[fp..][0..2], @intCast(signature.len), .big);
        fp += 2;
        @memcpy(flight_buf[fp..][0..signature.len], signature.slice());
        fp += signature.len;

        const cv_body_len = fp - cv_start - 4;
        flight_buf[cv_start + 1] = @intCast((cv_body_len >> 16) & 0xff);
        flight_buf[cv_start + 2] = @intCast((cv_body_len >> 8) & 0xff);
        flight_buf[cv_start + 3] = @intCast(cv_body_len & 0xff);
        state.keys.transcript.update(flight_buf[cv_start..fp]);
        return fp;
    }

    /// 加密载荷消息 4: server Finished，并锁定 Client Finished 验证摘要。返回新写位点。
    fn appendQuicServerFinished(state: *HandshakeState, flight_buf: []u8, start_fp: usize, hlen: usize, s_finished_key: []const u8) usize {
        var fp = start_fp;
        // 4. Server Finished（0x14）
        var t_sf = state.keys.transcript;
        var sf_hash: [48]u8 = undefined;
        t_sf.final(sf_hash[0..hlen]);

        var sf_verify: [48]u8 = undefined;
        tls_handshake.hmacDigest(state.hash_kind, s_finished_key[0..hlen], sf_hash[0..hlen], sf_verify[0..hlen]);

        const sf_start = fp;
        flight_buf[fp] = 0x14;
        flight_buf[fp + 1] = 0x00;
        flight_buf[fp + 2] = 0x00;
        flight_buf[fp + 3] = @intCast(hlen);
        fp += 4;
        @memcpy(flight_buf[fp..][0..hlen], sf_verify[0..hlen]);
        fp += hlen;
        state.keys.transcript.update(flight_buf[sf_start..fp]);

        // 锁定 Client Finished 验证摘要
        var t_after_sf = state.keys.transcript;
        t_after_sf.final(state.transcript_after_sf[0..hlen]);
        return fp;
    }

    /// QUIC 握手包密钥组（ServerFlight 返回值所需，均为值拷贝）。
    const QuicHandshakeKeys = struct {
        hs_tx_key: [32]u8,
        hs_tx_iv: [12]u8,
        hs_tx_hp: [32]u8,
        hs_rx_key: [32]u8,
        hs_rx_iv: [12]u8,
        hs_rx_hp: [32]u8,
    };

    /// 派生 1-RTT Master Secret 与 QUIC 握手数据面密钥（"quic key"/"quic iv"/"quic hp"）。
    fn deriveQuicFlightKeys(state: *HandshakeState, hlen: usize, zeros: []const u8) QuicHandshakeKeys {
        // ============================================================================
        // 派生 1-RTT Master Secret (RFC 8446 §7.1)
        // ============================================================================
        var derived_hs: [48]u8 = undefined;
        tls_handshake.expandLabel(state.hash_kind, state.handshake_secret[0..hlen], "derived", state.empty_hash[0..hlen], derived_hs[0..hlen]);
        tls_handshake.hkdfExtract(state.hash_kind, derived_hs[0..hlen], zeros[0..hlen], state.master_secret[0..hlen]);

        // ============================================================================
        // QUIC 握手数据面密钥（"quic key"/"quic iv"/"quic hp"）
        // ============================================================================
        // P1-4: 密钥长度按密码套件决定（AES-128/SM4/ML-KEM=16B，AES-256/ChaCha20=32B）。
        const hs_key_len: usize = switch (state.keys.cipher_suite) {
            .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
            else => 16,
        };
        var hs_tx_key: [32]u8 = [_]u8{0} ** 32;
        var hs_tx_iv: [12]u8 = undefined;
        var hs_tx_hp: [32]u8 = [_]u8{0} ** 32;
        var hs_rx_key: [32]u8 = [_]u8{0} ** 32;
        var hs_rx_iv: [12]u8 = undefined;
        var hs_rx_hp: [32]u8 = [_]u8{0} ** 32;
        tls_handshake.expandLabel(state.hash_kind, state.s_hs_traffic[0..hlen], "quic key", &.{}, hs_tx_key[0..hs_key_len]);
        tls_handshake.expandLabel(state.hash_kind, state.s_hs_traffic[0..hlen], "quic iv", &.{}, &hs_tx_iv);
        tls_handshake.expandLabel(state.hash_kind, state.s_hs_traffic[0..hlen], "quic hp", &.{}, hs_tx_hp[0..hs_key_len]);
        tls_handshake.expandLabel(state.hash_kind, state.c_hs_traffic[0..hlen], "quic key", &.{}, hs_rx_key[0..hs_key_len]);
        tls_handshake.expandLabel(state.hash_kind, state.c_hs_traffic[0..hlen], "quic iv", &.{}, &hs_rx_iv);
        tls_handshake.expandLabel(state.hash_kind, state.c_hs_traffic[0..hlen], "quic hp", &.{}, hs_rx_hp[0..hs_key_len]);
        return .{
            .hs_tx_key = hs_tx_key,
            .hs_tx_iv = hs_tx_iv,
            .hs_tx_hp = hs_tx_hp,
            .hs_rx_key = hs_rx_key,
            .hs_rx_iv = hs_rx_iv,
            .hs_rx_hp = hs_rx_hp,
        };
    }

    fn processClientHello(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        ch_data: []const u8,
        transport_params: []const u8,
    ) anyerror!tp.ServerFlight {
        // P1 重构：原 289 行巨型函数按握手消息边界拆分为上方 helper，
        // 输出字节流与 transcript 累积顺序与原实现完全一致。
        const self_provider: *QuicTlsHandshakeProvider = @ptrCast(@alignCast(ptr));

        // 分配并初始化握手状态
        const state = try allocator.create(HandshakeState);
        errdefer allocator.destroy(state);
        state.* = .{ .owner = self_provider };
        state.keys.cipher_suite = self_provider.cipher_suite;
        state.keys.client_auth_required = self_provider.client_auth_required;
        if (self_provider.session_cache) |cache| {
            state.keys.psk_resolver = &SessionCache.lookupPsk;
            state.keys.psk_ctx = @ptrCast(cache);
        }
        try tls_handshake.processClientHello(&state.keys, ch_data);
        const offered = switch (self_provider.alpn) {
            .h3 => state.keys.client_offers_h3,
            .dot => state.keys.client_offers_dot,
            .doq => state.keys.client_offers_doq,
            else => false,
        };
        if (!offered) return error.NoApplicationProtocol;

        var fallback_creds: ?tls_handshake.CertificateCredentials = null;
        defer if (fallback_creds) |*fc| fc.deinit();
        const creds = if (self_provider.creds) |*c| c else blk: {
            fallback_creds = try tls_handshake.getDefaultCredentials();
            break :blk &fallback_creds.?;
        };
        if (!clientOffersScheme(ch_data, creds.scheme())) return error.NoSupportedSignatureAlgorithm;
        state.keys.negotiated_alpn = self_provider.alpn;
        // P1-4: 支持全部 5 种密码套件——按协商结果选择 SHA-256 或 SHA-384 KDF 路径。
        state.hash_kind = tls_handshake.hashKindFor(state.keys.cipher_suite);
        const hlen = tls_handshake.hashLenOf(state.hash_kind);

        var sh_buf: [4096]u8 = undefined;
        const sh_len = try writeQuicServerHelloMessage(state, &sh_buf);
        const server_hello = try allocator.dupe(u8, sh_buf[0..sh_len]);
        errdefer allocator.free(server_hello);

        // ============================================================================
        // 派生 Handshake Secrets (RFC 8446 §7.1)
        // ============================================================================
        // P1-4: 使用通用 KDF 路径，按密码套件选择 SHA-256 或 SHA-384。
        var zeros: [48]u8 = [_]u8{0} ** 48;
        var early_secret: [48]u8 = undefined;
        if (state.keys.using_psk) {
            // RFC 8446 §7.1：PSK 恢复时 Early Secret = HKDF-Extract(0, PSK)。
            tls_handshake.hkdfExtract(state.hash_kind, zeros[0..hlen], state.keys.psk[0..state.keys.psk_len], early_secret[0..hlen]);
        } else {
            tls_handshake.hkdfExtract(state.hash_kind, zeros[0..hlen], zeros[0..hlen], early_secret[0..hlen]);
        }
        tls_handshake.hashData(state.hash_kind, &.{}, state.empty_hash[0..hlen]);
        var derived_secret: [48]u8 = undefined;
        tls_handshake.expandLabel(state.hash_kind, early_secret[0..hlen], "derived", state.empty_hash[0..hlen], derived_secret[0..hlen]);
        tls_handshake.hkdfExtract(state.hash_kind, derived_secret[0..hlen], state.keys.shared_secret[0..state.keys.shared_secret_len], state.handshake_secret[0..hlen]);

        var transcript_ch_sh: [48]u8 = undefined;
        var t_snapshot = state.keys.transcript;
        t_snapshot.final(transcript_ch_sh[0..hlen]);

        tls_handshake.expandLabel(state.hash_kind, state.handshake_secret[0..hlen], "s hs traffic", transcript_ch_sh[0..hlen], state.s_hs_traffic[0..hlen]);
        tls_handshake.expandLabel(state.hash_kind, state.handshake_secret[0..hlen], "c hs traffic", transcript_ch_sh[0..hlen], state.c_hs_traffic[0..hlen]);
        // RFC 8446 §7.1: finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
        var s_finished_key: [48]u8 = undefined;
        tls_handshake.expandLabel(state.hash_kind, state.s_hs_traffic[0..hlen], "finished", &.{}, s_finished_key[0..hlen]);
        tls_handshake.expandLabel(state.hash_kind, state.c_hs_traffic[0..hlen], "finished", &.{}, state.c_finished_key[0..hlen]);

        // ============================================================================
        // 构建 HANDSHAKE 级飞行 (EE + Cert + CV + Finished) 原始握手消息
        // ============================================================================
        if (transport_params.len > 4096) return error.HandshakeBufferTooSmall;
        const entries_len = if (self_provider.cert_entries) |entries| entries.len else creds.cert_der.len + 5;
        if (entries_len > 65536) return error.CertificateChainTooLarge;
        const ocsp_len = if (creds.ocsp_response) |response| 4 + 1 + 3 + response.len else 0;
        const flight_buf = try allocator.alloc(u8, entries_len + ocsp_len + transport_params.len + 8192);
        defer allocator.free(flight_buf);

        // fp 由以下 helper 链式推进
        var fp: usize = buildQuicEncryptedExtensions(state, flight_buf, transport_params);
        if (self_provider.client_auth_required) {
            fp = try tls_client_auth.appendCertificateRequest(&state.keys, flight_buf, fp);
        }
        // PSK 恢复握手：由 PSK 认证服务端，不发送 Certificate / CertificateVerify
        // （RFC 8446 §4.2.11；客户端此时只期待 Finished）。
        if (!state.keys.using_psk) {
            fp = appendQuicCertificateMessage(state, creds, self_provider.cert_entries, flight_buf, fp);
            fp = try appendQuicCertificateVerify(state, creds, flight_buf, fp, hlen);
        }
        fp = appendQuicServerFinished(state, flight_buf, fp, hlen, s_finished_key[0..hlen]);

        const flight_keys = deriveQuicFlightKeys(state, hlen, &zeros);

        // 0-RTT 接收密钥（RFC 9001 §5.1）：由 client_early_traffic_secret 按 QUIC
        // 标签派生出 rx key/iv/hp；仅在 PSK early_data 被接受时有效。
        var early_accepted = state.keys.psk_early_data_accepted and state.keys.early_data_key_ready;
        var early_rx_key: [32]u8 = [_]u8{0} ** 32;
        var early_rx_iv: [12]u8 = [_]u8{0} ** 12;
        var early_rx_hp: [32]u8 = [_]u8{0} ** 32;
        if (early_accepted) {
            const early_key_len: usize = switch (state.keys.cipher_suite) {
                .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
                else => 16,
            };
            tls_handshake.expandLabel(state.hash_kind, state.keys.early_data_secret[0..hlen], "quic key", &.{}, early_rx_key[0..early_key_len]);
            tls_handshake.expandLabel(state.hash_kind, state.keys.early_data_secret[0..hlen], "quic iv", &.{}, &early_rx_iv);
            tls_handshake.expandLabel(state.hash_kind, state.keys.early_data_secret[0..hlen], "quic hp", &.{}, early_rx_hp[0..early_key_len]);
        } else {
            early_accepted = false;
        }

        const handshake_flight = try allocator.dupe(u8, flight_buf[0..fp]);

        return .{
            .server_hello = server_hello,
            .handshake_flight = handshake_flight,
            .cipher_suite = toQuicCipherSuite(state.keys.cipher_suite),
            .hs_tx_key = flight_keys.hs_tx_key,
            .hs_tx_iv = flight_keys.hs_tx_iv,
            .hs_tx_hp = flight_keys.hs_tx_hp,
            .hs_rx_key = flight_keys.hs_rx_key,
            .hs_rx_iv = flight_keys.hs_rx_iv,
            .hs_rx_hp = flight_keys.hs_rx_hp,
            .state = @ptrCast(state),
            .client_transport_params = state.keys.client_transport_params,
            .early_data_accepted = early_accepted,
            .early_rx_key = early_rx_key,
            .early_rx_iv = early_rx_iv,
            .early_rx_hp = early_rx_hp,
        };
    }

    // ============================================================================
    // Client Finished 验证 + 1-RTT 密钥派生
    // ============================================================================

    /// 校验 mTLS 客户端握手飞行：Certificate → CertificateVerify → Finished。
    fn verifyClientAuthFlight(
        self_provider: *QuicTlsHandshakeProvider,
        hs: *HandshakeState,
        flight: []const u8,
        hlen: usize,
    ) ![]const u8 {
        if (flight.len < 4 or flight[0] != 0x0b) return error.NotCertificate;
        const cert_body_len = (@as(usize, flight[1]) << 16) | (@as(usize, flight[2]) << 8) | flight[3];
        if (4 + cert_body_len > flight.len) return error.InvalidCertificateMessage;
        const cert_msg = flight[0 .. 4 + cert_body_len];
        if (cert_msg.len < 5 or cert_msg[4] != 0) return error.UnsupportedCertificateRequestContext;
        var pos: usize = 4 + cert_body_len;

        if (pos + 4 > flight.len) return error.NotCertificateVerify;
        if (flight[pos] != 0x0f) return error.NotCertificateVerify;
        const cv_body_len = (@as(usize, flight[pos + 1]) << 16) | (@as(usize, flight[pos + 2]) << 8) | flight[pos + 3];
        if (pos + 4 + cv_body_len > flight.len) return error.NotCertificateVerify;
        const cv_msg = flight[pos .. pos + 4 + cv_body_len];
        pos += 4 + cv_body_len;

        if (pos + 4 > flight.len) return error.NotFinished;
        if (flight[pos] != 0x14) return error.NotFinishedMsg;
        const fin_len = (@as(usize, flight[pos + 1]) << 16) | (@as(usize, flight[pos + 2]) << 8) | flight[pos + 3];
        if (fin_len != hlen) return error.FinishedBadLength;
        if (pos + 4 + hlen > flight.len) return error.FinishedTooShort;
        const fin_msg = flight[pos .. pos + 4 + hlen];

        hs.keys.transcript.update(cert_msg);
        var digest: [48]u8 = undefined;
        {
            var snap = hs.keys.transcript;
            snap.final(digest[0..hlen]);
        }
        const io = std.Io.Threaded.global_single_threaded.io();
        if (peer_verify.clientLeafIsMlDsa(cert_msg[4..])) {
            const ca_opt: ?[]const u8 = if (self_provider.client_ca_len > 0) self_provider.client_ca_buf[0..self_provider.client_ca_len] else null;
            try peer_verify.verifyClient(io, self_provider.allocator, ca_opt, cert_msg[4..], cv_msg[4..], digest[0..hlen], .{ .allow_mldsa = true });
        } else if (self_provider.client_trust) |trust| {
            const now = std.Io.Clock.real.now(io);
            const now_sec: i64 = @intCast(@divTrunc(now.nanoseconds, std.time.ns_per_s));
            try peer_verify.verifyClientTrusted(trust, cert_msg[4..], cv_msg[4..], digest[0..hlen], now_sec, .{});
        } else {
            const ca_opt: ?[]const u8 = if (self_provider.client_ca_len > 0) self_provider.client_ca_buf[0..self_provider.client_ca_len] else null;
            try peer_verify.verifyClient(io, self_provider.allocator, ca_opt, cert_msg[4..], cv_msg[4..], digest[0..hlen], .{});
        }
        hs.keys.transcript.update(cv_msg);
        var fin_digest: [48]u8 = undefined;
        {
            var snap = hs.keys.transcript;
            snap.final(fin_digest[0..hlen]);
        }
        var expected: [48]u8 = undefined;
        tls_handshake.hmacDigest(hs.hash_kind, hs.c_finished_key[0..hlen], fin_digest[0..hlen], expected[0..hlen]);
        var diff: u8 = 0;
        for (fin_msg[4 .. 4 + hlen], expected[0..hlen]) |a, b| diff |= a ^ b;
        if (diff != 0) return error.ClientVerifyDataMismatch;
        hs.keys.transcript.update(fin_msg);
        return fin_msg;
    }

    fn processClientFinished(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        state: *anyopaque,
        finished_data: []const u8,
    ) anyerror!tp.AppSecrets {
        const hs: *HandshakeState = @ptrCast(@alignCast(state));
        const self_provider: *QuicTlsHandshakeProvider = @ptrCast(@alignCast(ptr));
        return processClientFinishedImpl(self_provider, allocator, hs, finished_data);
    }

    /// 供 SNI 外壳（SwappableProvider）使用：按握手状态记录的所有者 provider
    /// 收敛到正确站点/默认 provider 的会话缓存与策略。
    pub fn processClientFinishedForState(
        allocator: std.mem.Allocator,
        state: *anyopaque,
        finished_data: []const u8,
    ) anyerror!tp.AppSecrets {
        const hs: *HandshakeState = @ptrCast(@alignCast(state));
        const owner = hs.owner orelse return error.TlsCredentialsRequired;
        return processClientFinishedImpl(owner, allocator, hs, finished_data);
    }

    fn buildNewSessionTicketMessage(
        out: []u8,
        ticket: []const u8,
        nonce: []const u8,
        lifetime_secs: u32,
        age_add: u32,
        max_early_data: u32,
    ) !usize {
        if (ticket.len == 0 or ticket.len > 0xffff or nonce.len > 255) return error.InvalidTicketParams;
        var mp: usize = 0;
        out[mp] = 0x04; // NewSessionTicket
        mp += 4;
        const body_start = mp;
        std.mem.writeInt(u32, out[mp..][0..4], lifetime_secs, .big);
        mp += 4;
        std.mem.writeInt(u32, out[mp..][0..4], age_add, .big);
        mp += 4;
        out[mp] = @intCast(nonce.len);
        mp += 1;
        @memcpy(out[mp..][0..nonce.len], nonce);
        mp += nonce.len;
        std.mem.writeInt(u16, out[mp..][0..2], @intCast(ticket.len), .big);
        mp += 2;
        @memcpy(out[mp..][0..ticket.len], ticket);
        mp += ticket.len;
        const ext_len: u16 = if (max_early_data > 0) 8 else 0;
        std.mem.writeInt(u16, out[mp..][0..2], ext_len, .big);
        mp += 2;
        if (max_early_data > 0) {
            std.mem.writeInt(u16, out[mp..][0..2], 0x002a, .big);
            mp += 2;
            std.mem.writeInt(u16, out[mp..][0..2], 4, .big);
            mp += 2;
            std.mem.writeInt(u32, out[mp..][0..4], max_early_data, .big);
            mp += 4;
        }
        const body_len = mp - body_start;
        out[1] = @intCast((body_len >> 16) & 0xff);
        out[2] = @intCast((body_len >> 8) & 0xff);
        out[3] = @intCast(body_len & 0xff);
        return mp;
    }

    fn processClientFinishedImpl(
        self_provider: *QuicTlsHandshakeProvider,
        allocator: std.mem.Allocator,
        hs: *HandshakeState,
        finished_data: []const u8,
    ) anyerror!tp.AppSecrets {
        // P1-4: Finished verify_data 长度 = Hash.length（SHA-256=32 / SHA-384=48）。
        const hlen = tls_handshake.hashLenOf(hs.hash_kind);
        if (self_provider.client_auth_required or (finished_data.len > 0 and finished_data[0] == 0x0b)) {
            if (!self_provider.client_auth_required) return error.UnexpectedClientCertificate;
            _ = try verifyClientAuthFlight(self_provider, hs, finished_data, hlen);
        } else {
            // 解析客户端 Finished（原始握手消息 0x14 + 3-byte len + hlen-byte verify_data）
            if (finished_data.len < 4 + hlen) return error.FinishedTooShort;
            if (finished_data[0] != 0x14) return error.NotFinishedMsg;
            const fin_len = (@as(usize, finished_data[1]) << 16) | (@as(usize, finished_data[2]) << 8) | finished_data[3];
            if (fin_len != hlen or finished_data.len < 4 + hlen) return error.FinishedBadLength;

            // 验证 verify_data = HMAC(transcript_after_sf, c_finished_key)
            // P0-1: 常量时间比较——不用 std.mem.eql（首字节失配即短路返回，泄漏时序信息），
            // 改为逐字节累积差异后一次性判定，与 tls_handshake.zig 的 constantTimeEql 语义一致。
            var expected_verify: [48]u8 = undefined;
            tls_handshake.hmacDigest(hs.hash_kind, hs.c_finished_key[0..hlen], hs.transcript_after_sf[0..hlen], expected_verify[0..hlen]);
            var verify_diff: u8 = 0;
            for (finished_data[4 .. 4 + hlen], expected_verify[0..hlen]) |a, b| verify_diff |= a ^ b;
            if (verify_diff != 0) {
                return error.ClientVerifyDataMismatch;
            }
            hs.keys.transcript.update(finished_data[0 .. 4 + hlen]);
        }

        // RFC 8446 §7.5：resumption_master_secret = Derive-Secret(Master Secret, "res master", Client Finished 后 transcript)
        {
            var th: [48]u8 = undefined;
            hs.keys.transcript.final(th[0..hlen]);
            tls_handshake.expandLabel(hs.hash_kind, hs.master_secret[0..hlen], "res master", th[0..hlen], hs.keys.resumption_master_secret[0..hlen]);
            hs.keys.resumption_ready = true;
        }

        // P1-4: 派生 1-RTT 应用流量密钥 (RFC 8446 §7.1 & RFC 9001 §5.1)
        // 所有 KDF 路径按协商哈希算法（SHA-256/SHA-384）动态选择。
        // RFC 8446 §7.1 规范：
        // client_application_traffic_secret_0 = Derive-Secret(Master Secret, "c ap traffic", transcript_after_sf)
        // server_application_traffic_secret_0 = Derive-Secret(Master Secret, "s ap traffic", transcript_after_sf)
        var c_ap_traffic: [48]u8 = undefined;
        var s_ap_traffic: [48]u8 = undefined;
        tls_handshake.expandLabel(hs.hash_kind, hs.master_secret[0..hlen], "c ap traffic", hs.transcript_after_sf[0..hlen], c_ap_traffic[0..hlen]);
        tls_handshake.expandLabel(hs.hash_kind, hs.master_secret[0..hlen], "s ap traffic", hs.transcript_after_sf[0..hlen], s_ap_traffic[0..hlen]);

        // P1-4: 密钥长度按密码套件决定（AES-128/SM4/ML-KEM=16B，AES-256/ChaCha20=32B）。
        // 应用流量秘密长度 = Hash.length（SHA-256=32 / SHA-384=48）。
        const ap_key_len: usize = switch (hs.keys.cipher_suite) {
            .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
            else => 16,
        };
        const ap_secret_len: usize = hlen;
        var app_tx_key: [32]u8 = [_]u8{0} ** 32;
        var app_tx_iv: [12]u8 = undefined;
        var app_tx_hp: [32]u8 = [_]u8{0} ** 32;
        var app_tx_secret: [48]u8 = [_]u8{0} ** 48;
        var app_rx_key: [32]u8 = [_]u8{0} ** 32;
        var app_rx_iv: [12]u8 = undefined;
        var app_rx_hp: [32]u8 = [_]u8{0} ** 32;
        var app_rx_secret: [48]u8 = [_]u8{0} ** 48;
        tls_handshake.expandLabel(hs.hash_kind, s_ap_traffic[0..hlen], "quic key", &.{}, app_tx_key[0..ap_key_len]);
        tls_handshake.expandLabel(hs.hash_kind, s_ap_traffic[0..hlen], "quic iv", &.{}, &app_tx_iv);
        tls_handshake.expandLabel(hs.hash_kind, s_ap_traffic[0..hlen], "quic hp", &.{}, app_tx_hp[0..ap_key_len]);
        tls_handshake.expandLabel(hs.hash_kind, c_ap_traffic[0..hlen], "quic key", &.{}, app_rx_key[0..ap_key_len]);
        tls_handshake.expandLabel(hs.hash_kind, c_ap_traffic[0..hlen], "quic iv", &.{}, &app_rx_iv);
        tls_handshake.expandLabel(hs.hash_kind, c_ap_traffic[0..hlen], "quic hp", &.{}, app_rx_hp[0..ap_key_len]);
        @memcpy(app_tx_secret[0..ap_secret_len], s_ap_traffic[0..ap_secret_len]);
        @memcpy(app_rx_secret[0..ap_secret_len], c_ap_traffic[0..ap_secret_len]);

        // 握手完成：若配置了会话票据缓存则签发 NewSessionTicket（1-RTT CRYPTO 流）。
        var ticket_msg: []const u8 = &.{};
        if (self_provider.session_cache) |cache| {
            var ticket_id: [32]u8 = undefined;
            try secure_random.getRandomBytes(&ticket_id);
            var nonce: [8]u8 = undefined;
            try secure_random.getRandomBytes(&nonce);
            var age_buf: [4]u8 = undefined;
            try secure_random.getRandomBytes(&age_buf);
            const age_add = std.mem.readInt(u32, &age_buf, .little);
            var psk: [48]u8 = undefined;
            defer @memset(&psk, 0);
            const psk_len = tls_handshake.deriveResumptionPsk(&hs.keys, &nonce, &psk);
            // RFC 9001 §4.6.1：QUIC 票据 early_data 扩展值固定为 0xffffffff；关闭 0-RTT 或 mTLS 时为 0。
            const max_early: u32 = if (cache.early_data_enabled and !self_provider.client_auth_required)
                SessionCache.quic_early_data_max_advertised
            else
                0;
            cache.issue(&ticket_id, psk[0..psk_len], hs.keys.cipher_suite, max_early, age_add);
            var tbuf: [512]u8 = undefined;
            const tlen = try buildNewSessionTicketMessage(
                &tbuf,
                &ticket_id,
                &nonce,
                SessionCache.session_ticket_lifetime_secs,
                age_add,
                max_early,
            );
            ticket_msg = try allocator.dupe(u8, tbuf[0..tlen]);
        }

        // 注意：不在此处释放握手状态；由 freeFlight 在连接关闭时统一释放。

        // P1-4: 返回协商的实际密码套件，而非硬编码 aes_128_gcm。
        return .{
            .cipher_suite = toQuicCipherSuite(hs.keys.cipher_suite),
            .app_tx_key = app_tx_key,
            .app_tx_iv = app_tx_iv,
            .app_tx_hp = app_tx_hp,
            .app_tx_secret = app_tx_secret,
            .app_rx_key = app_rx_key,
            .app_rx_iv = app_rx_iv,
            .app_rx_hp = app_rx_hp,
            .app_rx_secret = app_rx_secret,
            .new_session_ticket = ticket_msg,
        };
    }

    // ============================================================================
    // 释放
    // ============================================================================

    fn freeFlight(ptr: *anyopaque, allocator: std.mem.Allocator, flight: *tp.ServerFlight) void {
        _ = ptr;
        if (flight.server_hello.len > 0) allocator.free(flight.server_hello);
        if (flight.handshake_flight.len > 0) allocator.free(flight.handshake_flight);
        if (flight.state) |st| {
            const hs: *HandshakeState = @ptrCast(@alignCast(st));
            hs.deinit(allocator);
        }
        // hs_tx_key 等指向栈内数组，无需释放
        flight.server_hello = &.{};
        flight.handshake_flight = &.{};
        flight.state = null;
    }

    fn freeSecrets(ptr: *anyopaque, allocator: std.mem.Allocator, secrets: *tp.AppSecrets) void {
        _ = ptr;
        if (secrets.new_session_ticket.len > 0) {
            allocator.free(secrets.new_session_ticket);
            secrets.new_session_ticket = &.{};
        }
    }
};

// ============================================================================
// P1-3 盲区确定性单测：QUIC TLS 握手 provider 端到端冒烟
// ============================================================================

fn p13BuildTestClientHello(buf: []u8, alpn_list: []const u8) usize {
    // 与 tls_handshake.zig 门禁测试同款最小 ClientHello：
    // 0x1301/0x1302 套件 + X25519 key_share，可选 ALPN，无 quic_tp 扩展。
    var n: usize = 0;
    buf[0] = 0x01; // ClientHello
    n = 4;
    buf[n] = 0x03;
    buf[n + 1] = 0x03;
    n += 2;
    @memset(buf[n .. n + 32], 0x42); // random
    n += 32;
    buf[n] = 32; // session id
    n += 1;
    @memset(buf[n .. n + 32], 0x01);
    n += 32;
    std.mem.writeInt(u16, buf[n..][0..2], 4, .big); // cipher suites
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 0x1301, .big);
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 0x1302, .big);
    n += 2;
    buf[n] = 1; // compression methods
    n += 1;
    buf[n] = 0;
    n += 1;
    const ext_len_offset = n;
    n += 2;
    const ext_start = n;
    std.mem.writeInt(u16, buf[n..][0..2], 0x000d, .big);
    std.mem.writeInt(u16, buf[n + 2 ..][0..2], 4, .big);
    std.mem.writeInt(u16, buf[n + 4 ..][0..2], 2, .big);
    std.mem.writeInt(u16, buf[n + 6 ..][0..2], 0x0403, .big);
    n += 8;
    std.mem.writeInt(u16, buf[n..][0..2], 0x002b, .big); // supported_versions
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 3, .big);
    n += 2;
    buf[n] = 2;
    n += 1;
    std.mem.writeInt(u16, buf[n..][0..2], 0x0304, .big);
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 0x0033, .big); // key_share
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 2 + 2 + 2 + 32, .big);
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 2 + 2 + 32, .big);
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 0x001d, .big);
    n += 2;
    std.mem.writeInt(u16, buf[n..][0..2], 32, .big);
    n += 2;
    @memset(buf[n .. n + 32], 0x99);
    n += 32;
    if (alpn_list.len > 0) {
        std.mem.writeInt(u16, buf[n..][0..2], 0x0010, .big);
        n += 2;
        std.mem.writeInt(u16, buf[n..][0..2], @intCast(2 + alpn_list.len), .big);
        n += 2;
        std.mem.writeInt(u16, buf[n..][0..2], @intCast(alpn_list.len), .big);
        n += 2;
        @memcpy(buf[n..][0..alpn_list.len], alpn_list);
        n += alpn_list.len;
    }
    std.mem.writeInt(u16, buf[ext_len_offset..][0..2], @intCast(n - ext_start), .big);
    const body_len = n - 4;
    buf[1] = @intCast((body_len >> 16) & 0xFF);
    buf[2] = @intCast((body_len >> 8) & 0xFF);
    buf[3] = @intCast(body_len & 0xFF);
    return n;
}

test "P1-3: quic tls provider processClientHello end-to-end smoke" {
    const testing = std.testing;
    var provider = try QuicTlsHandshakeProvider.create(testing.allocator);
    defer provider.destroy();

    var ch_buf: [256]u8 = undefined;
    const ch_len = p13BuildTestClientHello(&ch_buf, &.{ 2, 'h', '2', 2, 'h', '3' });
    const transport_params: []const u8 = &.{};
    // create() 返回堆指针：opaque 指针即 provider 本身（&provider 会形成指针的指针）。
    const self_ptr: *anyopaque = @ptrCast(provider);

    // 非法首字节（非 ClientHello）必须 fail-closed。
    var bad: [40]u8 = [_]u8{0} ** 40;
    bad[0] = 0x02;
    try testing.expectError(
        error.NotClientHello,
        QuicTlsHandshakeProvider.processClientHello(self_ptr, testing.allocator, bad[0..], transport_params),
    );

    var flight = try QuicTlsHandshakeProvider.processClientHello(
        self_ptr,
        testing.allocator,
        ch_buf[0..ch_len],
        transport_params,
    );
    defer QuicTlsHandshakeProvider.freeFlight(self_ptr, testing.allocator, &flight);

    // ServerHello 为原始握手消息（无记录层）：type 0x02。
    try testing.expectEqual(@as(u8, 0x02), flight.server_hello[0]);
    // 后续飞行以 EncryptedExtensions(0x08) 开头。
    try testing.expectEqual(@as(u8, 0x08), flight.handshake_flight[0]);
    try testing.expectEqualSlices(u8, &.{ 0, 0x10, 0, 5, 0, 3, 2, 'h', '3' }, flight.handshake_flight[6..15]);
    try testing.expect(flight.handshake_flight.len > 0);
    try testing.expectEqual(tp.CipherSuite.aes_128_gcm, flight.cipher_suite);
    try testing.expect(flight.state != null);

    // 握手密钥已实际派生（非全零），且收发密钥不同。
    var tx_diff: u8 = 0;
    for (flight.hs_tx_key) |k| tx_diff |= k;
    try testing.expect(tx_diff != 0);
    var rx_diff: u8 = 0;
    for (flight.hs_rx_key) |k| rx_diff |= k;
    try testing.expect(rx_diff != 0);
    try testing.expect(!std.mem.eql(u8, &flight.hs_tx_key, &flight.hs_rx_key));

    // ClientHello 未携带 0x0039 扩展 → 无客户端传输参数记录。
    try testing.expectEqual(@as(?[]const u8, null), flight.client_transport_params);
}

test "quic_tls_handshake: quic tls provider rejects absent, non-h3 and malformed ALPN" {
    const testing = std.testing;
    var provider = try QuicTlsHandshakeProvider.create(testing.allocator);
    defer provider.destroy();
    const self_ptr: *anyopaque = @ptrCast(provider);
    var ch_buf: [256]u8 = undefined;
    const offers = [_][]const u8{
        &.{},
        &.{ 2, 'h', '2' },
        &.{ 2, 'h', '3', 5, 'x' },
        &.{ 2, 'h', '3', 0 },
    };
    for (offers) |offer| {
        const ch_len = p13BuildTestClientHello(&ch_buf, offer);
        try testing.expectError(
            error.NoApplicationProtocol,
            QuicTlsHandshakeProvider.processClientHello(self_ptr, testing.allocator, ch_buf[0..ch_len], &.{}),
        );
    }
}

test "P1-3: quic tls provider processClientFinished rejects malformed verify data" {
    const testing = std.testing;
    var provider = try QuicTlsHandshakeProvider.create(testing.allocator);
    defer provider.destroy();

    var ch_buf: [256]u8 = undefined;
    const ch_len = p13BuildTestClientHello(&ch_buf, &.{ 2, 'h', '3' });
    // create() 返回堆指针：opaque 指针即 provider 本身（&provider 会形成指针的指针）。
    const self_ptr: *anyopaque = @ptrCast(provider);

    var flight = try QuicTlsHandshakeProvider.processClientHello(
        self_ptr,
        testing.allocator,
        ch_buf[0..ch_len],
        &.{},
    );
    defer QuicTlsHandshakeProvider.freeFlight(self_ptr, testing.allocator, &flight);

    // 过短 Finished。
    try testing.expectError(
        error.FinishedTooShort,
        QuicTlsHandshakeProvider.processClientFinished(self_ptr, testing.allocator, flight.state.?, &.{ 0x14, 0x00, 0x00 }),
    );
    // 类型不是 0x14。
    var not_fin: [36]u8 = [_]u8{0x16} ** 36;
    not_fin[1] = 0;
    not_fin[2] = 0;
    not_fin[3] = 32;
    try testing.expectError(
        error.NotFinishedMsg,
        QuicTlsHandshakeProvider.processClientFinished(self_ptr, testing.allocator, flight.state.?, not_fin[0..]),
    );
    // 长度字段与 SHA-256 verify_data 不符。
    var bad_len: [36]u8 = [_]u8{0x14} ** 36;
    bad_len[1] = 0;
    bad_len[2] = 0;
    bad_len[3] = 16;
    try testing.expectError(
        error.FinishedBadLength,
        QuicTlsHandshakeProvider.processClientFinished(self_ptr, testing.allocator, flight.state.?, bad_len[0..]),
    );
}

test "quic_tls_handshake: QUIC TLS emits each configured certificate as a CertificateEntry" {
    const t = std.testing;
    const cert = &tls_handshake.DEFAULT_CERT_DER;
    const chain = [_][]const u8{ cert, cert };
    const provider = try QuicTlsHandshakeProvider.createWithValidatedCertificateChain(t.allocator, &chain, tls_handshake.DEFAULT_KEY_SCALAR);
    defer provider.destroy();
    var ch_buf: [256]u8 = undefined;
    const ch_len = p13BuildTestClientHello(&ch_buf, &.{ 2, 'h', '3' });
    const ptr: *anyopaque = @ptrCast(provider);
    var flight = try QuicTlsHandshakeProvider.processClientHello(ptr, t.allocator, ch_buf[0..ch_len], &.{});
    defer QuicTlsHandshakeProvider.freeFlight(ptr, t.allocator, &flight);
    const bytes = flight.handshake_flight;
    const ee_len = (@as(usize, bytes[1]) << 16) | (@as(usize, bytes[2]) << 8) | bytes[3];
    var pos = 4 + ee_len;
    try t.expectEqual(@as(u8, 0x0b), bytes[pos]);
    pos += 5; // handshake header and empty request context
    const list_len = (@as(usize, bytes[pos]) << 16) | (@as(usize, bytes[pos + 1]) << 8) | bytes[pos + 2];
    pos += 3;
    try t.expectEqual(2 * (cert.len + 5), list_len);
    for (chain) |expected| {
        const len = (@as(usize, bytes[pos]) << 16) | (@as(usize, bytes[pos + 1]) << 8) | bytes[pos + 2];
        pos += 3;
        try t.expectEqual(expected.len, len);
        try t.expectEqualSlices(u8, expected, bytes[pos..][0..len]);
        pos += len;
        try t.expectEqualSlices(u8, &.{ 0, 0 }, bytes[pos..][0..2]);
        pos += 2;
    }
    try t.expectError(error.InvalidCertificateChain, QuicTlsHandshakeProvider.createWithValidatedCertificateChain(t.allocator, &.{}, tls_handshake.DEFAULT_KEY_SCALAR));
}

test "quic_tls_handshake: QUIC TLS requires the offered P-256 signature scheme" {
    const t = std.testing;
    var ch: [256]u8 = undefined;
    const len = p13BuildTestClientHello(&ch, &.{ 2, 'h', '3' });
    const marker = [_]u8{ 0, 13, 0, 4, 0, 2, 4, 3 };
    const pos = std.mem.indexOf(u8, ch[0..len], &marker).?;
    try t.expect(QuicTlsHandshakeProvider.clientOffersP256(ch[0..len]));
    ch[pos + 6] = 8;
    ch[pos + 7] = 4; // rsa_pss_rsae_sha256 alone
    try t.expect(!QuicTlsHandshakeProvider.clientOffersP256(ch[0..len]));
    const provider = try QuicTlsHandshakeProvider.create(t.allocator);
    defer provider.destroy();
    const ptr: *anyopaque = @ptrCast(provider);
    try t.expectError(error.NoSupportedSignatureAlgorithm, QuicTlsHandshakeProvider.processClientHello(ptr, t.allocator, ch[0..len], &.{}));
    ch[pos + 5] = 1; // malformed odd-length signature vector
    try t.expect(!QuicTlsHandshakeProvider.clientOffersP256(ch[0..len]));
    ch[pos + 1] = 0xfe; // extension absent
    try t.expect(!QuicTlsHandshakeProvider.clientOffersP256(ch[0..len]));
}

test "quic session cache: ticket single-use, early data config and replay rejection" {
    const cache = try SessionCache.create(std.testing.allocator);
    defer cache.destroy();

    cache.configureEarlyData(true, 4096);
    try std.testing.expect(cache.early_data_enabled);
    try std.testing.expectEqual(@as(u32, 4096), cache.max_early_data);

    const id = [_]u8{0xAB} ** 32;
    const psk = [_]u8{0x11} ** 32;
    cache.issue(&id, &psk, .aes_128_gcm_sha256, SessionCache.quic_early_data_max_advertised, 0x1234);

    const offer = SessionCache.lookupPsk(cache, &id) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u8, 32), offer.psk_len);
    try std.testing.expectEqualSlices(u8, psk[0..32], offer.psk[0..32]);
    try std.testing.expectEqual(SessionCache.quic_early_data_max_advertised, offer.max_early_data);
    try std.testing.expectEqual(@as(u32, 0x1234), offer.ticket_age_add);

    // 票据单次使用：binder 校验通过后立即失效，重放查找不到。
    try std.testing.expect(SessionCache.acceptPsk(cache, &id));
    try std.testing.expect(SessionCache.lookupPsk(cache, &id) == null);
    try std.testing.expect(!SessionCache.acceptPsk(cache, &id));

    // 关闭 early data 后新票据不再开放 0-RTT。
    cache.configureEarlyData(false, 4096);
    try std.testing.expect(!cache.early_data_enabled);
    try std.testing.expectEqual(@as(u32, 0), cache.max_early_data);

    // 非法 identity 长度直接拒绝，不触碰缓存。
    try std.testing.expect(SessionCache.lookupPsk(cache, id[0..31]) == null);
    try std.testing.expect(!SessionCache.acceptPsk(cache, id[0..31]));
}

test "quic client/server: NewSessionTicket issued and PSK resumption handshake completes" {
    const testing = std.testing;
    const QuicClientTls = zlquic.client_tls.QuicClientTls;

    var cache = try SessionCache.create(testing.allocator);
    defer cache.destroy();
    cache.configureEarlyData(true, 4096);

    var provider = try QuicTlsHandshakeProvider.create(testing.allocator);
    defer provider.destroy();
    provider.attachSessionCache(cache);
    const self_ptr: *anyopaque = @ptrCast(provider);
    const tls_prov = provider.provider();

    // 首次完整握手：签发 NewSessionTicket。
    var client1 = try QuicClientTls.init(testing.io, testing.allocator, null, false);
    client1.alpn = "h3";
    var ch1_buf: [4096]u8 = undefined;
    const ch1_len = try client1.buildClientHello(&ch1_buf, "localhost", &.{});
    try testing.expect(!client1.offered_psk_valid);
    var flight1 = try QuicTlsHandshakeProvider.processClientHello(self_ptr, testing.allocator, ch1_buf[0..ch1_len], &.{});
    defer QuicTlsHandshakeProvider.freeFlight(self_ptr, testing.allocator, &flight1);
    try client1.processServerHello(flight1.server_hello);
    try testing.expect(!client1.using_psk);
    const cf1 = try client1.processHandshakeFlight(flight1.handshake_flight);
    var app1 = try QuicTlsHandshakeProvider.processClientFinished(self_ptr, testing.allocator, flight1.state.?, cf1);
    defer tls_prov.freeSecrets(testing.allocator, &app1);
    try testing.expect(app1.new_session_ticket.len > 0);
    var ticket_buf: [2048]u8 = undefined;
    const ticket_len = app1.new_session_ticket.len;
    try testing.expect(ticket_len <= ticket_buf.len);
    @memcpy(ticket_buf[0..ticket_len], app1.new_session_ticket);

    try client1.processPostHandshakeCrypto(ticket_buf[0..ticket_len]);
    try testing.expect(client1.hasUsableTicket());

    // 第二次握手：ClientHello 携带 PSK，服务端选 PSK 并省略 Certificate。
    var client2 = try QuicClientTls.init(testing.io, testing.allocator, null, false);
    client2.alpn = "h3";
    client2.enable_early_data = true;
    client2.session_ticket = client1.session_ticket;
    var ch2_buf: [4096]u8 = undefined;
    const ch2_len = try client2.buildClientHello(&ch2_buf, "localhost", &.{});
    try testing.expect(client2.offered_psk_valid);
    var flight2 = try QuicTlsHandshakeProvider.processClientHello(self_ptr, testing.allocator, ch2_buf[0..ch2_len], &.{});
    defer QuicTlsHandshakeProvider.freeFlight(self_ptr, testing.allocator, &flight2);
    // ServerHello 必须带 pre_shared_key（0x0029 selected_identity=0）。
    try testing.expect(std.mem.indexOf(u8, flight2.server_hello, &.{ 0x00, 0x29, 0x00, 0x02, 0x00, 0x00 }) != null);
    try testing.expect(flight2.early_data_accepted);
    try client2.processServerHello(flight2.server_hello);
    try testing.expect(client2.using_psk);
    const cf2 = try client2.processHandshakeFlight(flight2.handshake_flight);
    try testing.expect(client2.early_data_accepted);
    var app2 = try QuicTlsHandshakeProvider.processClientFinished(self_ptr, testing.allocator, flight2.state.?, cf2);
    defer tls_prov.freeSecrets(testing.allocator, &app2);

    // 双方派生的握手流量密钥一致（方向相反）。
    try testing.expectEqualSlices(u8, flight2.hs_tx_key[0..16], client2.hs_rx.key[0..16]);
    try testing.expectEqualSlices(u8, flight2.hs_rx_key[0..16], client2.hs_tx.key[0..16]);
    // 0-RTT：客户端 early tx 与服务器 early rx 一致。
    try testing.expectEqualSlices(u8, flight2.early_rx_key[0..16], &client2.early_tx.key);
    try testing.expectEqualSlices(u8, flight2.early_rx_iv[0..12], &client2.early_tx.iv);
    try testing.expectEqualSlices(u8, flight2.early_rx_hp[0..16], &client2.early_tx.hp);
}
