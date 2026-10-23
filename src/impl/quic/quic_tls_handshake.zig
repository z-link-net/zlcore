// impl/quic/quic_tls_handshake.zig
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
const tls = std.crypto.tls;
const Sha256 = crypto.hash.sha2.Sha256;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const X25519 = crypto.dh.X25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;

const tls_handshake = @import("../tls/tls_handshake.zig");
const secure_random = @import("../../utils/secure_random.zig");

// 导入 zlquic 的 TlsHandshakeProvider 接口定义
const zlquic = @import("zlquic");
const tp = zlquic.tls_provider;

/// QUIC TLS 握手提供者 — 基于 zlcore 的 TLS 1.3 原语实现
pub const QuicTlsHandshakeProvider = struct {
    allocator: std.mem.Allocator,
    creds: ?tls_handshake.CertificateCredentials = null,

    pub fn create(allocator: std.mem.Allocator) !*QuicTlsHandshakeProvider {
        const self = try allocator.create(QuicTlsHandshakeProvider);
        const creds = tls_handshake.getDefaultCredentials() catch null;
        self.* = .{ .allocator = allocator, .creds = creds };
        return self;
    }

    pub fn destroy(self: *QuicTlsHandshakeProvider) void {
        if (self.creds) |*c| c.deinit();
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

    // === 握手状态（跨 CRYPTO 帧，由 ServerFlight.state 持有） ===

    const HandshakeState = struct {
        keys: tls_handshake.HandshakeKeys = .{},

        // 握手层密钥材料（原始字节，QUIC 标签）
        s_hs_traffic: [32]u8 = [_]u8{0} ** 32,
        c_hs_traffic: [32]u8 = [_]u8{0} ** 32,
        c_finished_key: [32]u8 = [_]u8{0} ** 32,
        master_secret: [32]u8 = [_]u8{0} ** 32,
        handshake_secret: [32]u8 = [_]u8{0} ** 32,
        empty_hash: [32]u8 = [_]u8{0} ** 32,
        transcript_after_sf: [32]u8 = [_]u8{0} ** 32,

        fn deinit(self: *HandshakeState, allocator: std.mem.Allocator) void {
            allocator.destroy(self);
        }
    };

    // === ClientHello 处理 ===

    fn processClientHello(
        ptr: *anyopaque,
        allocator: std.mem.Allocator,
        ch_data: []const u8,
        transport_params: []const u8,
    ) anyerror!tp.ServerFlight {
        const self_provider: *QuicTlsHandshakeProvider = @ptrCast(@alignCast(ptr));

        // 分配并初始化握手状态
        const state = try allocator.create(HandshakeState);
        errdefer allocator.destroy(state);
        state.* = .{};
        try tls_handshake.processClientHello(&state.keys, ch_data);
        // 本文件的全套 KDF/Finished 固定为 SHA-256 + 16B 密钥；
        // 若协商出 0x1302(AES-256-GCM-SHA384) 会派生出错误密钥，必须 fail-closed。
        switch (state.keys.cipher_suite) {
            .aes_128_gcm_sha256, .mlkem768_x25519_sha256 => {},
            else => return error.UnsupportedCipherSuite,
        }

        var fallback_creds: ?tls_handshake.CertificateCredentials = null;
        defer if (fallback_creds) |*fc| fc.deinit();
        const creds = if (self_provider.creds) |*c| c else blk: {
            fallback_creds = try tls_handshake.getDefaultCredentials();
            break :blk &fallback_creds.?;
        };

        var sh_buf: [512]u8 = undefined;
        var tx_p: usize = 0;

        // === ServerHello (原始握手消息，无记录层) ===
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

        // supported_versions (0x002b) -> TLS 1.3 (0x0304)
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x002b, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 2, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x0304, .big);
        tx_p += 2;

        // key_share (0x0033) -> X25519 (0x001d), 32 bytes
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x0033, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 4 + 32, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 0x001d, .big);
        tx_p += 2;
        std.mem.writeInt(u16, sh_buf[tx_p..][0..2], 32, .big);
        tx_p += 2;
        @memcpy(sh_buf[tx_p..][0..32], &state.keys.server_x25519_public);
        tx_p += 32;

        const sh_ext_len = tx_p - sh_ext_start;
        std.mem.writeInt(u16, sh_buf[sh_ext_len_pos..][0..2], @intCast(sh_ext_len), .big);

        const sh_hs_len = tx_p - sh_hs_len_pos - 3;
        sh_buf[sh_hs_len_pos] = @intCast((sh_hs_len >> 16) & 0xff);
        sh_buf[sh_hs_len_pos + 1] = @intCast((sh_hs_len >> 8) & 0xff);
        sh_buf[sh_hs_len_pos + 2] = @intCast(sh_hs_len & 0xff);

        // 累积 Transcript: ServerHello（含 4 字节 handshake header，与 ClientHello/EE/Cert 一致）
        state.keys.transcript.update(sh_buf[0..tx_p]);

        const server_hello = try allocator.dupe(u8, sh_buf[0..tx_p]);
        errdefer allocator.free(server_hello);

        // === 派生 Handshake Secrets (RFC 8446 §7.1) ===
        var zero_32 = [_]u8{0} ** 32;
        const early_secret = HkdfSha256.extract(&zero_32, &zero_32);
        Sha256.hash(&.{}, &state.empty_hash, .{});
        const derived_secret = tls.hkdfExpandLabel(HkdfSha256, early_secret, "derived", &state.empty_hash, 32);
        state.handshake_secret = HkdfSha256.extract(&derived_secret, &state.keys.shared_secret);

        var transcript_ch_sh: [32]u8 = undefined;
        var t_snapshot = state.keys.transcript;
        t_snapshot.final(&transcript_ch_sh);

        state.s_hs_traffic = tls.hkdfExpandLabel(HkdfSha256, state.handshake_secret, "s hs traffic", &transcript_ch_sh, 32);
        state.c_hs_traffic = tls.hkdfExpandLabel(HkdfSha256, state.handshake_secret, "c hs traffic", &transcript_ch_sh, 32);
        // RFC 8446 §7.1: finished_key = HKDF-Expand-Label(BaseKey, "finished", "", Hash.length)
        // server Finished 的 BaseKey 是 server_handshake_traffic_secret；client Finished 是 client_handshake_traffic_secret。
        const s_finished_key = tls.hkdfExpandLabel(HkdfSha256, state.s_hs_traffic, "finished", &.{}, 32);
        state.c_finished_key = tls.hkdfExpandLabel(HkdfSha256, state.c_hs_traffic, "finished", &.{}, 32);

        // === 构建 HANDSHAKE 级飞行 (EE + Cert + CV + Finished) 原始握手消息 ===
        var flight_buf: [4096]u8 = undefined;
        var fp: usize = 0;

        // 1. EncryptedExtensions (0x08)
        const ee_start = fp;
        flight_buf[fp] = 0x08;
        fp += 4; // reserve 3 bytes len

        // extensions list length = ALPN ext(2+2+2+1+proto_len) + transport_params ext(2+2+len)
        const tp_len: u16 = @intCast(transport_params.len);
        const alpn_proto: []const u8 = switch (state.keys.negotiated_alpn) {
            .h3 => "h3",
            .h2 => "h2",
            .http_1_1 => "http/1.1",
            .none => "h3", // QUIC 默认使用 h3
        };
        const alpn_total: u16 = @intCast(@as(u16, 2 + 2 + 2 + 1) + alpn_proto.len);
        std.mem.writeInt(u16, flight_buf[fp..][0..2], alpn_total + @as(u16, 2 + 2) + tp_len, .big);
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

        // quic_transport_parameters (0x0039)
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

        // 2. Certificate (0x0b)
        const cert_start = fp;
        flight_buf[fp] = 0x0b;
        fp += 4;
        flight_buf[fp] = 0x00; // request_context len = 0
        fp += 1;

        const cert_list_len_pos = fp;
        fp += 3;
        const cert_list_start = fp;

        const cert_entry_len_pos = fp;
        fp += 3;
        @memcpy(flight_buf[fp..][0..creds.cert_der.len], creds.cert_der);
        fp += creds.cert_der.len;

        flight_buf[cert_entry_len_pos] = @intCast((creds.cert_der.len >> 16) & 0xff);
        flight_buf[cert_entry_len_pos + 1] = @intCast((creds.cert_der.len >> 8) & 0xff);
        flight_buf[cert_entry_len_pos + 2] = @intCast(creds.cert_der.len & 0xff);

        // cert entry extensions length = 0
        std.mem.writeInt(u16, flight_buf[fp..][0..2], 0, .big);
        fp += 2;

        const cert_list_len = fp - cert_list_start;
        flight_buf[cert_list_len_pos] = @intCast((cert_list_len >> 16) & 0xff);
        flight_buf[cert_list_len_pos + 1] = @intCast((cert_list_len >> 8) & 0xff);
        flight_buf[cert_list_len_pos + 2] = @intCast(cert_list_len & 0xff);

        const cert_msg_len = fp - cert_start - 4;
        flight_buf[cert_start + 1] = @intCast((cert_msg_len >> 16) & 0xff);
        flight_buf[cert_start + 2] = @intCast((cert_msg_len >> 8) & 0xff);
        flight_buf[cert_start + 3] = @intCast(cert_msg_len & 0xff);
        state.keys.transcript.update(flight_buf[cert_start..fp]);

        // 3. CertificateVerify (0x0f)
        var t_cv = state.keys.transcript;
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

        const cv_start = fp;
        flight_buf[fp] = 0x0f;
        fp += 4;

        std.mem.writeInt(u16, flight_buf[fp..][0..2], 0x0403, .big); // ecdsa_secp256r1_sha256
        fp += 2;
        std.mem.writeInt(u16, flight_buf[fp..][0..2], @intCast(sig_der.len), .big);
        fp += 2;
        @memcpy(flight_buf[fp..][0..sig_der.len], sig_der);
        fp += sig_der.len;

        const cv_body_len = fp - cv_start - 4;
        flight_buf[cv_start + 1] = @intCast((cv_body_len >> 16) & 0xff);
        flight_buf[cv_start + 2] = @intCast((cv_body_len >> 8) & 0xff);
        flight_buf[cv_start + 3] = @intCast(cv_body_len & 0xff);
        state.keys.transcript.update(flight_buf[cv_start..fp]);

        // 4. Server Finished (0x14)
        var t_sf = state.keys.transcript;
        var sf_hash: [32]u8 = undefined;
        t_sf.final(&sf_hash);

        var sf_verify: [32]u8 = undefined;
        HmacSha256.create(&sf_verify, &sf_hash, &s_finished_key);

        const sf_start = fp;
        flight_buf[fp] = 0x14;
        flight_buf[fp + 1] = 0x00;
        flight_buf[fp + 2] = 0x00;
        flight_buf[fp + 3] = 0x20;
        fp += 4;
        @memcpy(flight_buf[fp..][0..32], &sf_verify);
        fp += 32;
        state.keys.transcript.update(flight_buf[sf_start..fp]);

        // 锁定 Client Finished 验证摘要
        var t_after_sf = state.keys.transcript;
        t_after_sf.final(&state.transcript_after_sf);

        // === 派生 1-RTT Master Secret (RFC 8446 §7.1) ===
        const derived_hs = tls.hkdfExpandLabel(HkdfSha256, state.handshake_secret, "derived", &state.empty_hash, 32);
        state.master_secret = HkdfSha256.extract(&derived_hs, &zero_32);

        // === QUIC 握手数据面密钥（"quic key"/"quic iv"/"quic hp"）===
        // 手写实现目前锁 TLS_AKE_WITH_AES_128_GCM_SHA256（HKDF-SHA256 + 16B key/hp），
        // 数组容量按最长套件（AES-256/ChaCha20）扩到 32B；有效 16B 前缀写入，剩余清零。
        // 未来 zlcore 支持 AES-256-GCM/ChaCha20 时，只需切换 hash 分支与 length 常量，
        // 并把 cipher_suite 字段填成对应 enum。
        const hs_key_len: usize = 16; // 与 cipher_suite=.aes_128_gcm 的 keyLen 一致
        var hs_tx_key: [32]u8 = [_]u8{0} ** 32;
        var hs_tx_iv: [12]u8 = undefined;
        var hs_tx_hp: [32]u8 = [_]u8{0} ** 32;
        var hs_rx_key: [32]u8 = [_]u8{0} ** 32;
        var hs_rx_iv: [12]u8 = undefined;
        var hs_rx_hp: [32]u8 = [_]u8{0} ** 32;
        @memcpy(hs_tx_key[0..hs_key_len], &tls.hkdfExpandLabel(HkdfSha256, state.s_hs_traffic, "quic key", &.{}, hs_key_len));
        hs_tx_iv = tls.hkdfExpandLabel(HkdfSha256, state.s_hs_traffic, "quic iv", &.{}, 12);
        @memcpy(hs_tx_hp[0..hs_key_len], &tls.hkdfExpandLabel(HkdfSha256, state.s_hs_traffic, "quic hp", &.{}, hs_key_len));
        @memcpy(hs_rx_key[0..hs_key_len], &tls.hkdfExpandLabel(HkdfSha256, state.c_hs_traffic, "quic key", &.{}, hs_key_len));
        hs_rx_iv = tls.hkdfExpandLabel(HkdfSha256, state.c_hs_traffic, "quic iv", &.{}, 12);
        @memcpy(hs_rx_hp[0..hs_key_len], &tls.hkdfExpandLabel(HkdfSha256, state.c_hs_traffic, "quic hp", &.{}, hs_key_len));

        const handshake_flight = try allocator.dupe(u8, flight_buf[0..fp]);

        return .{
            .server_hello = server_hello,
            .handshake_flight = handshake_flight,
            .cipher_suite = .aes_128_gcm,
            .hs_tx_key = hs_tx_key,
            .hs_tx_iv = hs_tx_iv,
            .hs_tx_hp = hs_tx_hp,
            .hs_rx_key = hs_rx_key,
            .hs_rx_iv = hs_rx_iv,
            .hs_rx_hp = hs_rx_hp,
            .state = @ptrCast(state),
            .client_transport_params = state.keys.client_transport_params,
        };
    }

    // === Client Finished 验证 + 1-RTT 密钥派生 ===

    fn processClientFinished(
        ptr: *anyopaque,
        _: std.mem.Allocator,
        state: *anyopaque,
        finished_data: []const u8,
    ) anyerror!tp.AppSecrets {
        _ = ptr;
        const hs: *HandshakeState = @ptrCast(@alignCast(state));

        // 解析客户端 Finished（原始握手消息 0x14 + 3-byte len + 32-byte verify_data）
        if (finished_data.len < 4 + 32) return error.FinishedTooShort;
        if (finished_data[0] != 0x14) return error.NotFinishedMsg;
        const fin_len = (@as(usize, finished_data[1]) << 16) | (@as(usize, finished_data[2]) << 8) | finished_data[3];
        if (fin_len != 32 or finished_data.len < 4 + 32) return error.FinishedBadLength;

        // 验证 verify_data = HMAC-SHA256(transcript_after_sf, c_finished_key)
        var expected_verify: [32]u8 = undefined;
        HmacSha256.create(&expected_verify, &hs.transcript_after_sf, &hs.c_finished_key);
        if (!std.mem.eql(u8, finished_data[4..36], &expected_verify)) {
            return error.ClientVerifyDataMismatch;
        }

        // 派生 1-RTT 应用流量密钥 (RFC 8446 §7.1 & RFC 9001 §5.1)
        // RFC 8446 §7.1 规范：
        // client_application_traffic_secret_0 = Derive-Secret(Master Secret, "c ap traffic", ClientHello...server Finished)
        // server_application_traffic_secret_0 = Derive-Secret(Master Secret, "s ap traffic", ClientHello...server Finished)
        // 两者均使用 Server Finished 后的摘要 hs.transcript_after_sf
        const c_ap_traffic = tls.hkdfExpandLabel(HkdfSha256, hs.master_secret, "c ap traffic", &hs.transcript_after_sf, 32);
        const s_ap_traffic = tls.hkdfExpandLabel(HkdfSha256, hs.master_secret, "s ap traffic", &hs.transcript_after_sf, 32);

        // 手写实现目前锁 AES-128-GCM/SHA-256：app key/hp 有效 16B、app_secret 有效 32B；
        // 数组容量按最长套件预留（key/hp 32B，secret 48B），剩余字节清零。
        const ap_key_len: usize = 16;
        const ap_secret_len: usize = 32;
        var app_tx_key: [32]u8 = [_]u8{0} ** 32;
        var app_tx_iv: [12]u8 = undefined;
        var app_tx_hp: [32]u8 = [_]u8{0} ** 32;
        var app_tx_secret: [48]u8 = [_]u8{0} ** 48;
        var app_rx_key: [32]u8 = [_]u8{0} ** 32;
        var app_rx_iv: [12]u8 = undefined;
        var app_rx_hp: [32]u8 = [_]u8{0} ** 32;
        var app_rx_secret: [48]u8 = [_]u8{0} ** 48;
        @memcpy(app_tx_key[0..ap_key_len], &tls.hkdfExpandLabel(HkdfSha256, s_ap_traffic, "quic key", &.{}, ap_key_len));
        app_tx_iv = tls.hkdfExpandLabel(HkdfSha256, s_ap_traffic, "quic iv", &.{}, 12);
        @memcpy(app_tx_hp[0..ap_key_len], &tls.hkdfExpandLabel(HkdfSha256, s_ap_traffic, "quic hp", &.{}, ap_key_len));
        @memcpy(app_rx_key[0..ap_key_len], &tls.hkdfExpandLabel(HkdfSha256, c_ap_traffic, "quic key", &.{}, ap_key_len));
        app_rx_iv = tls.hkdfExpandLabel(HkdfSha256, c_ap_traffic, "quic iv", &.{}, 12);
        @memcpy(app_rx_hp[0..ap_key_len], &tls.hkdfExpandLabel(HkdfSha256, c_ap_traffic, "quic hp", &.{}, ap_key_len));
        @memcpy(app_tx_secret[0..ap_secret_len], &s_ap_traffic);
        @memcpy(app_rx_secret[0..ap_secret_len], &c_ap_traffic);

        // 注意：不在此处释放握手状态；由 freeFlight 在连接关闭时统一释放。

        return .{
            .cipher_suite = .aes_128_gcm,
            .app_tx_key = app_tx_key,
            .app_tx_iv = app_tx_iv,
            .app_tx_hp = app_tx_hp,
            .app_tx_secret = app_tx_secret,
            .app_rx_key = app_rx_key,
            .app_rx_iv = app_rx_iv,
            .app_rx_hp = app_rx_hp,
            .app_rx_secret = app_rx_secret,
        };
    }

    // === 释放 ===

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
        _ = allocator;
        _ = secrets;
    }
};
