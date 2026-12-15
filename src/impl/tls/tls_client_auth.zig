//! TLS 1.3 mTLS 服务端支持：CertificateRequest 构建与客户端认证消息校验。
// ============================================================================
// 仅包含 RFC 8446 §4.3.2 / §4.4.2 所需的最小实现：
// - CertificateRequest：空 context + signature_algorithms（不支持 CA 列表）；
// - 客户端 Certificate / CertificateVerify 的解析与证书链校验由后续步骤接入。
// ============================================================================
const std = @import("std");
const tls_handshake = @import("tls_handshake.zig");

const HandshakeKeys = tls_handshake.HandshakeKeys;

/// 服务端愿意接受的客户端签名算法（ECDSA / Ed25519 / RSA PKCS#1 / PSS）。
const client_sig_schemes = [_]u16{
    0x0403, 0x0503, 0x0603, // allow-hardcoded: TLS SignatureScheme 协议常量
    0x0807, // allow-hardcoded: ed25519
    0x0401, 0x0501, 0x0601, // allow-hardcoded: rsa_pkcs1_sha256/384/512
    0x0804, 0x0805, 0x0806, // allow-hardcoded: rsa_pss_rsae_sha256/384/512
    0x0809, 0x080a, 0x080b, // allow-hardcoded: rsa_pss_pss_sha256/384/512
    0x0905, // allow-hardcoded: ML-DSA-65 (experimental)
};

/// 在服务端 EE 之后追加 CertificateRequest 并更新 transcript。
pub fn appendCertificateRequest(keys: *HandshakeKeys, out: []u8, offset: usize) !usize {
    const schemes_len = client_sig_schemes.len * 2;
    const ext_body_len = 2 + schemes_len;
    const ext_len = 4 + ext_body_len;
    const body_len = 1 + 2 + ext_len;
    const msg_len = 4 + body_len;
    if (offset + msg_len > out.len) return error.HandshakeBufferTooSmall;

    var p = offset;
    out[p] = 0x0d; // CertificateRequest
    p += 1;
    out[p] = @intCast((body_len >> 16) & 0xff);
    out[p + 1] = @intCast((body_len >> 8) & 0xff);
    out[p + 2] = @intCast(body_len & 0xff);
    p += 3;
    out[p] = 0; // certificate_request_context 为空（握手内请求）
    p += 1;
    std.mem.writeInt(u16, out[p..][0..2], @intCast(2 + ext_len), .big);
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], 0x000d, .big); // signature_algorithms
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], @intCast(ext_body_len), .big);
    p += 2;
    std.mem.writeInt(u16, out[p..][0..2], @intCast(schemes_len), .big);
    p += 2;
    for (client_sig_schemes) |scheme| {
        std.mem.writeInt(u16, out[p..][0..2], scheme, .big);
        p += 2;
    }
    keys.transcript.update(out[offset..p]);
    return p;
}

test "tls_client_auth: CertificateRequest encodes context and signature schemes" {
    var keys = HandshakeKeys{};
    var out: [128]u8 = undefined;
    const end = try appendCertificateRequest(&keys, &out, 0);
    try std.testing.expect(out[0] == 0x0d);
    const body_len = (@as(usize, out[1]) << 16) | (@as(usize, out[2]) << 8) | out[3];
    try std.testing.expectEqual(end - 4, body_len);
    try std.testing.expectEqual(@as(u8, 0), out[4]);
    const ext_total = std.mem.readInt(u16, out[5..7], .big);
    try std.testing.expectEqual(@as(usize, 5 + ext_total), end);
    try std.testing.expectEqual(@as(u16, 0x000d), std.mem.readInt(u16, out[7..9], .big));
}

const record = @import("tls_record.zig");
const crypto = std.crypto;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const HmacSha384 = crypto.auth.hmac.sha2.HmacSha384;
const peer_verify = @import("zlquic").client_peer_verify;

fn readU24(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 16) | (@as(usize, bytes[1]) << 8) | bytes[2];
}

fn constantTimeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

/// mTLS：解密客户端 Certificate/CertificateVerify/Finished 并完成认证校验。
/// 可重复调用（内部从第一条记录重放）；数据未收齐返回 error.IncompleteRecord。
pub fn verifyClientAuthAndFinished(
    keys: *HandshakeKeys,
    data: []const u8,
    io: std.Io,
    allocator: std.mem.Allocator,
    ca_file: ?[]const u8,
    trust: ?*const peer_verify.TrustStore,
) !usize {
    var auth: [tls_handshake.MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    var auth_len: usize = 0;
    var pos: usize = 0;
    var seq: u64 = 0;
    const hs_key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    var plain_buf: [tls_handshake.MAX_RECORD_PLAIN + 1]u8 = undefined;

    while (true) {
        while (pos + 5 <= data.len and data[pos] == 0x14) {
            const ccs_len = std.mem.readInt(u16, data[pos + 3 .. pos + 5][0..2], .big);
            if (pos + 5 + ccs_len > data.len) return error.IncompleteRecord;
            pos += 5 + ccs_len;
        }
        if (pos + 5 > data.len) return error.IncompleteRecord;
        if (data[pos] == 0x15) return error.TlsAlert;
        if (data[pos] != 0x17) return error.ExpectedEncryptedRecord;
        const rec_len = std.mem.readInt(u16, data[pos + 3 .. pos + 5][0..2], .big);
        if (data.len < pos + 5 + rec_len) return error.IncompleteRecord;
        const aad = data[pos .. pos + 5];
        const ct = data[pos + 5 .. pos + 5 + rec_len];
        if (ct.len < 16 + 1) return error.RecordTooShort;
        const dec = try record.decryptRecordWithAad(
            keys.cipher_suite,
            keys.handshake_rx_key[0..hs_key_len],
            &keys.handshake_rx_iv,
            seq,
            ct,
            aad,
            &plain_buf,
        );
        seq += 1;
        if (dec.len == 0 or plain_buf[dec.len - 1] != 0x16) return error.InnerTypeNotHandshake;
        const msg = plain_buf[0 .. dec.len - 1];
        if (auth_len + msg.len > auth.len) return error.HandshakeTooLarge;
        @memcpy(auth[auth_len..][0..msg.len], msg);
        auth_len += msg.len;
        pos += 5 + rec_len;
        if (try verifyAuthFlight(keys, auth[0..auth_len], io, allocator, ca_file, trust)) {
            keys.client_finished_processed = true;
            return pos;
        }
    }
}

fn verifyAuthFlight(
    keys: *HandshakeKeys,
    auth: []const u8,
    io: std.Io,
    allocator: std.mem.Allocator,
    ca_file: ?[]const u8,
    trust: ?*const peer_verify.TrustStore,
) !bool {
    if (auth.len < 4) return false;
    if (auth[0] != 0x0b) return error.NotCertificate;
    const cert_len = readU24(auth[1..4]);
    if (auth.len < 4 + cert_len) return false;
    const cert_msg = auth[0 .. 4 + cert_len];
    if (cert_msg[4] != 0) return error.UnsupportedCertificateRequestContext;

    var p = 4 + cert_len;
    if (auth.len < p + 4) return false;
    if (auth[p] != 0x0f) return error.NotCertificateVerify;
    const cv_len = readU24(auth[p + 1 .. p + 4]);
    if (auth.len < p + 4 + cv_len) return false;
    const cv_msg = auth[p .. p + 4 + cv_len];
    p += 4 + cv_len;

    if (auth.len < p + 4) return false;
    if (auth[p] != 0x14) return error.NotFinished;
    const hlen: usize = switch (keys.transcript) {
        .sha256 => 32,
        .sha384 => 48,
    };
    if (readU24(auth[p + 1 .. p + 4]) != hlen) return error.FinishedLengthMismatch;
    if (auth.len < p + 4 + hlen) return false;
    const fin_msg = auth[p .. p + 4 + hlen];

    keys.transcript.update(cert_msg);
    var digest: [48]u8 = undefined;
    keys.transcript.final(&digest);
    if (peer_verify.clientLeafIsMlDsa(cert_msg[4..])) {
        // ML-DSA 锚点不在 X.509 Bundle 信任库内，走 CA 文件路径。
        try peer_verify.verifyClient(io, allocator, ca_file, cert_msg[4..], cv_msg[4..], digest[0..hlen], .{ .allow_mldsa = true });
    } else if (trust) |t| {
        const now = std.Io.Clock.real.now(io);
        const now_sec: i64 = @intCast(@divTrunc(now.nanoseconds, 1_000_000_000));
        try peer_verify.verifyClientTrusted(t, cert_msg[4..], cv_msg[4..], digest[0..hlen], now_sec, .{});
    } else {
        try peer_verify.verifyClient(io, allocator, ca_file, cert_msg[4..], cv_msg[4..], digest[0..hlen], .{});
    }
    keys.transcript.update(cv_msg);

    var fin_digest: [48]u8 = undefined;
    keys.transcript.final(&fin_digest);
    var expected: [48]u8 = undefined;
    switch (keys.transcript) {
        .sha256 => HmacSha256.create(expected[0..32], fin_digest[0..32], keys.c_finished_key[0..32]),
        .sha384 => HmacSha384.create(expected[0..48], fin_digest[0..48], keys.c_finished_key[0..48]),
    }
    if (!constantTimeEql(fin_msg[4..], expected[0..hlen])) return error.ClientVerifyDataMismatch;
    return true;
}

test "tls_client_auth: verify client certificate, CV, and Finished end-to-end" {
    const testing = std.testing;
    const io = std.Io.Threaded.global_single_threaded.io();
    const tls_async = @import("tls_tcp_client_async.zig");
    const tls_cert = @import("tls_cert.zig");

    var client = try tls_async.Client.init(testing.allocator, io, .{ .server_name = "localhost", .verify_tls = false });
    defer client.deinit();
    try client.start("localhost", "");
    const ch_rec = client.pendingOutput();

    var keys = HandshakeKeys{};
    try tls_handshake.processClientHello(&keys, ch_rec[5..]);
    keys.client_auth_required = true;
    var server_flight: [tls_handshake.MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    _ = try tls_handshake.buildServerHelloResponse(&keys, &server_flight);

    var creds = try tls_cert.CertificateCredentials.default();
    defer creds.deinit();
    const ca_path = "zig-test-mtls-ca.pem";
    defer std.Io.Dir.cwd().deleteFile(io, ca_path) catch |err| {
        std.log.debug("mtls test cleanup: {s}", .{@errorName(err)});
    };
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ca_path, .data = tls_cert.DEFAULT_CERT_PEM });

    var auth: [tls_handshake.MAX_RECORD_PLAIN]u8 = undefined;
    var p: usize = 0;
    auth[0] = 0x0b;
    p = 4;
    auth[p] = 0;
    p += 1;
    const list_start = p;
    p += 3;
    const entry_start = p;
    p += 3;
    @memcpy(auth[p..][0..creds.cert_der.len], creds.cert_der);
    p += creds.cert_der.len;
    std.mem.writeInt(u16, auth[p..][0..2], 0, .big);
    p += 2;
    std.mem.writeInt(u24, auth[entry_start..][0..3], @intCast(creds.cert_der.len), .big);
    std.mem.writeInt(u24, auth[list_start..][0..3], @intCast(p - list_start - 3), .big);
    std.mem.writeInt(u24, auth[1..4], @intCast(p - 4), .big);
    const cert_msg = auth[0..p];
    try testing.expectEqual(creds.cert_der.len + 5, std.mem.readInt(u24, auth[list_start..][0..3], .big));
    try testing.expectEqual(creds.cert_der.len, std.mem.readInt(u24, auth[entry_start..][0..3], .big));

    const hlen: usize = switch (keys.transcript) {
        .sha256 => 32,
        .sha384 => 48,
    };
    var t = keys.transcript;
    t.update(cert_msg);
    var cv_digest: [48]u8 = undefined;
    t.final(cv_digest[0..hlen]);
    var to_sign: [64 + 33 + 1 + 48]u8 = undefined;
    @memset(to_sign[0..64], 0x20);
    @memcpy(to_sign[64..97], "TLS 1.3, client CertificateVerify");
    to_sign[97] = 0;
    @memcpy(to_sign[98..][0..hlen], cv_digest[0..hlen]);
    const sig = try creds.sign(to_sign[0 .. 98 + hlen]);

    const cv_start = p;
    auth[p] = 0x0f;
    p += 4;
    std.mem.writeInt(u16, auth[p..][0..2], sig.scheme, .big);
    p += 2;
    std.mem.writeInt(u16, auth[p..][0..2], @intCast(sig.len), .big);
    p += 2;
    @memcpy(auth[p..][0..sig.len], sig.slice());
    p += sig.len;
    std.mem.writeInt(u24, auth[cv_start + 1 ..][0..3], @intCast(p - cv_start - 4), .big);
    const cv_msg = auth[cv_start..p];
    t.update(cv_msg);

    var fin_digest: [48]u8 = undefined;
    t.final(fin_digest[0..hlen]);
    var expected: [48]u8 = undefined;
    switch (keys.transcript) {
        .sha256 => HmacSha256.create(expected[0..32], fin_digest[0..32], keys.c_finished_key[0..32]),
        .sha384 => HmacSha384.create(expected[0..48], fin_digest[0..48], keys.c_finished_key[0..48]),
    }
    const fin_start = p;
    auth[p] = 0x14;
    p += 4;
    @memcpy(auth[p..][0..hlen], expected[0..hlen]);
    p += hlen;
    std.mem.writeInt(u24, auth[fin_start + 1 ..][0..3], @intCast(hlen), .big);

    var wire: [tls_handshake.MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    var wire_len: usize = 0;
    var seq: u64 = 0;
    const hs_key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    const messages = [_][]const u8{ cert_msg, cv_msg, auth[fin_start..p] };
    for (messages) |msg| {
        wire_len += try record.encryptTls13Record(
            keys.cipher_suite,
            keys.handshake_rx_key[0..hs_key_len],
            &keys.handshake_rx_iv,
            seq,
            0x16,
            msg,
            wire[wire_len..],
        );
        seq += 1;
    }

    var trust = try peer_verify.loadTrust(io, testing.allocator, ca_path);
    defer trust.deinit();
    const consumed = try verifyClientAuthAndFinished(&keys, wire[0..wire_len], io, testing.allocator, null, &trust);
    try testing.expectEqual(wire_len, consumed);
    try testing.expect(keys.client_finished_processed);
}

test "tls_client_auth: ML-DSA client certificate authenticates against CA file" {
    const testing = std.testing;
    const io = std.Io.Threaded.global_single_threaded.io();
    const tls_async = @import("tls_tcp_client_async.zig");
    const mldsa_cert = @import("zlquic").mldsa_cert;
    const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;

    var client = try tls_async.Client.init(testing.allocator, io, .{ .server_name = "localhost", .verify_tls = false });
    defer client.deinit();
    try client.start("localhost", "");
    const ch_rec = client.pendingOutput();

    var keys = HandshakeKeys{};
    try tls_handshake.processClientHello(&keys, ch_rec[5..]);
    keys.client_auth_required = true;
    var server_flight: [tls_handshake.MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    _ = try tls_handshake.buildServerHelloResponse(&keys, &server_flight);

    const chain = try mldsa_cert.generateChain(
        testing.allocator,
        [_]u8{0x91} ** 32,
        [_]u8{0x92} ** 32,
        "client-ca",
        "client.example",
        "260101000000Z",
        "300101000000Z",
    );
    defer testing.allocator.free(chain.leaf_cert_der);
    defer testing.allocator.free(chain.ca_cert_der);
    const ca_pem = try mldsa_cert.encodePem(testing.allocator, "CERTIFICATE", chain.ca_cert_der);
    defer testing.allocator.free(ca_pem);
    const ca_path = "zig-test-mtls-mldsa-ca.pem";
    defer std.Io.Dir.cwd().deleteFile(io, ca_path) catch |err| {
        std.log.debug("mtls mldsa test cleanup: {s}", .{@errorName(err)});
    };
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ca_path, .data = ca_pem });

    var auth: [tls_handshake.MAX_RECORD_PLAIN]u8 = undefined;
    var p: usize = 0;
    auth[0] = 0x0b;
    p = 4;
    auth[p] = 0;
    p += 1;
    const list_start = p;
    p += 3;

    const leaf_entry = p;
    p += 3;
    @memcpy(auth[p..][0..chain.leaf_cert_der.len], chain.leaf_cert_der);
    p += chain.leaf_cert_der.len;
    auth[p] = 0;
    auth[p + 1] = 0;
    p += 2;
    std.mem.writeInt(u24, auth[leaf_entry..][0..3], @intCast(chain.leaf_cert_der.len), .big);

    const ca_entry = p;
    p += 3;
    @memcpy(auth[p..][0..chain.ca_cert_der.len], chain.ca_cert_der);
    p += chain.ca_cert_der.len;
    auth[p] = 0;
    auth[p + 1] = 0;
    p += 2;
    std.mem.writeInt(u24, auth[ca_entry..][0..3], @intCast(chain.ca_cert_der.len), .big);

    std.mem.writeInt(u24, auth[list_start..][0..3], @intCast(p - list_start - 3), .big);
    std.mem.writeInt(u24, auth[1..4], @intCast(p - 4), .big);
    const cert_msg = auth[0..p];

    const hlen: usize = switch (keys.transcript) {
        .sha256 => 32,
        .sha384 => 48,
    };
    var t = keys.transcript;
    t.update(cert_msg);
    var cv_digest: [48]u8 = undefined;
    t.final(cv_digest[0..hlen]);
    var to_sign: [64 + 33 + 1 + 48]u8 = undefined;
    @memset(to_sign[0..64], 0x20);
    @memcpy(to_sign[64..97], "TLS 1.3, client CertificateVerify");
    to_sign[97] = 0;
    @memcpy(to_sign[98..][0..hlen], cv_digest[0..hlen]);
    const kp = try MLDSA65.KeyPair.generateDeterministic(chain.leaf_key_seed);
    const sig = try kp.sign(to_sign[0 .. 98 + hlen], null);
    const sig_bytes = sig.toBytes();

    const cv_start = p;
    auth[p] = 0x0f;
    p += 4;
    std.mem.writeInt(u16, auth[p..][0..2], 0x0905, .big);
    p += 2;
    std.mem.writeInt(u16, auth[p..][0..2], @intCast(sig_bytes.len), .big);
    p += 2;
    @memcpy(auth[p..][0..sig_bytes.len], &sig_bytes);
    p += sig_bytes.len;
    std.mem.writeInt(u24, auth[cv_start + 1 ..][0..3], @intCast(p - cv_start - 4), .big);
    const cv_msg = auth[cv_start..p];
    t.update(cv_msg);

    var fin_digest: [48]u8 = undefined;
    t.final(fin_digest[0..hlen]);
    var expected: [48]u8 = undefined;
    switch (keys.transcript) {
        .sha256 => HmacSha256.create(expected[0..32], fin_digest[0..32], keys.c_finished_key[0..32]),
        .sha384 => HmacSha384.create(expected[0..48], fin_digest[0..48], keys.c_finished_key[0..48]),
    }
    const fin_start = p;
    auth[p] = 0x14;
    p += 4;
    @memcpy(auth[p..][0..hlen], expected[0..hlen]);
    p += hlen;
    std.mem.writeInt(u24, auth[fin_start + 1 ..][0..3], @intCast(hlen), .big);

    var wire: [tls_handshake.MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    var wire_len: usize = 0;
    var seq: u64 = 0;
    const hs_key_len: usize = switch (keys.cipher_suite) {
        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        else => 16,
    };
    const messages = [_][]const u8{ cert_msg, cv_msg, auth[fin_start..p] };
    for (messages) |msg| {
        wire_len += try record.encryptTls13Record(
            keys.cipher_suite,
            keys.handshake_rx_key[0..hs_key_len],
            &keys.handshake_rx_iv,
            seq,
            0x16,
            msg,
            wire[wire_len..],
        );
        seq += 1;
    }

    const consumed = try verifyClientAuthAndFinished(&keys, wire[0..wire_len], io, testing.allocator, ca_path, null);
    try testing.expectEqual(wire_len, consumed);
    try testing.expect(keys.client_finished_processed);
}

test "tls_client_auth: async client answers CertificateRequest with configured client certificate" {
    const testing = std.testing;
    const io = std.Io.Threaded.global_single_threaded.io();
    const tls_async = @import("tls_tcp_client_async.zig");
    const tls_cert = @import("tls_cert.zig");

    var creds = try tls_cert.CertificateCredentials.default();
    defer creds.deinit();
    const body = try creds.buildClientCertificateBody(testing.allocator);
    defer testing.allocator.free(body);

    var client = try tls_async.Client.init(testing.allocator, io, .{
        .server_name = "localhost",
        .verify_tls = false,
        .client_auth = creds.clientAuth(body),
    });
    defer client.deinit();
    try client.start("localhost", "");
    const ch = client.pendingOutput();
    const ch_len = ch.len;

    var keys = HandshakeKeys{};
    try tls_handshake.processClientHello(&keys, ch[5..ch_len]);
    keys.client_auth_required = true;
    var server_flight: [tls_handshake.MAX_ENCRYPTED_FLIGHT]u8 = undefined;
    const sf_len = try tls_handshake.buildServerHelloResponse(&keys, &server_flight);

    const ca_path = "zig-test-mtls-client-auth-ca.pem";
    defer std.Io.Dir.cwd().deleteFile(io, ca_path) catch |err| {
        std.log.debug("mtls client-auth test cleanup: {s}", .{@errorName(err)});
    };
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ca_path, .data = tls_cert.DEFAULT_CERT_PEM });

    client.consumeOutput(ch_len);
    try client.feed(server_flight[0..sf_len]);
    try client.pump();
    try testing.expect(client.isEstablished());
    const client_flight = client.pendingOutput();
    try testing.expect(client_flight.len > 36);

    const consumed = try verifyClientAuthAndFinished(&keys, client_flight, io, testing.allocator, ca_path, null);
    try testing.expectEqual(client_flight.len, consumed);
    try testing.expect(keys.client_finished_processed);
}
