//! 纯 Zig TLS 1.3 over TCP 客户端（缓冲驱动，非阻塞）。
// ============================================================================
// 面向事件循环：调用方 feed() 入站密文、pump() 推进状态、drain 出站密文，
// 不持有 socket、不做阻塞读。握手/证书策略与 tls_tcp_client.Client 一致。
// ============================================================================
const std = @import("std");
const zlquic = @import("zlquic");
const record = @import("tls_record.zig");
const tls_handshake = @import("tls_handshake.zig");
const blocking = @import("tls_tcp_client.zig");

const quic_tls = zlquic.client_tls;
pub const TrustStore = zlquic.client_peer_verify.TrustStore;
pub const CertificateCredentials = blocking.CertificateCredentials;
pub const ClientAuth = quic_tls.ClientAuth;
const MAX_RECORD = blocking.MAX_RECORD;
const MAX_HANDSHAKE = blocking.MAX_HANDSHAKE;
const MAX_PLAIN = blocking.MAX_PLAIN;
const CLIENT_PLAIN_CHUNK = blocking.CLIENT_PLAIN_CHUNK;
const tls_suite = blocking.tls_suite;

pub const Config = blocking.Config;

const Phase = enum { idle, wait_server_hello, wait_server_flight, established };

pub const Client = struct {
    allocator: std.mem.Allocator,
    tls: quic_tls.QuicClientTls,
    phase: Phase = .idle,
    in: std.ArrayListUnmanaged(u8) = .empty,
    in_off: usize = 0,
    out: std.ArrayListUnmanaged(u8) = .empty,
    out_off: usize = 0,
    plain: std.ArrayListUnmanaged(u8) = .empty,
    plain_off: usize = 0,
    pending: std.ArrayListUnmanaged(u8) = .empty,
    handshake_buf: [MAX_HANDSHAKE]u8 = undefined,
    handshake_len: usize = 0,
    decrypt_buf: [MAX_PLAIN]u8 = undefined,
    encrypt_buf: [MAX_RECORD]u8 = undefined,
    c_hs_key: [16]u8 = undefined,
    c_hs_iv: [12]u8 = undefined,
    s_hs_key: [16]u8 = undefined,
    s_hs_iv: [12]u8 = undefined,
    c_ap_key: [16]u8 = undefined,
    c_ap_iv: [12]u8 = undefined,
    s_ap_key: [16]u8 = undefined,
    s_ap_iv: [12]u8 = undefined,
    hs_tx_seq: u64 = 0,
    hs_rx_seq: u64 = 0,
    app_tx_seq: u64 = 0,
    app_rx_seq: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, cfg: Config) !Client {
        var self = Client{
            .allocator = allocator,
            .tls = try quic_tls.QuicClientTls.init(io, allocator, cfg.ca_file, cfg.verify_tls),
        };
        self.tls.trust = cfg.trust;
        const alpn = cfg.alpn orelse "";
        self.tls.alpn = if (alpn.len == 0) "doq" else alpn;
        self.tls.include_alpn = alpn.len > 0;
        self.tls.require_transport_params = false;
        self.tls.require_alpn = false;
        self.tls.peer_name = cfg.server_name;
        self.tls.client_auth = cfg.client_auth;
        self.tls.policy = .{
            .min_rsa_bits = cfg.min_rsa_bits,
            .allow_rsa = cfg.allow_rsa,
            .allow_ecdsa = cfg.allow_ecdsa,
            .allow_ed25519 = cfg.allow_ed25519,
            .allow_mldsa = cfg.allow_mldsa,
            .require_ocsp = cfg.require_ocsp,
            .crl_file = cfg.crl_file,
        };
        return self;
    }

    pub fn deinit(self: *Client) void {
        self.in.deinit(self.allocator);
        self.out.deinit(self.allocator);
        self.plain.deinit(self.allocator);
        self.pending.deinit(self.allocator);
    }

    pub fn isEstablished(self: *const Client) bool {
        return self.phase == .established;
    }

    /// 生成 ClientHello 并排队首个请求；请求在握手完成后自动加密排队。
    pub fn start(self: *Client, host: []const u8, request: []const u8) !void {
        var ch: [MAX_PLAIN]u8 = undefined;
        const ch_len = try self.tls.buildClientHello(&ch, host, &.{});
        const total = 5 + ch_len;
        if (total > MAX_RECORD) return error.RecordTooLarge;
        const base = self.out.items.len;
        try self.out.resize(self.allocator, base + total);
        self.out.items[base] = 0x16;
        self.out.items[base + 1] = 0x03;
        self.out.items[base + 2] = 0x03;
        std.mem.writeInt(u16, self.out.items[base + 3 .. base + 5][0..2], @intCast(ch_len), .big);
        @memcpy(self.out.items[base + 5 ..][0..ch_len], ch[0..ch_len]);
        try self.pending.appendSlice(self.allocator, request);
        self.phase = .wait_server_hello;
    }

    pub fn feed(self: *Client, data: []const u8) !void {
        try self.in.appendSlice(self.allocator, data);
    }

    pub fn pendingOutput(self: *const Client) []const u8 {
        return self.out.items[self.out_off..];
    }

    pub fn consumeOutput(self: *Client, n: usize) void {
        self.out_off += @min(n, self.out.items.len - self.out_off);
        self.compactOutput();
    }

    pub fn plaintext(self: *const Client) []const u8 {
        return self.plain.items[self.plain_off..];
    }

    pub fn consumePlaintext(self: *Client, n: usize) void {
        self.plain_off += @min(n, self.plain.items.len - self.plain_off);
        if (self.plain_off == self.plain.items.len) {
            self.plain.clearRetainingCapacity();
            self.plain_off = 0;
        }
    }

    /// 握手前排队、握手后立即加密；用于代理建桥期的抢发/管线化数据。
    pub fn queueApp(self: *Client, data: []const u8) !void {
        if (self.phase == .established) return self.encryptApp(data);
        try self.pending.appendSlice(self.allocator, data);
    }

    /// 握手完成后加密应用数据；可多次调用，输出按记录顺序排队。
    pub fn encryptApp(self: *Client, data: []const u8) !void {
        if (self.phase != .established) return error.NotEstablished;
        var offset: usize = 0;
        while (offset < data.len) {
            const chunk_len = @min(data.len - offset, CLIENT_PLAIN_CHUNK);
            const written = try record.encryptTls13Record(
                tls_suite,
                &self.c_ap_key,
                &self.c_ap_iv,
                self.app_tx_seq,
                0x17,
                data[offset..][0..chunk_len],
                &self.encrypt_buf,
            );
            self.app_tx_seq += 1;
            try self.out.appendSlice(self.allocator, self.encrypt_buf[0..written]);
            offset += chunk_len;
        }
    }

    /// 消费 in 缓冲中的完整 TLS 记录；数据不足时保留剩余字节等待下一次 feed。
    pub fn pump(self: *Client) !void {
        while (true) {
            const avail = self.in.items.len - self.in_off;
            if (avail < 5) break;
            const head = self.in.items[self.in_off..];
            if (head[1] != 0x03 or head[2] < 0x01 or head[2] > 0x03) return error.InvalidRecordHeader;
            if (head[0] < 0x14 or head[0] > 0x17) return error.InvalidRecordHeader;
            const len = std.mem.readInt(u16, head[3..5], .big);
            if (len > MAX_RECORD - 5) return error.InvalidRecordLength;
            if (avail < 5 + len) break;
            try self.handleRecord(head[0 .. 5 + len]);
            self.in_off += 5 + len;
        }
        self.compactInput();
    }

    fn handleRecord(self: *Client, rec: []const u8) !void {
        switch (rec[0]) {
            0x14 => return, // ChangeCipherSpec
            0x15 => return error.TlsAlert,
            0x16 => return self.handlePlainHandshake(rec[5..]),
            0x17 => return self.handleEncrypted(rec),
            else => return error.UnexpectedRecord,
        }
    }

    fn handlePlainHandshake(self: *Client, payload: []const u8) !void {
        if (self.phase != .wait_server_hello) return error.UnexpectedPlaintextHandshake;
        if (payload.len < 4 or payload[0] != 0x02) return error.InvalidServerHello;
        const msg_len = (@as(usize, payload[1]) << 16) | (@as(usize, payload[2]) << 8) | @as(usize, payload[3]);
        if (payload.len != 4 + msg_len) return error.InvalidServerHello;
        try self.tls.processServerHello(payload);
        self.deriveHandshakeKeys();
        self.phase = .wait_server_flight;
    }

    fn handleEncrypted(self: *Client, rec: []const u8) !void {
        switch (self.phase) {
            .wait_server_flight => {
                const dec = try record.decryptTls13Record(tls_suite, &self.s_hs_key, &self.s_hs_iv, self.hs_rx_seq, rec, &self.decrypt_buf);
                self.hs_rx_seq += 1;
                if (dec.content_type == 0x15) return error.TlsAlert;
                if (dec.content_type != 0x16) return error.UnexpectedContentType;
                if (self.handshake_len + dec.plaintext.len > self.handshake_buf.len) return error.HandshakeTooLarge;
                @memcpy(self.handshake_buf[self.handshake_len..][0..dec.plaintext.len], dec.plaintext);
                self.handshake_len += dec.plaintext.len;
                const finished = self.tls.processHandshakeFlight(self.handshake_buf[0..self.handshake_len]) catch |err| switch (err) {
                    error.ServerFinishedNotFound => return,
                    else => return err,
                };
                try self.finishHandshake(finished);
            },
            .established => {
                const dec = try record.decryptTls13Record(tls_suite, &self.s_ap_key, &self.s_ap_iv, self.app_rx_seq, rec, &self.decrypt_buf);
                self.app_rx_seq += 1;
                switch (dec.content_type) {
                    0x17 => try self.plain.appendSlice(self.allocator, dec.plaintext),
                    0x16 => return, // NewSessionTicket / KeyUpdate（与阻塞客户端一致：暂跳过）
                    0x15 => return error.TlsAlert,
                    else => return error.UnexpectedContentType,
                }
            },
            else => return error.UnexpectedEncryptedRecord,
        }
    }

    fn finishHandshake(self: *Client, client_finished: []const u8) !void {
        const written = try record.encryptTls13Record(tls_suite, &self.c_hs_key, &self.c_hs_iv, self.hs_tx_seq, 0x16, client_finished, &self.encrypt_buf);
        self.hs_tx_seq += 1;
        try self.out.appendSlice(self.allocator, self.encrypt_buf[0..written]);
        self.deriveApplicationKeys();
        self.phase = .established;
        if (self.pending.items.len > 0) {
            try self.encryptApp(self.pending.items);
            self.pending.clearRetainingCapacity();
        }
    }

    fn deriveHandshakeKeys(self: *Client) void {
        tls_handshake.expandLabel(.sha256, self.tls.c_hs_traffic[0..], "key", &.{}, &self.c_hs_key);
        tls_handshake.expandLabel(.sha256, self.tls.c_hs_traffic[0..], "iv", &.{}, &self.c_hs_iv);
        tls_handshake.expandLabel(.sha256, self.tls.s_hs_traffic[0..], "key", &.{}, &self.s_hs_key);
        tls_handshake.expandLabel(.sha256, self.tls.s_hs_traffic[0..], "iv", &.{}, &self.s_hs_iv);
    }

    fn deriveApplicationKeys(self: *Client) void {
        tls_handshake.expandLabel(.sha256, self.tls.c_ap_traffic[0..], "key", &.{}, &self.c_ap_key);
        tls_handshake.expandLabel(.sha256, self.tls.c_ap_traffic[0..], "iv", &.{}, &self.c_ap_iv);
        tls_handshake.expandLabel(.sha256, self.tls.s_ap_traffic[0..], "key", &.{}, &self.s_ap_key);
        tls_handshake.expandLabel(.sha256, self.tls.s_ap_traffic[0..], "iv", &.{}, &self.s_ap_iv);
    }

    fn compactInput(self: *Client) void {
        if (self.in_off == 0) return;
        const rem = self.in.items.len - self.in_off;
        std.mem.copyForwards(u8, self.in.items[0..rem], self.in.items[self.in_off..]);
        self.in.shrinkRetainingCapacity(rem);
        self.in_off = 0;
    }

    fn compactOutput(self: *Client) void {
        if (self.out_off == 0) return;
        const rem = self.out.items.len - self.out_off;
        std.mem.copyForwards(u8, self.out.items[0..rem], self.out.items[self.out_off..]);
        self.out.shrinkRetainingCapacity(rem);
        self.out_off = 0;
    }
};

test "tls async client: full handshake and application data" {
    const testing = std.testing;
    const io = std.Io.Threaded.global_single_threaded.io();
    const cfg = Config{ .server_name = "localhost", .alpn = null, .verify_tls = false };

    var client = try Client.init(testing.allocator, io, cfg);
    defer client.deinit();
    const request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    try client.start("localhost", request);

    const ch_record = client.pendingOutput();
    try testing.expect(ch_record.len > 5 and ch_record[0] == 0x16);
    var server_keys = tls_handshake.HandshakeKeys{};
    try tls_handshake.processClientHello(&server_keys, ch_record[5..]);
    var server_flight: [MAX_HANDSHAKE]u8 = undefined;
    const flight_len = try tls_handshake.buildServerHelloResponse(&server_keys, &server_flight);
    client.consumeOutput(ch_record.len);

    try client.feed(server_flight[0..flight_len]);
    try client.pump();
    try testing.expect(client.isEstablished());

    const out = client.pendingOutput();
    const fin_consumed = try tls_handshake.verifyClientFinished(&server_keys, out);
    var dec_buf: [512]u8 = undefined;
    const req = try record.decryptTls13Record(
        tls_suite,
        &server_keys.app_rx_key,
        &server_keys.app_rx_iv,
        0,
        out[fin_consumed..],
        &dec_buf,
    );
    try testing.expectEqualStrings(request, req.plaintext);

    var resp_rec: [512]u8 = undefined;
    const resp_len = try record.encryptTls13Record(
        tls_suite,
        &server_keys.app_tx_key,
        &server_keys.app_tx_iv,
        0,
        0x17,
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        &resp_rec,
    );
    try client.feed(resp_rec[0..resp_len]);
    try client.pump();
    try testing.expectEqualStrings("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK", client.plaintext());
}

test "tls async client: preloaded trust store verifies server chain" {
    const testing = std.testing;
    const io = std.Io.Threaded.global_single_threaded.io();
    const peer_verify = zlquic.client_peer_verify;
    const tls_cert = @import("tls_cert.zig");

    const ca_path = "zig-test-async-ca.pem";
    defer std.Io.Dir.cwd().deleteFile(io, ca_path) catch |err| {
        std.log.debug("async tls test cleanup: {s}", .{@errorName(err)});
    };
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ca_path, .data = tls_cert.DEFAULT_CERT_PEM });
    var trust = try peer_verify.loadTrust(io, testing.allocator, ca_path);
    defer trust.deinit();

    var client = try Client.init(testing.allocator, io, .{
        .server_name = "127.0.0.1",
        .verify_tls = true,
        .trust = &trust,
    });
    defer client.deinit();
    try client.start("127.0.0.1", "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");

    const ch_record = client.pendingOutput();
    var server_keys = tls_handshake.HandshakeKeys{};
    try tls_handshake.processClientHello(&server_keys, ch_record[5..]);
    var server_flight: [MAX_HANDSHAKE]u8 = undefined;
    const flight_len = try tls_handshake.buildServerHelloResponse(&server_keys, &server_flight);
    client.consumeOutput(ch_record.len);

    try client.feed(server_flight[0..flight_len]);
    try client.pump();
    try testing.expect(client.isEstablished());
}
