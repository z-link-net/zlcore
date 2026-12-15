//! 纯 Zig TLS 1.3 over TCP 客户端。
//! 复用 zlquic 的 TLS 握手与 zlcore 的记录层，为 DoT/DoH 等上层应用提供不依赖 std.crypto.tls.Client/OpenSSL 的 ML-DSA 客户端路径。

const std = @import("std");
const zlquic = @import("zlquic");
const record = @import("tls_record.zig");
const tls_handshake = @import("tls_handshake.zig");

const quic_tls = zlquic.client_tls;
const tls_cert = @import("tls_cert.zig");

pub const CertificateCredentials = tls_cert.CertificateCredentials;
pub const ClientAuth = quic_tls.ClientAuth;

pub const MAX_RECORD: usize = 5 + 16384 + 2048;
pub const MAX_HANDSHAKE: usize = 32768;
pub const MAX_PLAIN: usize = 16384;
pub const CLIENT_PLAIN_CHUNK: usize = 16000;
pub const tls_suite = record.CipherSuite.aes_128_gcm_sha256;

const RecordView = struct {
    content_type: u8,
    data: []u8,
};

/// TLS-over-TCP 客户端配置。`alpn` 为 null 时不发送 ALPN，适合 DoT。
pub const Config = struct {
    server_name: []const u8,
    alpn: ?[]const u8 = null,
    ca_file: ?[]const u8 = null,
    /// 预加载信任库；非 null 时握手不再读取 CA 文件（优先于 ca_file）。
    trust: ?*const zlquic.client_peer_verify.TrustStore = null,
    min_rsa_bits: u16 = 2048,
    allow_rsa: bool = true,
    allow_ecdsa: bool = true,
    allow_ed25519: bool = true,
    allow_mldsa: bool = false,
    require_ocsp: bool = false,
    crl_file: ?[]const u8 = null,
    verify_tls: bool = true,
    /// 回源 mTLS：服务端发送 CertificateRequest 时出示的客户端证书与签名回调。
    /// `cert_chain` 须在客户端生命周期内有效（通常由启动期加载的凭据持有）。
    client_auth: ?quic_tls.ClientAuth = null,
};

/// TLS-over-TCP 客户端状态。一个实例只承载一次连接交换。
pub const Client = struct {
    io: std.Io,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    tls: quic_tls.QuicClientTls,
    record_buf: [MAX_RECORD]u8 = undefined,
    send_buf: [MAX_RECORD]u8 = undefined,
    handshake_buf: [MAX_HANDSHAKE]u8 = undefined,
    plain_buf: [MAX_PLAIN]u8 = undefined,
    handshake_len: usize = 0,
    plain_pos: usize = 0,
    plain_len: usize = 0,
    client_finished: [36]u8 = undefined,
    client_finished_len: usize = 0,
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
    established: bool = false,

    /// 初始化客户端并设置 ALPN 与证书策略；此时尚未发送 ClientHello。
    pub fn init(
        self: *Client,
        io: std.Io,
        reader: *std.Io.Reader,
        writer: *std.Io.Writer,
        allocator: std.mem.Allocator,
        cfg: Config,
    ) !void {
        self.* = .{
            .io = io,
            .reader = reader,
            .writer = writer,
            .tls = try quic_tls.QuicClientTls.init(io, allocator, cfg.ca_file, cfg.verify_tls),
        };
        const alpn = cfg.alpn orelse "";
        self.tls.alpn = if (alpn.len == 0) "doq" else alpn;
        self.tls.include_alpn = alpn.len > 0;
        self.tls.require_transport_params = false;
        self.tls.require_alpn = false;
        self.tls.trust = cfg.trust;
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
    }

    /// 完成完整 TLS 1.3 握手，包括证书校验、server Finished 校验和 client Finished。
    pub fn handshake(self: *Client) !void {
        var ch_buf: [4096]u8 = undefined;
        const ch_len = try self.tls.buildClientHello(&ch_buf, self.tls.peer_name, &.{});
        try self.writePlaintextRecord(ch_buf[0..ch_len]);

        try self.readServerHello();
        self.deriveHandshakeKeys();
        try self.readServerFlight();
        try self.sendClientFinished();
        self.deriveApplicationKeys();
        self.established = true;
    }

    /// 把明文应用数据分块加密为 TLS 1.3 application_data 记录并写出。
    pub fn writeAll(self: *Client, data: []const u8) !void {
        if (!self.established) return error.NotEstablished;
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
                &self.send_buf,
            );
            self.app_tx_seq += 1;
            try self.writer.writeAll(self.send_buf[0..written]);
            offset += chunk_len;
        }
        try self.writer.flush();
    }

    /// 读取恰好 `out.len` 字节应用数据；不足时返回错误。
    pub fn readSliceAll(self: *Client, out: []u8) !void {
        var filled: usize = 0;
        while (filled < out.len) {
            const n = try self.readSliceShort(out[filled..]);
            if (n == 0) return error.EndOfStream;
            filled += n;
        }
    }

    /// 读取至多 `out.len` 字节应用数据，优先返回当前记录剩余明文。
    pub fn readSliceShort(self: *Client, out: []u8) !usize {
        if (out.len == 0) return 0;
        if (self.plain_pos == self.plain_len) {
            self.plain_pos = 0;
            self.plain_len = 0;
            try self.fillPlain();
        }
        const n = @min(out.len, self.plain_len - self.plain_pos);
        @memcpy(out[0..n], self.plain_buf[self.plain_pos..][0..n]);
        self.plain_pos += n;
        return n;
    }

    fn writePlaintextRecord(self: *Client, payload: []const u8) !void {
        if (payload.len > MAX_RECORD - 5) return error.RecordTooLarge;
        self.send_buf[0] = 0x16;
        self.send_buf[1] = 0x03;
        self.send_buf[2] = 0x03;
        std.mem.writeInt(u16, self.send_buf[3..5], @intCast(payload.len), .big);
        @memcpy(self.send_buf[5..][0..payload.len], payload);
        try self.writer.writeAll(self.send_buf[0 .. 5 + payload.len]);
        try self.writer.flush();
    }

    fn readRecord(self: *Client) !RecordView {
        var header: [5]u8 = undefined;
        try self.reader.readSliceAll(&header);
        if (header[1] != 0x03 or header[2] < 0x01 or header[2] > 0x03)
            return error.InvalidRecordHeader;
        if (header[0] < 0x14 or header[0] > 0x17) return error.InvalidRecordHeader;
        const length = std.mem.readInt(u16, header[3..5], .big);
        if (length > MAX_RECORD - 5) return error.InvalidRecordLength;
        @memcpy(self.record_buf[0..5], &header);
        try self.reader.readSliceAll(self.record_buf[5..][0..length]);
        return .{ .content_type = header[0], .data = self.record_buf[0 .. 5 + length] };
    }

    fn readServerHello(self: *Client) !void {
        while (true) {
            const r = try self.readRecord();
            switch (r.content_type) {
                0x14 => continue,
                0x15 => return error.TlsAlert,
                0x16 => {
                    const payload = r.data[5..];
                    if (payload.len < 4 or payload[0] != 0x02) return error.InvalidServerHello;
                    const msg_len = (@as(usize, payload[1]) << 16) |
                        (@as(usize, payload[2]) << 8) |
                        @as(usize, payload[3]);
                    if (payload.len != 4 + msg_len) return error.InvalidServerHello;
                    try self.tls.processServerHello(payload);
                    return;
                },
                else => return error.UnexpectedRecord,
            }
        }
    }

    fn deriveHandshakeKeys(self: *Client) void {
        tls_handshake.expandLabel(.sha256, self.tls.c_hs_traffic[0..], "key", &.{}, &self.c_hs_key);
        tls_handshake.expandLabel(.sha256, self.tls.c_hs_traffic[0..], "iv", &.{}, &self.c_hs_iv);
        tls_handshake.expandLabel(.sha256, self.tls.s_hs_traffic[0..], "key", &.{}, &self.s_hs_key);
        tls_handshake.expandLabel(.sha256, self.tls.s_hs_traffic[0..], "iv", &.{}, &self.s_hs_iv);
    }

    fn readServerFlight(self: *Client) !void {
        while (true) {
            const r = try self.readRecord();
            switch (r.content_type) {
                0x14 => continue,
                0x15 => return error.TlsAlert,
                0x16 => return error.UnexpectedPlaintextHandshake,
                0x17 => {
                    const dec = try record.decryptTls13Record(
                        tls_suite,
                        &self.s_hs_key,
                        &self.s_hs_iv,
                        self.hs_rx_seq,
                        r.data,
                        &self.plain_buf,
                    );
                    self.hs_rx_seq += 1;
                    if (dec.content_type != 0x16) {
                        if (dec.content_type == 0x15) return error.TlsAlert;
                        return error.UnexpectedContentType;
                    }
                    if (self.handshake_len + dec.plaintext.len > self.handshake_buf.len)
                        return error.HandshakeTooLarge;
                    @memcpy(self.handshake_buf[self.handshake_len..][0..dec.plaintext.len], dec.plaintext);
                    self.handshake_len += dec.plaintext.len;
                    const finished = self.tls.processHandshakeFlight(self.handshake_buf[0..self.handshake_len]) catch |err| switch (err) {
                        error.ServerFinishedNotFound => continue,
                        else => return err,
                    };
                    if (finished.len > self.client_finished.len) return error.InvalidClientFinished;
                    @memcpy(self.client_finished[0..finished.len], finished);
                    self.client_finished_len = finished.len;
                    return;
                },
                else => return error.UnexpectedRecord,
            }
        }
    }

    fn sendClientFinished(self: *Client) !void {
        if (self.client_finished_len == 0) return error.InvalidClientFinished;
        const written = try record.encryptTls13Record(
            tls_suite,
            &self.c_hs_key,
            &self.c_hs_iv,
            self.hs_tx_seq,
            0x16,
            self.client_finished[0..self.client_finished_len],
            &self.send_buf,
        );
        self.hs_tx_seq += 1;
        try self.writer.writeAll(self.send_buf[0..written]);
        try self.writer.flush();
    }

    fn deriveApplicationKeys(self: *Client) void {
        tls_handshake.expandLabel(.sha256, self.tls.c_ap_traffic[0..], "key", &.{}, &self.c_ap_key);
        tls_handshake.expandLabel(.sha256, self.tls.c_ap_traffic[0..], "iv", &.{}, &self.c_ap_iv);
        tls_handshake.expandLabel(.sha256, self.tls.s_ap_traffic[0..], "key", &.{}, &self.s_ap_key);
        tls_handshake.expandLabel(.sha256, self.tls.s_ap_traffic[0..], "iv", &.{}, &self.s_ap_iv);
    }

    fn fillPlain(self: *Client) !void {
        while (true) {
            const r = try self.readRecord();
            switch (r.content_type) {
                0x14 => continue,
                0x15 => return error.TlsAlert,
                0x16 => return error.UnexpectedPlaintextHandshake,
                0x17 => {
                    const dec = try record.decryptTls13Record(
                        tls_suite,
                        &self.s_ap_key,
                        &self.s_ap_iv,
                        self.app_rx_seq,
                        r.data,
                        &self.plain_buf,
                    );
                    self.app_rx_seq += 1;
                    switch (dec.content_type) {
                        0x17 => {
                            self.plain_pos = 0;
                            self.plain_len = dec.plaintext.len;
                            if (self.plain_len == 0) continue;
                            return;
                        },
                        // NewSessionTicket 等握手后消息不承载应用数据，跳过即可。
                        0x16 => continue,
                        0x15 => return error.TlsAlert,
                        else => return error.UnexpectedContentType,
                    }
                },
                else => return error.UnexpectedRecord,
            }
        }
    }
};
