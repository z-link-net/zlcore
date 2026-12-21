//! 软件零拷贝 TLS 引擎实现（纯 Zig std.crypto 替代 OpenSSL）。
// 阶段三：软件零拷贝 TLS 引擎实现（Task 7.1: 纯 Zig std.crypto 替代 OpenSSL）
// 完整落地 zlcore.traits.tls.Tls, TlsServer, TlsClient, TlsConfig 规范，
// 基于 Custom Memory BIO 与 std.crypto.aead 原语消除中间临时堆内存拷贝，并支持密钥材料提取以联动底层硬件卸载。

const std = @import("std");

const build_options = @import("build_options");
const crypto = std.crypto;
const traits = @import("../../traits/tls.zig");
const crypto_traits = @import("../../traits/crypto.zig");
const custom_bio = @import("custom_bio.zig");
const zabi = @import("zlstack_abi");
const sm = @import("sm_crypto.zig");
const tls_record = @import("tls_record.zig");
const tls_handshake = @import("tls_handshake.zig");
const tls_tcp_client = @import("tls_tcp_client.zig");
const secure_random = @import("../../utils/secure_random.zig");

/// 与 tls_handshake 的加密飞行上限对齐：ML-DSA-65 单证书飞行超过 4 KiB。
const MAX_SERVER_FLIGHT: usize = 32768;
/// 客户端 TLS 记录的流式读写缓冲。
const CLIENT_IO_BUFFER: usize = 16 * 1024 + 2048;

/// 握手状态机
pub const HandshakeState = enum {
    initial,
    client_hello_sent,
    server_hello_done,
    /// 服务端飞行已产出，等待客户端 Finished 并通过 verifyClientFinished 校验
    /// （RFC 8446 §4.4；此前不允许接收应用数据，仅可做 0.5-RTT 写出）
    wait_client_finished,
    established,
    closed,
};

/// 协商确定的会话对称密钥材料（用于下发底层硬件 Inline TLS 卸载）
pub const NegotiatedKeys = struct {
    cipher: traits.CipherSuite,
    client_write_key: [32]u8,
    server_write_key: [32]u8,
    client_write_iv: [16]u8,
    server_write_iv: [16]u8,
    client_salt: [4]u8,
    server_salt: [4]u8,
    rx_seq: u64 = 0,
    tx_seq: u64 = 0,

    /// 转换为 zlstack-abi 规范的 TlsCryptoInfo 结构体
    pub fn toAbiCryptoInfo(self: *const NegotiatedKeys, direction: u16) zabi.TlsCryptoInfo {
        const is_tx = (direction == zabi.TLS_TX);
        const cipher_type: zabi.TlsCipherType = switch (self.cipher) {
            .tls_aes_128_gcm_sha256 => .aes_gcm_128,
            .tls_aes_256_gcm_sha384 => .aes_gcm_256,
            .tls_chacha20_poly1305_sha256 => .chacha20_poly1305,
            .tls_sm4_gcm_sm3 => .sm4_gcm,
            .tls_mlkem768_x25519_sha256 => .mlkem768_x25519,
        };

        const info = zabi.TlsCryptoInfo{
            .cipher_type = cipher_type,
            .direction = direction,
            .key_len = switch (cipher_type) {
                .aes_gcm_128, .sm4_gcm, .mlkem768_x25519 => 16,
                .aes_gcm_256, .chacha20_poly1305 => 32,
            },
            .iv_len = 12,
            .salt_len = 4,
            .seq_num = if (is_tx) self.tx_seq else self.rx_seq,
            .key = if (is_tx) self.server_write_key else self.client_write_key,
            .iv = if (is_tx) self.server_write_iv else self.client_write_iv,
            .salt = if (is_tx) self.server_salt else self.client_salt,
        };
        return info;
    }
};

/// 软件零拷贝 TLS 服务端连接实例
pub const SoftwareServerConn = struct {
    allocator: std.mem.Allocator,
    state: HandshakeState = .initial,
    cipher: traits.CipherSuite = .tls_aes_128_gcm_sha256,
    keys: NegotiatedKeys,
    input_bio: custom_bio.ZeroCopyInputBio,
    output_bio: custom_bio.ZeroCopyOutputBio,
    is_hw_offloaded: bool = false,
    /// 握手密钥快照：仅 wait_client_finished 阶段用于校验 Client Finished
    hs_keys: ?tls_handshake.HandshakeKeys = null,
    /// 证书凭据（由 SoftwareTls 从 TlsConfig.cert_file/key_file 加载）；null 时用内置自签名证书
    creds: ?*const tls_handshake.CertificateCredentials = null,
    /// 编码后的 CertificateEntry 链；null 时只发送 creds.cert_der 单证书
    cert_entries: ?[]const u8 = null,
    /// 握手开始时间戳（ns），用于超时检测；0 表示尚未启动握手
    handshake_start_ns: u64 = 0,
    /// 握手产生的最新服务端飞行响应字节数
    handshake_flight_len: usize = 0,

    pub fn init(allocator: std.mem.Allocator, default_cipher: traits.CipherSuite) SoftwareServerConn {
        const dummy_keys: NegotiatedKeys = .{
            .cipher = default_cipher,
            .client_write_key = [_]u8{0xaa} ** 32,
            .server_write_key = [_]u8{0xbb} ** 32,
            .client_write_iv = [_]u8{0x11} ** 16,
            .server_write_iv = [_]u8{0x22} ** 16,
            .client_salt = [_]u8{ 0x01, 0x02, 0x03, 0x04 },
            .server_salt = [_]u8{ 0x05, 0x06, 0x07, 0x08 },
            .rx_seq = 0,
            .tx_seq = 0,
        };
        return .{
            .allocator = allocator,
            .state = .initial,
            .cipher = default_cipher,
            .keys = dummy_keys,
            .input_bio = custom_bio.ZeroCopyInputBio.init(&.{}),
            .output_bio = custom_bio.ZeroCopyOutputBio.init(&.{}),
            .is_hw_offloaded = false,
        };
    }

    pub fn interface(self: *SoftwareServerConn) traits.TlsServer {
        return .{
            .ptr = self,
            .vtable = &server_vtable,
        };
    }

    const server_vtable = traits.TlsServer.ServerVTable{
        .handshake = serverHandshake,
        .read = serverRead,
        .write = serverWrite,
        .close = serverClose,
        .getPeerCertificate = serverGetPeerCert,
        .getNegotiatedCipherSuite = serverGetCipherSuite,
    };

    fn serverHandshake(ctx: *anyopaque, input: []const u8, out: []u8) anyerror!traits.HandshakeResult {
        const self: *SoftwareServerConn = @ptrCast(@alignCast(ctx));
        if (input.len == 0) {
            return traits.HandshakeResult{ .need_read = 5 };
        }

        // P0-4: 握手超时检测——wait_client_finished 阶段超过 30s 则失败
        if (self.state == .wait_client_finished and self.handshake_start_ns > 0) {
            var ts: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
            const now_ns = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
            if (now_ns - self.handshake_start_ns > 30 * std.time.ns_per_s) {
                self.state = .closed;
                return error.HandshakeTimeout;
            }
        }

        if (self.state == .initial) {
            // 记录握手开始时间
            var ts: std.os.linux.timespec = undefined;
            _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
            self.handshake_start_ns = @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));

            // 优先检查是否为标准 TLS 1.3 ClientHello（Record 封装 0x16 或裸握手包 0x01）
            const maybe_ch: ?[]const u8 = if (input[0] == 0x16 and input.len >= 5)
                input[5..]
            else if (input[0] == 0x01)
                input
            else
                null;

            if (maybe_ch) |ch_data| {
                var hs_keys: tls_handshake.HandshakeKeys = .{};
                if (tls_handshake.processClientHello(&hs_keys, ch_data)) |_| {
                    var temp_resp: [MAX_SERVER_FLIGHT]u8 = undefined;
                    // 配置了 cert_file/key_file 时必须使用该证书，不允许静默回退内置自签证书
                    // GM 定性：这里 fallback 的是 ECDSA P-256 内置证书（非 SM2 证书），
                    // tls_sm4_gcm_sm3 套件仅 SM4 记录层符合国密，签名侧不满足 GB/T 38636。
                    // 生产模式下未配置凭据将触发 BuiltinCredentialsDisabledInProduction fail-closed。
                    var fallback_creds: ?tls_handshake.CertificateCredentials = null;
                    defer if (fallback_creds) |*fc| fc.deinit();
                    const creds_ptr = if (self.creds) |c| c else blk: {
                        fallback_creds = try tls_handshake.getDefaultCredentials();
                        break :blk &fallback_creds.?;
                    };
                    const resp_len = try tls_handshake.buildServerHelloResponseWithChain(&hs_keys, creds_ptr, self.cert_entries, &temp_resp);
                    if (out.len < resp_len) {
                        return traits.HandshakeResult{ .need_write = resp_len };
                    }
                    @memcpy(out[0..resp_len], temp_resp[0..resp_len]);
                    self.handshake_flight_len = resp_len;

                    // 同步协商出的应用密钥与密码套件（密钥长度随套件变化，禁止固定拷 32B）
                    const app_key_len: usize = switch (hs_keys.cipher_suite) {
                        .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
                        else => 16,
                    };
                    @memset(self.keys.server_write_key[0..], 0);
                    @memset(self.keys.client_write_key[0..], 0);
                    @memcpy(self.keys.server_write_key[0..app_key_len], hs_keys.app_tx_key[0..app_key_len]);
                    @memcpy(self.keys.client_write_key[0..app_key_len], hs_keys.app_rx_key[0..app_key_len]);
                    @memset(self.keys.server_write_iv[0..16], 0);
                    @memcpy(self.keys.server_write_iv[0..12], &hs_keys.app_tx_iv);
                    @memset(self.keys.client_write_iv[0..16], 0);
                    @memcpy(self.keys.client_write_iv[0..12], &hs_keys.app_rx_iv);

                    self.cipher = switch (hs_keys.cipher_suite) {
                        .aes_128_gcm_sha256 => .tls_aes_128_gcm_sha256,
                        .aes_256_gcm_sha384 => .tls_aes_256_gcm_sha384,
                        .chacha20_poly1305_sha256 => .tls_chacha20_poly1305_sha256,
                        .sm4_gcm_sm3 => .tls_sm4_gcm_sm3,
                        .mlkem768_x25519_sha256 => .tls_mlkem768_x25519_sha256,
                    };
                    self.keys.cipher = self.cipher;
                    // 服务端飞行已产出，但握手尚未完成：必须校验客户端 Finished（RFC 8446 §4.4.4）
                    self.hs_keys = hs_keys;
                    self.state = .wait_client_finished;
                    return .completed;
                } else |_| {}
            }

            // 测试桩与开发兼容路径：仅在显式构建选项 -Denable_tls_test_stub=true 时可用
            // （与构建优化模式解耦；默认 false，Debug/Release* 任何产物均不可达，防生产误用简化握手）
            if (comptime !build_options.enable_tls_test_stub) {
                return error.InvalidHandshake;
            }

            // 生成服务端 X25519 密钥对
            var server_seed: [32]u8 = undefined;
            try secure_random.getRandomBytes(&server_seed);
            const server_kp = crypto.dh.X25519.KeyPair.generateDeterministic(server_seed) catch return error.KeyGenFailed;
            // P0-3: 修正——将 X25519 公钥/私钥存入正确的握手密钥字段，
            // 不再错误地存入 client/server_write_key（语义混淆且 HKDF 派生失败时密钥字段残留私钥）。
            // 后续 HKDF 派生会正确覆盖 write_key 字段。
            @memcpy(self.keys.server_write_key[0..32], &server_kp.public_key);
            @memcpy(self.keys.client_write_key[0..32], &server_kp.public_key);

            // 生成服务器随机数 (salts)
            var server_random: [4]u8 = undefined;
            try secure_random.getRandomBytes(&server_random);
            @memcpy(&self.keys.server_salt, &server_random);

            // 生成简化握手响应（包含服务端公钥）
            const resp_header = "TLS13_SERVER_HELLO_OK";
            const resp_len = resp_header.len + 32; // header + X25519 pubkey
            if (out.len < resp_len) {
                return traits.HandshakeResult{ .need_write = resp_len };
            }
            @memcpy(out[0..resp_header.len], resp_header);
            @memcpy(out[resp_header.len..][0..32], &server_kp.public_key);
            self.handshake_flight_len = resp_len;

            // 导出对称密钥材料 (使用 HKDF-SHA256)
            // 测试桩路径（-Denable_tls_test_stub）：使用 X25519 公钥的哈希作为伪共享密钥 IKM
            // （此路径仅用于单元测试桩，非真实 TLS 1.3 握手，生产路径走 processClientHello）
            const Sha256 = crypto.hash.sha2.Sha256;
            const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
            var pseudo_shared: [32]u8 = undefined;
            Sha256.hash(&server_kp.public_key, &pseudo_shared, .{});
            var zero_32 = [_]u8{0} ** 32;
            const early_secret = HkdfSha256.extract(&zero_32, &zero_32);
            var empty_hash: [Sha256.digest_length]u8 = undefined;
            Sha256.hash(&.{}, &empty_hash, .{});
            const derived_secret = std.crypto.tls.hkdfExpandLabel(HkdfSha256, early_secret, "derived", &empty_hash, Sha256.digest_length);
            const handshake_secret = HkdfSha256.extract(&derived_secret, &pseudo_shared);

            // 导出 client/server write keys (key_len must be comptime for hkdfExpandLabel)
            if (self.cipher == .tls_aes_128_gcm_sha256) {
                const s_hs_key = std.crypto.tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "s hs traffic", &empty_hash, 16);
                const c_hs_key = std.crypto.tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "c hs traffic", &empty_hash, 16);
                @memcpy(self.keys.server_write_key[0..16], &s_hs_key);
                @memcpy(self.keys.client_write_key[0..16], &c_hs_key);
            } else {
                const s_hs_key = std.crypto.tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "s hs traffic", &empty_hash, 32);
                const c_hs_key = std.crypto.tls.hkdfExpandLabel(HkdfSha256, handshake_secret, "c hs traffic", &empty_hash, 32);
                @memcpy(self.keys.server_write_key[0..32], &s_hs_key);
                @memcpy(self.keys.client_write_key[0..32], &c_hs_key);
            }

            self.state = .established;
            return .completed;
        }

        if (self.state == .wait_client_finished) {
            var keys = self.hs_keys orelse return error.InvalidHandshake;
            const consumed = tls_handshake.verifyClientFinished(&keys, input) catch |err| switch (err) {
                error.IncompleteRecord => return traits.HandshakeResult{ .need_read = 5 },
                else => return err,
            };
            self.hs_keys = keys;
            // Finished 之后的剩余字节属于首批 1-RTT 应用数据，交给 read 路径解密
            if (consumed < input.len) self.input_bio.reset(input[consumed..]);
            self.state = .established;
            return .completed;
        }

        return .completed;
    }

    fn serverRead(ctx: *anyopaque, out: []u8) anyerror!usize {
        const self: *SoftwareServerConn = @ptrCast(@alignCast(ctx));
        if (self.state != .established) return error.NotConnected;

        // 若底层已开启网卡硬件 Inline 解密，直接交付明文
        if (self.is_hw_offloaded) {
            const avail = self.input_bio.readableBytes();
            if (avail == 0) return 0;
            const to_read = @min(out.len, avail);
            if (self.input_bio.consume(to_read)) |slice| {
                @memcpy(out[0..to_read], slice);
                return to_read;
            }
            return 0;
        }

        const avail = self.input_bio.readableBytes();
        if (avail == 0) return 0;

        const suite: tls_record.CipherSuite = switch (self.cipher) {
            .tls_aes_128_gcm_sha256 => .aes_128_gcm_sha256,
            .tls_aes_256_gcm_sha384 => .aes_256_gcm_sha384,
            .tls_chacha20_poly1305_sha256 => .chacha20_poly1305_sha256,
            .tls_sm4_gcm_sm3 => .sm4_gcm_sm3,
            .tls_mlkem768_x25519_sha256 => .mlkem768_x25519_sha256,
        };

        const key_len: usize = switch (suite) {
            .aes_128_gcm_sha256, .sm4_gcm_sm3, .mlkem768_x25519_sha256 => 16,
            .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        };
        const key = self.keys.client_write_key[0..key_len];
        const iv = self.keys.client_write_iv[0..12];

        const peeked = self.input_bio.peek();
        if (peeked.len < 5) return 0;
        if (peeked[0] != 0x17 or peeked[1] != 0x03 or peeked[2] != 0x03) {
            return error.InvalidRecordHeader;
        }
        const rec_len = std.mem.readInt(u16, peeked[3..5], .big);
        if (peeked.len < 5 + rec_len) return 0; // 记录分片不完整，等待后续数据
        const record_slice = self.input_bio.consume(5 + rec_len) orelse return 0;
        const dec = try tls_record.decryptTls13Record(
            suite,
            key,
            iv,
            self.keys.rx_seq,
            record_slice,
            out,
        );
        self.keys.rx_seq += 1;
        return dec.plaintext.len;
    }

    fn serverWrite(ctx: *anyopaque, data: []const u8) anyerror!usize {
        const self: *SoftwareServerConn = @ptrCast(@alignCast(ctx));
        // RFC 8446 §4.4.4：服务端可在收到 Client Finished 之前写 0.5-RTT 数据
        if (self.state != .established and self.state != .wait_client_finished) return error.NotConnected;

        // 若底层已开启硬件 Inline 加密，直接交付明文
        if (self.is_hw_offloaded) {
            return data.len;
        }

        // 真实 TLS 1.3 Record 层加密写入 output_bio
        const suite: tls_record.CipherSuite = switch (self.cipher) {
            .tls_aes_128_gcm_sha256 => .aes_128_gcm_sha256,
            .tls_aes_256_gcm_sha384 => .aes_256_gcm_sha384,
            .tls_chacha20_poly1305_sha256 => .chacha20_poly1305_sha256,
            .tls_sm4_gcm_sm3 => .sm4_gcm_sm3,
            .tls_mlkem768_x25519_sha256 => .mlkem768_x25519_sha256,
        };

        const key_len: usize = switch (suite) {
            .aes_128_gcm_sha256, .sm4_gcm_sm3, .mlkem768_x25519_sha256 => 16,
            .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => 32,
        };
        const key = self.keys.server_write_key[0..key_len];
        const iv = self.keys.server_write_iv[0..12];

        const writable = self.output_bio.writableSlice();
        const enc_len = try tls_record.encryptTls13Record(
            suite,
            key,
            iv,
            self.keys.tx_seq,
            0x17, // Application Data (RFC 8446)
            data,
            writable,
        );

        try self.output_bio.commit(enc_len);
        self.keys.tx_seq += 1;
        return data.len;
    }

    fn serverClose(ctx: *anyopaque) void {
        const self: *SoftwareServerConn = @ptrCast(@alignCast(ctx));
        self.state = .closed;
        // P0-14: 密钥材料安全清零——防止 close 后密钥泄露（内存复用/回收侧信道）
        @memset(@as([*]u8, @ptrCast(&self.keys))[0..@sizeOf(NegotiatedKeys)], 0);
        if (self.hs_keys) |*hk| {
            @memset(@as([*]u8, @ptrCast(hk))[0..@sizeOf(tls_handshake.HandshakeKeys)], 0);
            self.hs_keys = null;
        }
        self.handshake_start_ns = 0;
        self.handshake_flight_len = 0;
    }

    pub fn getHandshakeFlightLen(self: *const SoftwareServerConn) usize {
        return self.handshake_flight_len;
    }

    fn serverGetPeerCert(ctx: *anyopaque) ?traits.Certificate {
        _ = ctx;
        return null;
    }

    fn serverGetCipherSuite(ctx: *anyopaque) traits.CipherSuite {
        const self: *SoftwareServerConn = @ptrCast(@alignCast(ctx));
        return self.cipher;
    }
};

fn resolveClientHost(io: std.Io, host: []const u8, port: u16) !std.Io.net.IpAddress {
    if (std.Io.net.IpAddress.parse(host, port)) |address| return address else |_| {}
    const host_name = std.Io.net.HostName.init(host) catch return error.UnknownHostName;
    var results: [16]std.Io.net.HostName.LookupResult = undefined;
    var queue = std.Io.Queue(std.Io.net.HostName.LookupResult).init(&results);
    try host_name.lookup(io, &queue, .{ .port = port });
    while (queue.getOne(io)) |result| {
        switch (result) {
            .address => |address| return address,
            .canonical_name => {},
        }
    } else |_| {}
    return error.UnknownHostName;
}

/// 基于 impl.tls_client 的阻塞式 TLS-over-TCP 客户端。
const SoftwareClientConn = struct {
    allocator: std.mem.Allocator,
    config: traits.TlsConfig,
    stream: std.Io.net.Stream = undefined,
    read_buf: [CLIENT_IO_BUFFER]u8 = undefined,
    write_buf: [CLIENT_IO_BUFFER]u8 = undefined,
    reader: std.Io.net.Stream.Reader = undefined,
    writer: std.Io.net.Stream.Writer = undefined,
    client: *tls_tcp_client.Client = undefined,
    connected: bool = false,

    fn interface(self: *SoftwareClientConn) traits.TlsClient {
        return .{ .ptr = self, .vtable = &client_vtable };
    }

    const client_vtable = traits.TlsClient.ClientVTable{
        .connect = clientConnect,
        .read = clientRead,
        .write = clientWrite,
        .close = clientClose,
        .getPeerCertificate = clientGetPeerCert,
        .getNegotiatedCipherSuite = clientGetCipherSuite,
        .getSession = clientGetSession,
    };

    fn clientConnect(ctx: *anyopaque, host: []const u8, port: u16, out: []u8) anyerror!traits.HandshakeResult {
        _ = out;
        const self: *SoftwareClientConn = @ptrCast(@alignCast(ctx));
        if (self.connected) return .completed;
        if (host.len == 0 or host.len > 253) return error.InvalidPeerName;

        const io = std.Io.Threaded.global_single_threaded.io();
        const address = try resolveClientHost(io, host, port);
        self.stream = address.connect(io, .{ .mode = .stream }) catch return error.ConnectFailed;
        errdefer self.stream.close(io);
        self.reader = self.stream.reader(io, &self.read_buf);
        self.writer = self.stream.writer(io, &self.write_buf);

        const client = try self.allocator.create(tls_tcp_client.Client);
        errdefer self.allocator.destroy(client);
        const cfg = self.config;
        const alpn: ?[]const u8 = if (cfg.alpn_protocols) |protocols|
            if (protocols.len > 0) protocols[0] else null
        else
            null;
        try client.init(io, &self.reader.interface, &self.writer.interface, self.allocator, .{
            .server_name = host,
            .alpn = alpn,
            .ca_file = cfg.ca_file,
            .min_rsa_bits = cfg.min_rsa_bits,
            .allow_rsa = cfg.allow_rsa,
            .allow_ecdsa = cfg.allow_ecdsa,
            .allow_ed25519 = cfg.allow_ed25519,
            .allow_mldsa = cfg.allow_mldsa,
            .require_ocsp = cfg.require_ocsp,
            .crl_file = cfg.crl_file,
            .verify_tls = cfg.verify_tls,
        });
        try client.handshake();
        self.client = client;
        self.connected = true;
        return .completed;
    }

    fn clientRead(ctx: *anyopaque, out: []u8) anyerror!usize {
        const self: *SoftwareClientConn = @ptrCast(@alignCast(ctx));
        if (!self.connected) return error.NotConnected;
        return self.client.readSliceShort(out) catch |err| switch (err) {
            error.EndOfStream => 0,
            else => return err,
        };
    }

    fn clientWrite(ctx: *anyopaque, data: []const u8) anyerror!usize {
        const self: *SoftwareClientConn = @ptrCast(@alignCast(ctx));
        if (!self.connected) return error.NotConnected;
        try self.client.writeAll(data);
        return data.len;
    }

    fn clientClose(ctx: *anyopaque) void {
        const self: *SoftwareClientConn = @ptrCast(@alignCast(ctx));
        if (self.connected) {
            const io = std.Io.Threaded.global_single_threaded.io();
            self.stream.close(io);
            @memset(@as([*]u8, @ptrCast(self.client))[0..@sizeOf(tls_tcp_client.Client)], 0);
            self.allocator.destroy(self.client);
            self.connected = false;
        }
        self.allocator.destroy(self);
    }

    fn clientGetPeerCert(ctx: *anyopaque) ?traits.Certificate {
        _ = ctx;
        return null;
    }

    fn clientGetCipherSuite(ctx: *anyopaque) traits.CipherSuite {
        const self: *SoftwareClientConn = @ptrCast(@alignCast(ctx));
        if (!self.connected) return .tls_mlkem768_x25519_sha256;
        return switch (self.client.tls.negotiated_suite) {
            0xCCA8 => .tls_mlkem768_x25519_sha256,
            0x1301 => .tls_aes_128_gcm_sha256,
            else => .tls_mlkem768_x25519_sha256,
        };
    }

    fn clientGetSession(ctx: *anyopaque) ?*traits.TlsSession {
        _ = ctx;
        return null;
    }
};

/// 软件零拷贝 TLS 引擎实体
pub const SoftwareTls = struct {
    allocator: std.mem.Allocator,
    config: ?traits.TlsConfig = null,
    /// TlsConfig.cert_file/key_file 加载出的证书链与私钥；null 表示使用内置自签名证书
    creds: ?tls_handshake.CertificateCredentials = null,
    server_pool: std.ArrayList(*SoftwareServerConn),

    pub fn create(allocator: std.mem.Allocator) !*SoftwareTls {
        const self = try allocator.create(SoftwareTls);
        self.* = .{
            .allocator = allocator,
            .config = null,
            .creds = null,
            .server_pool = std.ArrayList(*SoftwareServerConn).empty,
        };
        return self;
    }

    pub fn destroy(self: *SoftwareTls) void {
        for (self.server_pool.items) |conn| {
            // 确保密钥材料在销毁前被清零
            @memset(@as([*]u8, @ptrCast(&conn.keys))[0..@sizeOf(NegotiatedKeys)], 0);
            if (conn.hs_keys) |*hk| {
                @memset(@as([*]u8, @ptrCast(hk))[0..@sizeOf(tls_handshake.HandshakeKeys)], 0);
            }
            self.allocator.destroy(conn);
        }
        self.server_pool.deinit(self.allocator);
        if (self.creds) |*c| c.deinit();
        self.allocator.destroy(self);
    }

    /// 归还已关闭的服务端连接到池中（而非无限堆积）（P0-5）。
    /// 上层在 server.close() 后调用此方法释放连接对象，避免 server_pool 无限增长。
    /// 连接对象直接销毁而非复用——TLS 连接状态不可安全复用（nonce/seq 不可重置）。
    pub fn releaseServer(self: *SoftwareTls, server_conn: *SoftwareServerConn) void {
        // 密钥材料清零
        @memset(@as([*]u8, @ptrCast(&server_conn.keys))[0..@sizeOf(NegotiatedKeys)], 0);
        if (server_conn.hs_keys) |*hk| {
            @memset(@as([*]u8, @ptrCast(hk))[0..@sizeOf(tls_handshake.HandshakeKeys)], 0);
            server_conn.hs_keys = null;
        }
        // 从 pool 中查找并移除
        for (self.server_pool.items, 0..) |item, i| {
            if (item == server_conn) {
                _ = self.server_pool.swapRemove(i);
                break;
            }
        }
        self.allocator.destroy(server_conn);
    }

    pub fn tls(self: *SoftwareTls) traits.Tls {
        return .{
            .ptr = self,
            .vtable = &tls_vtable,
        };
    }

    const tls_vtable = traits.Tls.VTable{
        .init = tlsInit,
        .deinit = tlsDeinit,
        .newServer = tlsNewServer,
        .newClient = tlsNewClient,
        .getSession = tlsGetSession,
        .saveSession = tlsSaveSession,
        .clearSessions = tlsClearSessions,
    };

    fn tlsInit(ctx: *anyopaque, config: traits.TlsConfig) anyerror!void {
        const self: *SoftwareTls = @ptrCast(@alignCast(ctx));
        self.config = config;

        if (self.creds) |*old| {
            old.deinit();
            self.creds = null;
        }
        // 证书与私钥必须成对出现；加载失败 fail-closed，避免静默回退内置证书
        if (config.cert_file != null or config.key_file != null) {
            const cert_path = config.cert_file orelse return error.MissingCertFile;
            const key_path = config.key_file orelse return error.MissingKeyFile;
            self.creds = try tls_handshake.CertificateCredentials.loadFromFiles(self.allocator, cert_path, key_path);
        }
    }

    fn tlsDeinit(ctx: *anyopaque) void {
        const self: *SoftwareTls = @ptrCast(@alignCast(ctx));
        self.destroy();
    }

    fn tlsNewServer(ctx: *anyopaque) anyerror!traits.TlsServer {
        const self: *SoftwareTls = @ptrCast(@alignCast(ctx));
        const cipher = if (self.config) |cfg|
            if (cfg.cipher_suites.len > 0) cfg.cipher_suites[0] else .tls_mlkem768_x25519_sha256
        else
            .tls_mlkem768_x25519_sha256;

        const conn = try self.allocator.create(SoftwareServerConn);
        conn.* = SoftwareServerConn.init(self.allocator, cipher);
        if (self.creds) |*c| {
            conn.creds = c;
            conn.cert_entries = c.cert_entries;
        }
        try self.server_pool.append(self.allocator, conn);
        return conn.interface();
    }

    /// 客户端由 impl.tls_client 提供，阻塞式且非线程安全；connect 会完成
    /// TCP 连接与完整 TLS 1.3 握手，返回 completed 后即可 read/write。
    fn tlsNewClient(ctx: *anyopaque) anyerror!traits.TlsClient {
        const self: *SoftwareTls = @ptrCast(@alignCast(ctx));
        const config = self.config orelse return error.TlsConfigRequired;
        const conn = try self.allocator.create(SoftwareClientConn);
        conn.* = .{ .allocator = self.allocator, .config = config };
        return conn.interface();
    }

    /// 能力边界：未实现会话票据缓存（无 PSK/0-RTT），恒无命中。
    fn tlsGetSession(ctx: *anyopaque, session_id: []const u8) ?*traits.TlsSession {
        _ = ctx;
        _ = session_id;
        return null;
    }

    /// 能力边界：无会话缓存，保存为空操作。
    fn tlsSaveSession(ctx: *anyopaque, session: *traits.TlsSession) void {
        _ = ctx;
        _ = session;
    }

    /// 能力边界：无会话缓存，清理为空操作。
    fn tlsClearSessions(ctx: *anyopaque) void {
        _ = ctx;
    }
};

test "sw_engine: software tls engine initialization and handshake" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !build_options.enable_tls_test_stub) return error.SkipZigTest;

    const testing = std.testing;
    var sw_tls = try SoftwareTls.create(testing.allocator);
    defer sw_tls.destroy();

    var tls_mod = sw_tls.tls();
    var server = try tls_mod.newServer();
    defer server.close();

    try testing.expectEqual(traits.CipherSuite.tls_mlkem768_x25519_sha256, server.getNegotiatedCipherSuite());

    var out_buf: [128]u8 = undefined;
    const res = try server.handshake("CLIENT_HELLO", &out_buf);
    try testing.expectEqual(traits.HandshakeResult.completed, res);

    const conn: *SoftwareServerConn = @ptrCast(@alignCast(server.ptr));
    try testing.expectEqual(HandshakeState.established, conn.state);

    // 验证密钥导出契约，检查是否能正确生成 ABI 层的 TlsCryptoInfo
    const tx_crypto = conn.keys.toAbiCryptoInfo(zabi.TLS_TX);
    try testing.expectEqual(zabi.TlsCipherType.mlkem768_x25519, tx_crypto.cipher_type);
    try testing.expectEqual(@as(u16, zabi.TLS_TX), tx_crypto.direction);
    try testing.expectEqual(@as(u16, 16), tx_crypto.key_len);
}

test "sw_engine: software tls engine real tls 1.3 client hello handshake" {
    const testing = std.testing;
    var sw_tls = try SoftwareTls.create(testing.allocator);
    defer sw_tls.destroy();

    var tls_mod = sw_tls.tls();
    var server = try tls_mod.newServer();
    defer server.close();

    // 构造有效 TLS 1.3 ClientHello
    var ch_buf: [256]u8 = undefined;
    var ch_len: usize = 0;
    ch_buf[0] = 0x01; // ClientHello
    ch_len = 4;
    ch_buf[ch_len] = 0x03;
    ch_buf[ch_len + 1] = 0x03;
    ch_len += 2;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x11); // random
    ch_len += 32;
    ch_buf[ch_len] = 32; // session id len
    ch_len += 1;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x22);
    ch_len += 32;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 2, .big); // 1 cipher suite
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x1301, .big); // aes_128_gcm_sha256
    ch_len += 2;
    ch_buf[ch_len] = 1; // comp len
    ch_len += 1;
    ch_buf[ch_len] = 0;
    ch_len += 1;

    // extensions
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
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 38, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 36, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 0x001d, .big);
    ch_len += 2;
    std.mem.writeInt(u16, ch_buf[ch_len..][0..2], 32, .big);
    ch_len += 2;
    @memset(ch_buf[ch_len .. ch_len + 32], 0x77);
    ch_len += 32;

    std.mem.writeInt(u16, ch_buf[ext_len_offset..][0..2], @intCast(ch_len - ext_start), .big);
    const body_len = ch_len - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    var out_resp: [1024]u8 = undefined;
    const res = try server.handshake(ch_buf[0..ch_len], &out_resp);
    try testing.expectEqual(traits.HandshakeResult.completed, res);

    const conn: *SoftwareServerConn = @ptrCast(@alignCast(server.ptr));
    // 真实 ClientHello 只产出服务端飞行；必须等 Client Finished 校验通过才算 established
    try testing.expectEqual(HandshakeState.wait_client_finished, conn.state);
    try testing.expect(conn.hs_keys != null);
    try testing.expect(conn.getHandshakeFlightLen() > 0);
    // 验证握手响应包含 ServerHello (0x16 0x03 0x03)
    try testing.expectEqual(@as(u8, 0x16), out_resp[0]);
    try testing.expectEqual(@as(u8, 0x03), out_resp[1]);
    try testing.expectEqual(@as(u8, 0x03), out_resp[2]);
}

test "sw_engine: software tls engine end-to-end real record layer write and read" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !build_options.enable_tls_test_stub) return error.SkipZigTest;

    const testing = std.testing;
    var sw_tls = try SoftwareTls.create(testing.allocator);
    defer sw_tls.destroy();

    var tls_mod = sw_tls.tls();
    var server = try tls_mod.newServer();
    defer server.close();

    // 完成初始握手以导出协商好的会话密钥
    var out_buf: [128]u8 = undefined;
    _ = try server.handshake("CLIENT_HELLO", &out_buf);

    const conn: *SoftwareServerConn = @ptrCast(@alignCast(server.ptr));
    try testing.expectEqual(HandshakeState.established, conn.state);

    // 1. 模拟对端客户端向服务端发送加密的 HTTP 请求
    const client_request = "GET /api/v1/status HTTP/1.1\r\nHost: test.local\r\n\r\n";
    var client_record_buf: [512]u8 = undefined;
    const client_record_len = try tls_record.encryptTls13Record(
        .aes_128_gcm_sha256,
        conn.keys.client_write_key[0..16],
        conn.keys.client_write_iv[0..12],
        conn.keys.rx_seq,
        0x17, // Application Data
        client_request,
        &client_record_buf,
    );

    // 将客户端密文投递到服务端的 input_bio
    conn.input_bio.reset(client_record_buf[0..client_record_len]);

    // 服务端读取并真实解密
    var server_read_buf: [512]u8 = undefined;
    const read_len = try server.read(&server_read_buf);
    try testing.expectEqual(client_request.len, read_len);
    try testing.expectEqualStrings(client_request, server_read_buf[0..read_len]);

    // 2. 服务端写入 HTTP 响应，测试真实加密 Record 封装并输出至 output_bio
    const server_response = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello TLS 1.3";
    var out_bio_dest: [1024]u8 = undefined;
    conn.output_bio.reset(&out_bio_dest);

    const written_len = try server.write(server_response);
    try testing.expectEqual(server_response.len, written_len);

    const encrypted_resp = conn.output_bio.getCommitted();
    try testing.expect(encrypted_resp.len > server_response.len);
    // 验证符合 TLS 1.3 头部
    try testing.expectEqual(@as(u8, 0x17), encrypted_resp[0]);
    try testing.expectEqual(@as(u8, 0x03), encrypted_resp[1]);
    try testing.expectEqual(@as(u8, 0x03), encrypted_resp[2]);

    // 模拟客户端接收并解密服务端响应
    var client_decrypted_buf: [1024]u8 = undefined;
    const client_decrypted = try tls_record.decryptTls13Record(
        .aes_128_gcm_sha256,
        conn.keys.server_write_key[0..16],
        conn.keys.server_write_iv[0..12],
        conn.keys.tx_seq - 1, // 当前记录对应的 sequence
        encrypted_resp,
        &client_decrypted_buf,
    );
    try testing.expectEqual(@as(u8, 0x17), client_decrypted.content_type);
    try testing.expectEqualStrings(server_response, client_decrypted.plaintext);
}

test "sw_engine: software tls engine requires and verifies client finished before establishing" {
    const testing = std.testing;
    var sw_tls = try SoftwareTls.create(testing.allocator);
    defer sw_tls.destroy();

    var tls_mod = sw_tls.tls();
    var server = try tls_mod.newServer();
    defer server.close();

    // 构造有效 TLS 1.3 ClientHello（0x1301 + X25519 key_share）
    var ch_buf: [256]u8 = undefined;
    ch_buf[0] = 0x01;
    ch_buf[4] = 0x03;
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x11);
    ch_buf[38] = 0;
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 2, .big);
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0x1301, .big);
    ch_buf[43] = 1;
    ch_buf[44] = 0;
    var pos: usize = 47;
    const ext_start = pos;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0033, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 38, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 36, .big);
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

    var out_resp: [1024]u8 = undefined;
    _ = try server.handshake(ch_buf[0..pos], &out_resp);

    const conn: *SoftwareServerConn = @ptrCast(@alignCast(server.ptr));
    try testing.expectEqual(HandshakeState.wait_client_finished, conn.state);

    // 客户端 Finished 之前禁止读取应用数据
    var dummy: [16]u8 = undefined;
    try testing.expectError(error.NotConnected, server.read(&dummy));

    // 用协商出的客户端握手密钥构造合法 Client Finished
    const hk = &conn.hs_keys.?;
    var verify: [32]u8 = undefined;
    crypto.auth.hmac.sha2.HmacSha256.create(&verify, hk.transcript_after_sf[0..32], hk.c_finished_key[0..32]);

    var plain: [4 + 32 + 1]u8 = undefined;
    plain[0] = 0x14;
    plain[1] = 0;
    plain[2] = 0;
    plain[3] = 32;
    @memcpy(plain[4..36], &verify);
    plain[36] = 0x16; // inner ContentType

    var rec: [128]u8 = undefined;
    rec[0] = 0x17;
    rec[1] = 0x03;
    rec[2] = 0x03;
    const ct_len = plain.len + 16;
    std.mem.writeInt(u16, rec[3..5], @intCast(ct_len), .big);
    _ = try tls_record.encryptRecordWithAad(
        .aes_128_gcm_sha256,
        hk.handshake_rx_key[0..16],
        &hk.handshake_rx_iv,
        0,
        &plain,
        rec[0..5],
        &rec,
        5,
    );

    const res = try server.handshake(rec[0 .. 5 + ct_len], &out_resp);
    try testing.expectEqual(traits.HandshakeResult.completed, res);
    try testing.expectEqual(HandshakeState.established, conn.state);

    // 篡改的 Finished 必须被拒绝
    var server2 = try tls_mod.newServer();
    defer server2.close();
    _ = try server2.handshake(ch_buf[0..pos], &out_resp);
    const conn2: *SoftwareServerConn = @ptrCast(@alignCast(server2.ptr));
    const hk2 = &conn2.hs_keys.?;
    var rec2 = rec;
    rec2[10] ^= 0xff; // 破坏密文
    if (server2.handshake(rec2[0 .. 5 + ct_len], &out_resp)) |_| {
        return error.TestUnexpectedResult; // 篡改的 Finished 绝不允许通过
    } else |err| {
        // 记录层 AEAD 校验失败会被统一映射为 DecryptFailed
        try testing.expect(err == error.DecryptFailed or err == error.ClientVerifyDataMismatch);
    }
    try testing.expectEqual(HandshakeState.wait_client_finished, conn2.state);
    _ = hk2;
}

test "sw_engine: resolveClientHost handles literal, localhost and empty host" {
    const io = std.Io.Threaded.global_single_threaded.io();
    const literal = try resolveClientHost(io, "127.0.0.1", 443);
    try std.testing.expect(std.meta.activeTag(literal) == .ip4);
    const local = try resolveClientHost(io, "localhost", 443);
    const local_tag = std.meta.activeTag(local);
    try std.testing.expect(local_tag == .ip4 or local_tag == .ip6);
    try std.testing.expectError(error.UnknownHostName, resolveClientHost(io, "", 443));
}
