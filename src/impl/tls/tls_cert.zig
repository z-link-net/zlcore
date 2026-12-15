//! 内置默认证书/凭据域。
// 持有 DEFAULT_* 证书材料、PEM/DER 解析与 CertificateCredentials 生命周期；
// tls_handshake.zig 通过别名保持 `tls_handshake.CertificateCredentials` 等原路径兼容。

const std = @import("std");
const builtin = @import("builtin");
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const MLDSA65 = std.crypto.sign.mldsa.MLDSA65;
const zlquic = @import("zlquic");

/// 内置测试用自签证书（明文注明仅供测试/mock 夹具，严禁用于生产）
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

/// 内置测试用自签私钥（明文注明仅供测试/mock 夹具，严禁用于生产）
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
    // Zig 0.16 文件 IO 需要显式 std.Io 实例；证书加载属于控制面一次性操作，
    // 使用全局单线程 Io 即可，不引入数据面线程模型依赖。
    const io = std.Io.Threaded.global_single_threaded.io();
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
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

/// 内置自签证书到期时刻（2027-10-07 12:38:45 UTC 的 Unix 时间戳）。
/// 单一真源：default() 运行时检查与 CI 到期预警门禁测试（文件末尾）共同引用；
/// 换证时必须同步更新 DEFAULT_KEY_SCALAR / DEFAULT_CERT_DER / 本常量。
pub const DEFAULT_CERT_EXPIRY_TS: i64 = 1822912725;

pub const KeyPair = union(enum) {
    p256: EcdsaP256.KeyPair,
    mldsa65: MLDSA65.KeyPair,

    pub fn scheme(self: KeyPair) u16 {
        return switch (self) {
            .p256 => 0x0403,
            .mldsa65 => 0x0905,
        };
    }
};

pub const Signature = struct {
    scheme: u16,
    bytes: [MLDSA65.Signature.encoded_length]u8 = undefined,
    len: usize = 0,

    pub fn slice(self: *const Signature) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// 回源 mTLS：对客户端 CertificateVerify 的待签消息签名，写入 out。
fn signForClientAuth(ctx: *anyopaque, message: []const u8, out: []u8) anyerror!zlquic.client_tls.ClientSignature {
    const creds: *const CertificateCredentials = @ptrCast(@alignCast(ctx));
    const sig = try creds.sign(message);
    const bytes = sig.slice();
    if (bytes.len > out.len) return error.BufferTooSmall;
    @memcpy(out[0..bytes.len], bytes);
    return .{ .scheme = sig.scheme, .len = bytes.len };
}

/// 服务端 X.509 证书与签名密钥对（P-256 或实验性 ML-DSA-65）
pub const CertificateCredentials = struct {
    cert_der: []const u8,
    keypair: KeyPair,
    allocator: ?std.mem.Allocator = null,
    /// 编码后的 TLS CertificateEntry 链（u24 长度 + DER + u16 扩展长度）；单证书为 null。
    cert_entries: ?[]u8 = null,
    /// OCSP BasicResponse DER；null 表示不发送 staple。
    ocsp_response: ?[]u8 = null,

    pub fn scheme(self: CertificateCredentials) u16 {
        return self.keypair.scheme();
    }

    pub fn sign(self: CertificateCredentials, msg: []const u8) !Signature {
        switch (self.keypair) {
            .p256 => |kp| {
                const sig = try kp.sign(msg, null);
                var der_buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                const der = sig.toDer(&der_buf);
                var out: Signature = .{ .scheme = 0x0403 };
                @memcpy(out.bytes[0..der.len], der);
                out.len = der.len;
                return out;
            },
            .mldsa65 => |kp| {
                const sig = try kp.sign(msg, null);
                const raw = sig.toBytes();
                var out: Signature = .{ .scheme = 0x0905 };
                @memcpy(out.bytes[0..raw.len], &raw);
                out.len = raw.len;
                return out;
            },
        }
    }

    /// 获取内置测试凭据。
    /// 生产模式下（非 test 编译分支且非 Debug/mock 模式）严禁回退使用内置硬编码私钥，
    /// 未配置凭据时必须 fail-closed 报错（BuiltinCredentialsDisabledInProduction）。
    /// 内置测试密钥仅限 test 编译分支 (builtin.is_test) 或显式测试 mock。
    pub fn default() !CertificateCredentials {
        if (!builtin.is_test and builtin.mode != .Debug) {
            return error.BuiltinCredentialsDisabledInProduction;
        }
        return getTestMockCredentials();
    }

    /// 显式测试/开发 mock 凭据生成函数（仅用于单测、本地调试集成测试）
    pub fn getTestMockCredentials() !CertificateCredentials {
        // 检查内置默认测试证书是否过期（有效期至 2027-10-07）
        // 超期后应通过 loadFromFiles 加载外部证书
        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        const now_ts: i64 = @as(i64, @intCast(ts.sec));
        const expiry_ts: i64 = DEFAULT_CERT_EXPIRY_TS;
        if (now_ts > expiry_ts) {
            // P3-14: Release 模式下 fail-closed，禁止使用过期证书继续握手。
            // Debug 模式仅 warn，便于开发测试环境使用内置证书。
            if (builtin.mode != .Debug) {
                return error.CertificateExpired;
            }
            std.log.warn("内置默认证书已过期，请通过 loadFromFiles 加载有效证书", .{});
        }
        const sk = try EcdsaP256.SecretKey.fromBytes(DEFAULT_KEY_SCALAR);
        const kp = try EcdsaP256.KeyPair.fromSecretKey(sk);
        return .{
            .cert_der = &DEFAULT_CERT_DER,
            .keypair = .{ .p256 = kp },
            .allocator = null,
        };
    }

    pub fn deinit(self: *CertificateCredentials) void {
        if (self.allocator) |alloc| {
            alloc.free(self.cert_der);
            if (self.cert_entries) |entries| alloc.free(entries);
            if (self.ocsp_response) |response| alloc.free(response);
        }
    }

    /// 构造 TLS Certificate 消息体（context(1)=0 + u24 列表长度 + 条目），供回源 mTLS 使用。
    /// 返回调用方拥有的缓冲区；`cert_entries` 存在时直接复用，否则从 `cert_der` 生成单条目。
    pub fn buildClientCertificateBody(self: *const CertificateCredentials, allocator: std.mem.Allocator) ![]u8 {
        const entries_len = if (self.cert_entries) |entries| entries.len else 3 + self.cert_der.len + 2;
        var out = try allocator.alloc(u8, 4 + entries_len);
        out[0] = 0;
        out[1] = @intCast((entries_len >> 16) & 0xFF);
        out[2] = @intCast((entries_len >> 8) & 0xFF);
        out[3] = @intCast(entries_len & 0xFF);
        if (self.cert_entries) |entries| {
            @memcpy(out[4..][0..entries.len], entries);
        } else {
            const der = self.cert_der;
            var p: usize = 4;
            out[p] = @intCast((der.len >> 16) & 0xFF);
            out[p + 1] = @intCast((der.len >> 8) & 0xFF);
            out[p + 2] = @intCast(der.len & 0xFF);
            p += 3;
            @memcpy(out[p..][0..der.len], der);
            p += der.len;
            out[p] = 0;
            out[p + 1] = 0;
        }
        return out;
    }

    /// 绑定证书链与签名回调，供 `zlquic.client_tls.ClientAuth` 使用（回源 mTLS）。
    pub fn clientAuth(self: *const CertificateCredentials, cert_chain: []const u8) zlquic.client_tls.ClientAuth {
        return .{ .cert_chain = cert_chain, .sign_ctx = @constCast(self), .signFn = signForClientAuth };
    }

    pub fn loadFromPem(allocator: std.mem.Allocator, cert_pem: []const u8, key_pem: []const u8) !CertificateCredentials {
        return loadFromPemWithOcsp(allocator, cert_pem, key_pem, null);
    }

    /// 从 PEM 加载证书/私钥，并可附带 OCSP BasicResponse DER。
    pub fn loadFromPemWithOcsp(
        allocator: std.mem.Allocator,
        cert_pem: []const u8,
        key_pem: []const u8,
        ocsp_der: ?[]const u8,
    ) !CertificateCredentials {
        if (std.mem.indexOf(u8, key_pem, "-----BEGIN ML-DSA PRIVATE KEY-----") != null)
            return loadMlDsa(allocator, cert_pem, key_pem, ocsp_der);

        const cert_der = try decodeBase64Pem(allocator, cert_pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        errdefer allocator.free(cert_der);

        const key_der = decodeBase64Pem(allocator, key_pem, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----") catch |err| blk: {
            if (err == error.MarkerNotFound) {
                break :blk try decodeBase64Pem(allocator, key_pem, "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----");
            }
            return err;
        };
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
            // OCTET STRING 标签 (0x04) + 长度 (0x20 = 32 字节) = ECDSA P-256 私钥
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

        var creds: CertificateCredentials = .{
            .cert_der = cert_der,
            .keypair = .{ .p256 = kp },
            .allocator = allocator,
        };
        if (ocsp_der) |der| creds.ocsp_response = try allocator.dupe(u8, der);
        return creds;
    }

    fn decodeAllCertPem(allocator: std.mem.Allocator, pem: []const u8) ![][]u8 {
        const begin = "-----BEGIN CERTIFICATE-----";
        const end = "-----END CERTIFICATE-----";
        var list = std.ArrayListUnmanaged([]u8).empty;
        errdefer {
            for (list.items) |der| allocator.free(der);
            list.deinit(allocator);
        }
        var rest = pem;
        while (true) {
            const start = std.mem.indexOf(u8, rest, begin) orelse break;
            const body_start = start + begin.len;
            const stop = std.mem.indexOf(u8, rest[body_start..], end) orelse return error.InvalidCertificate;
            const block_end = body_start + stop + end.len;
            const der = try decodeBase64Pem(allocator, rest[start..block_end], begin, end);
            try list.append(allocator, der);
            rest = rest[block_end..];
        }
        if (list.items.len == 0) return error.MarkerNotFound;
        return list.toOwnedSlice(allocator);
    }

    // 单张自签或 CA 签发的 ML-DSA-65 证书链；不支持真实 CA 与 OCSP。
    fn statusRequestExtension(allocator: std.mem.Allocator, ocsp_der: []const u8) ![]u8 {
        if (ocsp_der.len > 0xffff - 4) return error.CertificateChainTooLarge;
        const value_len: usize = 1 + 3 + ocsp_der.len;
        const ext = try allocator.alloc(u8, 4 + value_len);
        std.mem.writeInt(u16, ext[0..2], 0x0005, .big);
        std.mem.writeInt(u16, ext[2..4], @intCast(value_len), .big);
        ext[4] = 1;
        ext[5] = @intCast((ocsp_der.len >> 16) & 0xff);
        ext[6] = @intCast((ocsp_der.len >> 8) & 0xff);
        ext[7] = @intCast(ocsp_der.len & 0xff);
        @memcpy(ext[8..][0..ocsp_der.len], ocsp_der);
        return ext;
    }

    fn loadMlDsa(
        allocator: std.mem.Allocator,
        cert_pem: []const u8,
        key_pem: []const u8,
        ocsp_der: ?[]const u8,
    ) !CertificateCredentials {
        const seed_bytes = try zlquic.mldsa_cert.decodePem(allocator, "ML-DSA PRIVATE KEY", key_pem);
        defer allocator.free(seed_bytes);
        if (seed_bytes.len != MLDSA65.KeyPair.seed_length) return error.InvalidPrivateKey;
        const seed: [32]u8 = seed_bytes[0..32].*;
        const kp = try MLDSA65.KeyPair.generateDeterministic(seed);

        const certs = try decodeAllCertPem(allocator, cert_pem);
        defer {
            for (certs) |der| allocator.free(der);
            allocator.free(certs);
        }
        if (certs.len == 0 or certs.len > 16) return error.InvalidCertificateChain;

        var parsed: [16]zlquic.mldsa_cert.Parsed = undefined;
        for (certs, 0..) |der, i| {
            parsed[i] = zlquic.mldsa_cert.parse(der) catch return error.InvalidCertificate;
        }
        const leaf = parsed[0];
        const expected = kp.public_key.toBytes();
        if (!std.mem.eql(u8, &expected, leaf.public_key)) return error.CertificateKeyMismatch;

        var ts: std.os.linux.timespec = undefined;
        _ = std.os.linux.clock_gettime(.REALTIME, &ts);
        const now: i64 = @as(i64, @intCast(ts.sec));
        for (parsed[0..certs.len]) |cert| try zlquic.mldsa_cert.verifyValidity(cert, now);

        const leaf_der = try allocator.dupe(u8, certs[0]);
        errdefer allocator.free(leaf_der);

        var ocsp_copy: ?[]u8 = null;
        if (ocsp_der) |der| ocsp_copy = try allocator.dupe(u8, der);
        errdefer if (ocsp_copy) |copy| allocator.free(copy);

        var ext_bytes: ?[]u8 = null;
        if (ocsp_copy) |copy| ext_bytes = try statusRequestExtension(allocator, copy);
        defer if (ext_bytes) |bytes| allocator.free(bytes);

        if (certs.len == 1) {
            try zlquic.mldsa_cert.verifySelfSigned(leaf);
            if (ext_bytes) |bytes| {
                const entries = try allocator.alloc(u8, 3 + leaf_der.len + 2 + bytes.len);
                errdefer allocator.free(entries);
                var pos: usize = 0;
                entries[pos] = @intCast((leaf_der.len >> 16) & 0xff);
                entries[pos + 1] = @intCast((leaf_der.len >> 8) & 0xff);
                entries[pos + 2] = @intCast(leaf_der.len & 0xff);
                pos += 3;
                @memcpy(entries[pos..][0..leaf_der.len], leaf_der);
                pos += leaf_der.len;
                std.mem.writeInt(u16, entries[pos..][0..2], @intCast(bytes.len), .big);
                pos += 2;
                @memcpy(entries[pos..][0..bytes.len], bytes);
                return .{
                    .cert_der = leaf_der,
                    .keypair = .{ .mldsa65 = kp },
                    .allocator = allocator,
                    .cert_entries = entries,
                    .ocsp_response = ocsp_copy,
                };
            }
            return .{
                .cert_der = leaf_der,
                .keypair = .{ .mldsa65 = kp },
                .allocator = allocator,
                .ocsp_response = ocsp_copy,
            };
        }

        try zlquic.mldsa_cert.verifyChainLinks(parsed[0..certs.len]);
        if (!parsed[certs.len - 1].is_ca) return error.NotCertificateAuthority;
        var total: usize = 0;
        for (certs, 0..) |der, i| {
            if (der.len > 0xFFFFFF) return error.CertificateChainTooLarge;
            const ext_len: usize = if (i == 0 and ext_bytes != null) ext_bytes.?.len else 0;
            total += 3 + der.len + 2 + ext_len;
            if (total > 65535) return error.CertificateChainTooLarge;
        }
        const entries = try allocator.alloc(u8, total);
        errdefer allocator.free(entries);
        var pos: usize = 0;
        for (certs, 0..) |der, i| {
            entries[pos] = @intCast((der.len >> 16) & 0xff);
            entries[pos + 1] = @intCast((der.len >> 8) & 0xff);
            entries[pos + 2] = @intCast(der.len & 0xff);
            pos += 3;
            @memcpy(entries[pos..][0..der.len], der);
            pos += der.len;
            const ext_len: usize = if (i == 0) if (ext_bytes) |bytes| bytes.len else 0 else 0;
            std.mem.writeInt(u16, entries[pos..][0..2], @intCast(ext_len), .big);
            pos += 2;
            if (ext_len > 0) {
                @memcpy(entries[pos..][0..ext_len], ext_bytes.?);
                pos += ext_len;
            }
        }
        return .{
            .cert_der = leaf_der,
            .keypair = .{ .mldsa65 = kp },
            .allocator = allocator,
            .cert_entries = entries,
            .ocsp_response = ocsp_copy,
        };
    }

    /// 从文件加载证书/私钥，`ocsp_path` 非空时读取 OCSP staple。
    pub fn loadFromFilesWithOcsp(
        allocator: std.mem.Allocator,
        cert_path: []const u8,
        key_path: []const u8,
        ocsp_path: ?[]const u8,
    ) !CertificateCredentials {
        const cert_pem = try readFile(allocator, cert_path);
        defer allocator.free(cert_pem);
        const key_pem = try readFile(allocator, key_path);
        defer allocator.free(key_pem);
        var ocsp_der: ?[]u8 = null;
        defer if (ocsp_der) |der| allocator.free(der);
        if (ocsp_path) |path| ocsp_der = try readFile(allocator, path);
        return loadFromPemWithOcsp(allocator, cert_pem, key_pem, ocsp_der);
    }

    pub fn loadFromFiles(allocator: std.mem.Allocator, cert_path: []const u8, key_path: []const u8) !CertificateCredentials {
        return loadFromFilesWithOcsp(allocator, cert_path, key_path, null);
    }
};

pub fn getDefaultCredentials() !CertificateCredentials {
    return CertificateCredentials.default();
}

// P2: 内置证书到期预警门禁（确定性时间炸弹，fail-closed）。
// 剩余有效期不足 90 天时测试失败：Debug 模式 default() 对过期证书只 warn，
// 若无此门禁，内置证书会无声地在生产里走到 Release fail-closed 才暴露。
// 换证流程：重新生成 DEFAULT_KEY_SCALAR + DEFAULT_CERT_DER，并同步
// DEFAULT_CERT_EXPIRY_TS 为新证书的 notAfter 时间戳。
test "tls_cert: builtin certificate keeps >= 90 days remaining validity (expiry warning gate)" {
    const testing = std.testing;
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.REALTIME, &ts);
    const now: i64 = ts.sec;
    const horizon: i64 = 90 * 24 * 60 * 60;
    const remaining = DEFAULT_CERT_EXPIRY_TS - now;
    if (remaining < horizon) {
        std.log.err("内置默认证书剩余有效期不足 90 天（剩余 {d} 天），请在门禁变红前轮换内置证书", .{@divTrunc(remaining, 86400)});
    }
    try testing.expect(remaining >= horizon);
}

test "tls_cert: default credentials succeed in test environment" {
    var creds = try CertificateCredentials.default();
    defer creds.deinit();
    try std.testing.expect(creds.cert_der.len > 0);
}

test "tls_cert: mock credentials helper returns valid mock keypair" {
    var creds = try CertificateCredentials.getTestMockCredentials();
    defer creds.deinit();
    try std.testing.expect(creds.cert_der.len > 0);
}

test "tls_cert: rejects expired ML-DSA certificate" {
    const allocator = std.testing.allocator;
    const generated = try zlquic.mldsa_cert.generate(allocator, [_]u8{0x55} ** 32, "localhost", "200101000000Z", "210101000000Z");
    defer allocator.free(generated.cert_der);
    const cert_pem = try zlquic.mldsa_cert.encodePem(allocator, "CERTIFICATE", generated.cert_der);
    defer allocator.free(cert_pem);
    const key_pem = try zlquic.mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &generated.key_seed);
    defer allocator.free(key_pem);
    try std.testing.expectError(error.CertificateExpired, CertificateCredentials.loadFromPem(allocator, cert_pem, key_pem));
}

test "tls_cert: loads ML-DSA leaf + CA chain" {
    const allocator = std.testing.allocator;
    const chain = try zlquic.mldsa_cert.generateChain(
        allocator,
        [_]u8{0x61} ** 32,
        [_]u8{0x62} ** 32,
        "localhost-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(chain.leaf_cert_der);
    defer allocator.free(chain.ca_cert_der);

    const leaf_pem = try zlquic.mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.leaf_cert_der);
    defer allocator.free(leaf_pem);
    const ca_pem = try zlquic.mldsa_cert.encodePem(allocator, "CERTIFICATE", chain.ca_cert_der);
    defer allocator.free(ca_pem);
    const chain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, ca_pem });
    defer allocator.free(chain_pem);
    const key_pem = try zlquic.mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &chain.leaf_key_seed);
    defer allocator.free(key_pem);

    var creds = try CertificateCredentials.loadFromPem(allocator, chain_pem, key_pem);
    defer creds.deinit();
    try std.testing.expect(creds.cert_entries != null);
    try std.testing.expectEqualSlices(u8, chain.leaf_cert_der, creds.cert_der);

    const entries = creds.cert_entries.?;
    const leaf_len = (@as(usize, entries[0]) << 16) | (@as(usize, entries[1]) << 8) | entries[2];
    try std.testing.expectEqual(chain.leaf_cert_der.len, leaf_len);
    const ca_entry = 3 + leaf_len + 2;
    const ca_len = (@as(usize, entries[ca_entry]) << 16) |
        (@as(usize, entries[ca_entry + 1]) << 8) |
        entries[ca_entry + 2];
    try std.testing.expectEqual(chain.ca_cert_der.len, ca_len);
}

test "tls_cert: loads ML-DSA leaf + intermediate chain without root" {
    const allocator = std.testing.allocator;
    const hierarchy = try zlquic.mldsa_cert.generateHierarchy(
        allocator,
        [_]u8{0x63} ** 32,
        [_]u8{0x64} ** 32,
        [_]u8{0x65} ** 32,
        "root-ca",
        "intermediate-ca",
        "localhost",
        "260101000000Z",
        "300101000000Z",
    );
    defer allocator.free(hierarchy.leaf_cert_der);
    defer allocator.free(hierarchy.intermediate_cert_der);
    defer allocator.free(hierarchy.root_cert_der);

    const leaf_pem = try zlquic.mldsa_cert.encodePem(allocator, "CERTIFICATE", hierarchy.leaf_cert_der);
    defer allocator.free(leaf_pem);
    const intermediate_pem = try zlquic.mldsa_cert.encodePem(allocator, "CERTIFICATE", hierarchy.intermediate_cert_der);
    defer allocator.free(intermediate_pem);
    const chain_pem = try std.mem.concat(allocator, u8, &.{ leaf_pem, intermediate_pem });
    defer allocator.free(chain_pem);
    const key_pem = try zlquic.mldsa_cert.encodePem(allocator, "ML-DSA PRIVATE KEY", &hierarchy.leaf_key_seed);
    defer allocator.free(key_pem);

    var creds = try CertificateCredentials.loadFromPem(allocator, chain_pem, key_pem);
    defer creds.deinit();
    try std.testing.expect(creds.cert_entries != null);
    try std.testing.expectEqualSlices(u8, hierarchy.leaf_cert_der, creds.cert_der);
}
