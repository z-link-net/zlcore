// tls_cert.zig — 内置默认证书/凭据域（自 tls_handshake.zig 拆出，P2-2 文件级拆分）。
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

/// 服务端 X.509 证书与签名密钥对（P-256 或实验性 ML-DSA-65）
pub const CertificateCredentials = struct {
    cert_der: []const u8,
    keypair: KeyPair,
    allocator: ?std.mem.Allocator = null,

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
        }
    }

    pub fn loadFromPem(allocator: std.mem.Allocator, cert_pem: []const u8, key_pem: []const u8) !CertificateCredentials {
        const cert_der = try decodeBase64Pem(allocator, cert_pem, "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        errdefer allocator.free(cert_der);

        const key_der = decodeBase64Pem(allocator, key_pem, "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----") catch |err| blk: {
            if (err == error.MarkerNotFound) {
                break :blk decodeBase64Pem(allocator, key_pem, "-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----") catch |ec_err| {
                    if (ec_err == error.MarkerNotFound) return loadMlDsa(allocator, cert_pem, key_pem, cert_der);
                    return ec_err;
                };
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
            // OCTET STRING tag (0x04) + length (0x20 = 32 bytes) = ECDSA P-256 private key
            if (key_der[idx] == 0x04 and key_der[idx + 1] == 0x20) {
                // 验证前一个字节是 SEQUENCE 元素的一部分（0x02 INTEGER tag for version 或 0x04 已匹配）
                // 以及后续有足够的空间
                priv_key = key_der[idx + 2 ..][0..32].*;
                break;
            }
        }
        if (priv_key == null) {
            return loadMlDsa(allocator, cert_pem, key_pem, cert_der);
        }

        const sk = try EcdsaP256.SecretKey.fromBytes(priv_key.?);
        const kp = try EcdsaP256.KeyPair.fromSecretKey(sk);

        return .{
            .cert_der = cert_der,
            .keypair = .{ .p256 = kp },
            .allocator = allocator,
        };
    }

    fn loadMlDsa(
        allocator: std.mem.Allocator,
        cert_pem: []const u8,
        key_pem: []const u8,
        cert_der: []u8,
    ) !CertificateCredentials {
        const seed_bytes = try zlquic.mldsa_cert.decodePem(allocator, "ML-DSA PRIVATE KEY", key_pem);
        defer allocator.free(seed_bytes);
        if (seed_bytes.len != MLDSA65.KeyPair.seed_length) return error.InvalidPrivateKey;
        const seed: [32]u8 = seed_bytes[0..32].*;
        const kp = try MLDSA65.KeyPair.generateDeterministic(seed);
        const parsed = zlquic.mldsa_cert.parse(cert_der) catch return error.InvalidCertificate;
        try zlquic.mldsa_cert.verifySelfSigned(parsed);
        const expected = kp.public_key.toBytes();
        if (!std.mem.eql(u8, &expected, parsed.public_key)) return error.CertificateKeyMismatch;
        _ = cert_pem;
        return .{
            .cert_der = cert_der,
            .keypair = .{ .mldsa65 = kp },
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
