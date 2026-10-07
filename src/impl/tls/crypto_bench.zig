const std = @import("std");
const crypto = std.crypto;
const sm = @import("sm_crypto.zig");
const record = @import("tls_record.zig");
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
const X25519 = crypto.dh.X25519;
const EcdsaP256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;
const Sm3 = sm.Sm3;
const Sm4Gcm = sm.Sm4Gcm;

const WARMUP_ROUNDS = 500;

fn nowNs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(std.os.linux.CLOCK.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1_000_000_000 + @as(u64, @intCast(ts.nsec));
}

fn benchmarkAead(comptime name: []const u8, comptime payload_size: usize, comptime Cipher: anytype) void {
    const key = [_]u8{0x42} ** 32;
    const nonce = [_]u8{0x24} ** 12;
    const aad = "TLS13_AAD_RECORD_HEADER_123456";
    var plaintext: [payload_size]u8 = undefined;
    @memset(&plaintext, 0x5a);
    var ciphertext: [payload_size]u8 = undefined;
    var decrypted: [payload_size]u8 = undefined;
    var tag: [16]u8 = undefined;

    // Warmup
    for (0..WARMUP_ROUNDS) |_| {
        Cipher.encrypt(&ciphertext, &tag, &plaintext, aad, nonce, key);
        Cipher.decrypt(&decrypted, &ciphertext, tag, aad, nonce, key) catch unreachable;
    }

    // Benchmark encrypt
    const iterations: usize = if (payload_size <= 256) 100_000 else if (payload_size <= 4096) 50_000 else 10_000;
    const t0 = nowNs();
    for (0..iterations) |_| {
        Cipher.encrypt(&ciphertext, &tag, &plaintext, aad, nonce, key);
    }
    const enc_ns = nowNs() - t0;

    // Benchmark decrypt
    const t1 = nowNs();
    for (0..iterations) |_| {
        Cipher.decrypt(&decrypted, &ciphertext, tag, aad, nonce, key) catch unreachable;
    }
    const dec_ns = nowNs() - t1;

    const total_bytes = @as(f64, @floatFromInt(iterations * payload_size));
    const enc_mb_s = (total_bytes / (@as(f64, @floatFromInt(enc_ns)) / 1e9)) / (1024.0 * 1024.0);
    const dec_mb_s = (total_bytes / (@as(f64, @floatFromInt(dec_ns)) / 1e9)) / (1024.0 * 1024.0);
    const enc_ns_per_op = @as(f64, @floatFromInt(enc_ns)) / @as(f64, @floatFromInt(iterations));
    const dec_ns_per_op = @as(f64, @floatFromInt(dec_ns)) / @as(f64, @floatFromInt(iterations));

    std.debug.print("  | {s:<18} | {d:>5} B | {d:>8.2} MB/s ({d:>5.1} ns) | {d:>8.2} MB/s ({d:>5.1} ns) |\n", .{
        name, payload_size, enc_mb_s, enc_ns_per_op, dec_mb_s, dec_ns_per_op,
    });
}

fn benchmarkSm4Gcm(comptime payload_size: usize) void {
    const key = [_]u8{0x42} ** 16;
    const nonce = [_]u8{0x24} ** 12;
    const aad = "TLS13_AAD_RECORD_HEADER_123456";
    var plaintext: [payload_size]u8 = undefined;
    @memset(&plaintext, 0x5a);
    var ciphertext: [payload_size]u8 = undefined;
    var decrypted: [payload_size]u8 = undefined;
    var tag: [16]u8 = undefined;

    // Warmup
    for (0..WARMUP_ROUNDS) |_| {
        Sm4Gcm.encrypt(&key, &nonce, &plaintext, aad, &ciphertext, &tag) catch unreachable;
        _ = Sm4Gcm.decrypt(&key, &nonce, &ciphertext, &tag, aad, &decrypted) catch unreachable;
    }

    const iterations: usize = if (payload_size <= 256) 30_000 else if (payload_size <= 4096) 10_000 else 2_000;
    const t0 = nowNs();
    for (0..iterations) |_| {
        Sm4Gcm.encrypt(&key, &nonce, &plaintext, aad, &ciphertext, &tag) catch unreachable;
    }
    const enc_ns = nowNs() - t0;

    const t1 = nowNs();
    for (0..iterations) |_| {
        _ = Sm4Gcm.decrypt(&key, &nonce, &ciphertext, &tag, aad, &decrypted) catch unreachable;
    }
    const dec_ns = nowNs() - t1;

    const total_bytes = @as(f64, @floatFromInt(iterations * payload_size));
    const enc_mb_s = (total_bytes / (@as(f64, @floatFromInt(enc_ns)) / 1e9)) / (1024.0 * 1024.0);
    const dec_mb_s = (total_bytes / (@as(f64, @floatFromInt(dec_ns)) / 1e9)) / (1024.0 * 1024.0);
    const enc_ns_per_op = @as(f64, @floatFromInt(enc_ns)) / @as(f64, @floatFromInt(iterations));
    const dec_ns_per_op = @as(f64, @floatFromInt(dec_ns)) / @as(f64, @floatFromInt(iterations));

    std.debug.print("  | {s:<18} | {d:>5} B | {d:>8.2} MB/s ({d:>5.1} ns) | {d:>8.2} MB/s ({d:>5.1} ns) |\n", .{
        "SM4-GCM (国密)", payload_size, enc_mb_s, enc_ns_per_op, dec_mb_s, dec_ns_per_op,
    });
}

const Aes128GcmWrap = struct {
    pub fn encrypt(c: []u8, tag: *[16]u8, p: []const u8, aad: []const u8, nonce: [12]u8, key: [32]u8) void {
        Aes128Gcm.encrypt(c, tag, p, aad, nonce, key[0..16].*);
    }
    pub fn decrypt(p: []u8, c: []const u8, tag: [16]u8, aad: []const u8, nonce: [12]u8, key: [32]u8) !void {
        try Aes128Gcm.decrypt(p, c, tag, aad, nonce, key[0..16].*);
    }
};

const Aes256GcmWrap = struct {
    pub fn encrypt(c: []u8, tag: *[16]u8, p: []const u8, aad: []const u8, nonce: [12]u8, key: [32]u8) void {
        Aes256Gcm.encrypt(c, tag, p, aad, nonce, key);
    }
    pub fn decrypt(p: []u8, c: []const u8, tag: [16]u8, aad: []const u8, nonce: [12]u8, key: [32]u8) !void {
        try Aes256Gcm.decrypt(p, c, tag, aad, nonce, key);
    }
};

const ChaCha20Poly1305Wrap = struct {
    pub fn encrypt(c: []u8, tag: *[16]u8, p: []const u8, aad: []const u8, nonce: [12]u8, key: [32]u8) void {
        ChaCha20Poly1305.encrypt(c, tag, p, aad, nonce, key);
    }
    pub fn decrypt(p: []u8, c: []const u8, tag: [16]u8, aad: []const u8, nonce: [12]u8, key: [32]u8) !void {
        try ChaCha20Poly1305.decrypt(p, c, tag, aad, nonce, key);
    }
};

fn benchmarkHashes() void {
    std.debug.print("\n=== 2. 摘要/哈希算法性能基准 (1KB 载荷) ===\n", .{});
    std.debug.print("  | {s:<18} | {s:<14} | {s:<16} |\n", .{ "算法 (Hash)", "吞吐量 (MB/s)", "单次耗时 (ns)" });
    std.debug.print("  |--------------------|----------------|------------------|\n", .{});

    var data: [1024]u8 = undefined;
    @memset(&data, 0xaa);
    const iters = 50_000;

    // SHA-256
    var out_sha256: [32]u8 = undefined;
    var t0 = nowNs();
    for (0..iters) |_| {
        Sha256.hash(&data, &out_sha256, .{});
    }
    var ns = nowNs() - t0;
    var mb_s = (@as(f64, @floatFromInt(iters * 1024)) / (@as(f64, @floatFromInt(ns)) / 1e9)) / (1024.0 * 1024.0);
    std.debug.print("  | {s:<18} | {d:>11.2} MB/s | {d:>10.1} ns/op |\n", .{ "SHA-256", mb_s, @as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(iters)) });

    // SHA-384
    var out_sha384: [48]u8 = undefined;
    t0 = nowNs();
    for (0..iters) |_| {
        Sha384.hash(&data, &out_sha384, .{});
    }
    ns = nowNs() - t0;
    mb_s = (@as(f64, @floatFromInt(iters * 1024)) / (@as(f64, @floatFromInt(ns)) / 1e9)) / (1024.0 * 1024.0);
    std.debug.print("  | {s:<18} | {d:>11.2} MB/s | {d:>10.1} ns/op |\n", .{ "SHA-384", mb_s, @as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(iters)) });

    // SM3
    var out_sm3: [32]u8 = undefined;
    t0 = nowNs();
    for (0..iters) |_| {
        Sm3.hash(&data, &out_sm3);
    }
    ns = nowNs() - t0;
    mb_s = (@as(f64, @floatFromInt(iters * 1024)) / (@as(f64, @floatFromInt(ns)) / 1e9)) / (1024.0 * 1024.0);
    std.debug.print("  | {s:<18} | {d:>11.2} MB/s | {d:>10.1} ns/op |\n", .{ "SM3 (国密)", mb_s, @as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(iters)) });
}

fn benchmarkAsymmetric() void {
    std.debug.print("\n=== 3. 非对称密码学原语基准 (ECDHE & 签名认证) ===\n", .{});
    std.debug.print("  | {s:<24} | {s:<16} | {s:<16} |\n", .{ "操作类型 (Operation)", "速率 (ops/sec)", "单次耗时 (us/op)" });
    std.debug.print("  |--------------------------|------------------|------------------|\n", .{});

    // X25519 Scalarmult (Diffie-Hellman Key Exchange)
    const seed1 = [_]u8{0x11} ** 32;
    const seed2 = [_]u8{0x22} ** 32;
    const kp1 = X25519.KeyPair.generateDeterministic(seed1) catch unreachable;
    const kp2 = X25519.KeyPair.generateDeterministic(seed2) catch unreachable;
    const x_iters = 5_000;
    var t0 = nowNs();
    for (0..x_iters) |_| {
        _ = X25519.scalarmult(kp1.secret_key, kp2.public_key) catch unreachable;
    }
    var ns = nowNs() - t0;
    var ops = @as(f64, @floatFromInt(x_iters)) / (@as(f64, @floatFromInt(ns)) / 1e9);
    var us_per_op = (@as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(x_iters))) / 1000.0;
    std.debug.print("  | {s:<24} | {d:>12.1} ops/s | {d:>10.2} us/op |\n", .{ "X25519 Key Exchange", ops, us_per_op });

    // ECDSA P-256 Sign
    const p256_seed = [_]u8{0x33} ** 32;
    const p256_kp = EcdsaP256.KeyPair.generateDeterministic(p256_seed) catch unreachable;
    const msg = "TLS 1.3 Server CertificateVerify Transcript Hash 123456";
    const sign_iters = 2_000;
    var sig = p256_kp.sign(msg, null) catch unreachable;
    t0 = nowNs();
    for (0..sign_iters) |_| {
        sig = p256_kp.sign(msg, null) catch unreachable;
    }
    ns = nowNs() - t0;
    ops = @as(f64, @floatFromInt(sign_iters)) / (@as(f64, @floatFromInt(ns)) / 1e9);
    us_per_op = (@as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(sign_iters))) / 1000.0;
    std.debug.print("  | {s:<24} | {d:>12.1} ops/s | {d:>10.2} us/op |\n", .{ "ECDSA P-256 Sign", ops, us_per_op });

    // ECDSA P-256 Verify
    const verify_iters = 2_000;
    t0 = nowNs();
    for (0..verify_iters) |_| {
        sig.verify(msg, p256_kp.public_key) catch unreachable;
    }
    ns = nowNs() - t0;
    ops = @as(f64, @floatFromInt(verify_iters)) / (@as(f64, @floatFromInt(ns)) / 1e9);
    us_per_op = (@as(f64, @floatFromInt(ns)) / @as(f64, @floatFromInt(verify_iters))) / 1000.0;
    std.debug.print("  | {s:<24} | {d:>12.1} ops/s | {d:>10.2} us/op |\n", .{ "ECDSA P-256 Verify", ops, us_per_op });
}

pub fn main() !void {
    std.debug.print("\n========================================================================================\n", .{});
    std.debug.print("   zlstack / zlcore 密码学算法综合性能基准测试 (ReleaseFast + Native CPU 加速)   \n", .{});
    std.debug.print("========================================================================================\n\n", .{});

    std.debug.print("=== 1. 对称 AEAD 加密/解密性能对比 ===\n", .{});
    std.debug.print("  | {s:<18} | {s:<8} | {s:<28} | {s:<28} |\n", .{ "密码套件 (AEAD)", "载荷大小", "加密吞吐 / 延迟", "解密吞吐 / 延迟" });
    std.debug.print("  |--------------------|----------|------------------------------|------------------------------|\n", .{});

    inline for ([_]usize{ 64, 1024, 4096, 16384 }) |sz| {
        benchmarkAead("AES-128-GCM", sz, Aes128GcmWrap);
        benchmarkAead("AES-256-GCM", sz, Aes256GcmWrap);
        benchmarkAead("ChaCha20-Poly1305", sz, ChaCha20Poly1305Wrap);
        benchmarkSm4Gcm(sz);
        std.debug.print("  |--------------------|----------|------------------------------|------------------------------|\n", .{});
    }

    benchmarkHashes();
    benchmarkAsymmetric();
    std.debug.print("\n========================================================================================\n\n", .{});
}
