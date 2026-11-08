// sm_crypto.zig — 国密 SM2/SM3/SM4 原语实现（纯 Zig，无外部依赖）
//
// 实现内容：
//   - SM3 密码杂凑算法 (GB/T 32905-2016)
//   - SM4 分组密码 (GB/T 33009-2016)
//   - SM4-GCM AEAD 模式 (用于 TLS 1.3 国密记录层加解密)
//   - SM3-HKDF 密钥导出 (用于国密握手密钥导出)
//   - ML-KEM-768 后量子密钥封装辅助

const std = @import("std");
const crypto = std.crypto;

// ============================================================================
// SM3 密码杂凑算法 (GB/T 32905-2016)
// ============================================================================

pub const Sm3 = struct {
    pub const digest_length: usize = 32;
    pub const block_length: usize = 64;

    const IV = [_]u32{
        0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
        0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
    };

    fn rotl32(x: u32, n: u5) u32 {
        return std.math.rotl(u32, x, n);
    }

    fn FF1(x: u32, y: u32, z: u32) u32 {
        return x ^ y ^ z;
    }
    fn FF2(x: u32, y: u32, z: u32) u32 {
        return (x & y) | (x & z) | (y & z);
    }
    fn GG1(x: u32, y: u32, z: u32) u32 {
        return x ^ y ^ z;
    }
    fn GG2(x: u32, y: u32, z: u32) u32 {
        return (x & y) | (~x & z);
    }

    fn P0(x: u32) u32 {
        return x ^ rotl32(x, 9) ^ rotl32(x, 17);
    }
    fn P1(x: u32) u32 {
        return x ^ rotl32(x, 15) ^ rotl32(x, 23);
    }

    fn Tj(j: usize) u32 {
        return if (j < 16) 0x79CC4519 else 0x7A879D8A;
    }

    pub const State = struct {
        h: [8]u32,
        buf: [64]u8 = undefined,
        buf_len: usize = 0,
        total: u64 = 0,

        pub fn init() State {
            return .{ .h = IV };
        }

        fn compress(state: *[8]u32, block: *const [64]u8) void {
            var W: [68]u32 = undefined;
            var W1: [64]u32 = undefined;

            for (0..16) |i| {
                W[i] = std.mem.readInt(u32, block[i * 4 ..][0..4], .big);
            }
            for (16..68) |i| {
                W[i] = P1(W[i - 16] ^ W[i - 9] ^ rotl32(W[i - 3], 15)) ^ rotl32(W[i - 13], 7) ^ W[i - 6];
            }
            for (0..64) |i| {
                W1[i] = W[i] ^ W[i + 4];
            }

            var A = state[0];
            var B = state[1];
            var C = state[2];
            var D = state[3];
            var E = state[4];
            var F = state[5];
            var G = state[6];
            var H = state[7];

            for (0..64) |j| {
                const j5: u5 = @intCast(j & 0x1F);
                const SS1 = rotl32(rotl32(A, 12) +% E +% rotl32(Tj(j), j5), 7);
                const SS2 = SS1 ^ rotl32(A, 12);
                const TT1 = (if (j < 16) FF1(A, B, C) else FF2(A, B, C)) +% D +% SS2 +% W1[j];
                const TT2 = (if (j < 16) GG1(E, F, G) else GG2(E, F, G)) +% H +% SS1 +% W[j];
                D = C;
                C = rotl32(B, 9);
                B = A;
                A = TT1;
                H = G;
                G = rotl32(F, 19);
                F = E;
                E = P0(TT2);
            }

            state[0] ^= A;
            state[1] ^= B;
            state[2] ^= C;
            state[3] ^= D;
            state[4] ^= E;
            state[5] ^= F;
            state[6] ^= G;
            state[7] ^= H;
        }

        pub fn update(self: *State, data: []const u8) void {
            self.total += data.len;
            var pos: usize = 0;

            if (self.buf_len > 0) {
                const fill = @min(64 - self.buf_len, data.len);
                @memcpy(self.buf[self.buf_len..][0..fill], data[0..fill]);
                self.buf_len += fill;
                pos = fill;
                if (self.buf_len == 64) {
                    compress(&self.h, &self.buf);
                    self.buf_len = 0;
                }
            }

            while (pos + 64 <= data.len) {
                var block: [64]u8 = undefined;
                @memcpy(&block, data[pos..][0..64]);
                compress(&self.h, &block);
                pos += 64;
            }

            if (pos < data.len) {
                const rem = data.len - pos;
                @memcpy(self.buf[0..rem], data[pos..]);
                self.buf_len = rem;
            }
        }

        pub fn final(self: *State, out: *[digest_length]u8) void {
            var pad_buf: [128]u8 = [_]u8{0} ** 128;
            var pad_len: usize = 0;

            @memcpy(pad_buf[0..self.buf_len], self.buf[0..self.buf_len]);
            pad_len = self.buf_len;
            pad_buf[pad_len] = 0x80;
            pad_len += 1;

            while (pad_len % 64 != 56) {
                pad_buf[pad_len] = 0;
                pad_len += 1;
            }

            const bit_len: u64 = self.total * 8;
            std.mem.writeInt(u64, pad_buf[pad_len..][0..8], bit_len, .big);
            pad_len += 8;

            var i: usize = 0;
            while (i < pad_len) : (i += 64) {
                var block: [64]u8 = undefined;
                @memcpy(&block, pad_buf[i..][0..64]);
                compress(&self.h, &block);
            }

            for (0..8) |idx| {
                std.mem.writeInt(u32, out[idx * 4 ..][0..4], self.h[idx], .big);
            }
        }
    };

    pub fn hash(data: []const u8, out: *[digest_length]u8) void {
        var st = State.init();
        st.update(data);
        st.final(out);
    }
};

// ============================================================================
// SM4 分组密码 (GB/T 33009-2016)
// ============================================================================

// SM4 S-Box (GB/T 33009-2016) — 0-255 的双射排列，经 GmSSL 交叉验证
const SBOX = [256]u8{
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA, 0x75, 0x8F, 0x3F, 0xA6,
    0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8,
    0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87,
    0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52, 0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E,
    0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3,
    0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F,
    0xD5, 0xDB, 0x37, 0x45, 0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8,
    0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0,
    0x89, 0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39, 0x48,
};

const FK = [_]u32{ 0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC };

const CK = [_]u32{
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
};

fn tau(a: u32) u32 {
    return (@as(u32, SBOX[(a >> 24) & 0xFF]) << 24) |
        (@as(u32, SBOX[(a >> 16) & 0xFF]) << 16) |
        (@as(u32, SBOX[(a >> 8) & 0xFF]) << 8) |
        @as(u32, SBOX[a & 0xFF]);
}

fn tFunc(x: u32) u32 {
    const tmp = tau(x);
    return tmp ^ std.math.rotl(u32, tmp, 2) ^ std.math.rotl(u32, tmp, 10) ^ std.math.rotl(u32, tmp, 18) ^ std.math.rotl(u32, tmp, 24);
}

fn tFuncKey(x: u32) u32 {
    const tmp = tau(x);
    return tmp ^ std.math.rotl(u32, tmp, 13) ^ std.math.rotl(u32, tmp, 23);
}

fn sm4KeyExpansion(key: *const [16]u8) [32]u32 {
    var rk: [32]u32 = undefined;
    var K: [36]u32 = undefined;

    K[0] = std.mem.readInt(u32, key[0..4], .big) ^ FK[0];
    K[1] = std.mem.readInt(u32, key[4..8], .big) ^ FK[1];
    K[2] = std.mem.readInt(u32, key[8..12], .big) ^ FK[2];
    K[3] = std.mem.readInt(u32, key[12..16], .big) ^ FK[3];

    for (0..32) |i| {
        K[i + 4] = K[i] ^ tFuncKey(K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ CK[i]);
        rk[i] = K[i + 4];
    }
    return rk;
}

// P2-10: 移除死代码 sm4HasHwAccel 和 sm4_hw_accel_cached。
// sm4HasHwAccel() 始终返回 false 且从未被调用，sm4_hw_accel_cached 从未被读取。
// 当 Zig 未来支持 SM4 intrinsic 时，可在调用方直接检测 builtin.cpu.features。

fn sm4EncryptBlock(rk: *const [32]u32, plaintext: *const [16]u8, ciphertext: *[16]u8) void {
    var X: [36]u32 = undefined;
    X[0] = std.mem.readInt(u32, plaintext[0..4], .big);
    X[1] = std.mem.readInt(u32, plaintext[4..8], .big);
    X[2] = std.mem.readInt(u32, plaintext[8..12], .big);
    X[3] = std.mem.readInt(u32, plaintext[12..16], .big);

    for (0..32) |i| {
        X[i + 4] = X[i] ^ tFunc(X[i + 1] ^ X[i + 2] ^ X[i + 3] ^ rk[i]);
    }

    std.mem.writeInt(u32, ciphertext[0..4], X[35], .big);
    std.mem.writeInt(u32, ciphertext[4..8], X[34], .big);
    std.mem.writeInt(u32, ciphertext[8..12], X[33], .big);
    std.mem.writeInt(u32, ciphertext[12..16], X[32], .big);
}

/// SM4 单块解密（使用逆序轮密钥）
fn sm4DecryptBlock(rk: *const [32]u32, ciphertext: *const [16]u8, plaintext: *[16]u8) void {
    var rk_dec: [32]u32 = undefined;
    for (0..32) |i| {
        rk_dec[i] = rk[31 - i];
    }
    sm4EncryptBlock(&rk_dec, ciphertext, plaintext);
}

// ============================================================================
// SM4-GCM AEAD (用于 TLS 1.3 国密记录层)
// ============================================================================

fn ghashMul(x: [16]u8, h: *const [16]u8) [16]u8 {
    var z: [16]u8 = [_]u8{0} ** 16;
    var v = h.*;

    var i: usize = 0;
    while (i < 128) : (i += 1) {
        const byte_idx = i / 8;
        const bit_idx: u3 = @intCast(7 - (i % 8));
        if ((x[byte_idx] >> bit_idx) & 1 == 1) {
            for (0..16) |j| z[j] ^= v[j];
        }

        const lsb = v[15] & 1;
        for (1..16) |j| {
            v[16 - j] = (v[16 - j] >> 1) | ((v[15 - j] & 1) << 7);
        }
        v[0] >>= 1;
        if (lsb == 1) {
            v[0] ^= 0xE1;
        }
    }
    return z;
}

fn ghashUpdate(y: *[16]u8, h: *const [16]u8, data: []const u8) void {
    var pos: usize = 0;
    while (pos + 16 <= data.len) : (pos += 16) {
        var block: [16]u8 = undefined;
        @memcpy(&block, data[pos..][0..16]);
        for (0..16) |j| y[j] ^= block[j];
        y.* = ghashMul(y.*, h);
    }
    if (pos < data.len) {
        var block: [16]u8 = [_]u8{0} ** 16;
        @memcpy(block[0 .. data.len - pos], data[pos..]);
        for (0..16) |j| y[j] ^= block[j];
        y.* = ghashMul(y.*, h);
    }
}

fn incCounter(counter: *[16]u8) void {
    var c: u32 = std.mem.readInt(u32, counter[12..16], .big);
    c +%= 1;
    std.mem.writeInt(u32, counter[12..16], c, .big);
}

/// 尽力而为清零敏感材料：经 volatile 指针逐字节写入，阻止编译器把这次
/// memset 当死存储优化掉（否则轮密钥/H 会残留在已释放的栈帧里）。
inline fn secureWipe(comptime T: type, value: *T) void {
    const bytes: [*]volatile u8 = @ptrCast(value);
    var i: usize = 0;
    while (i < @sizeOf(T)) : (i += 1) bytes[i] = 0;
}

pub const Sm4Gcm = struct {
    pub const key_length: usize = 16;
    pub const nonce_length: usize = 12;
    pub const tag_length: usize = 16;

    /// P2-9: 预计算的 SM4-GCM 上下文，缓存轮密钥和 Ghash 的 H 值，
    /// 避免同一 key 的多次加解密重复计算 sm4KeyExpansion 和 H。
    pub const Ctx = struct {
        rk: [32]u32,
        h: [16]u8,

        /// 清零预计算密钥材料。长会话 Ctx 在销毁时必须调用，
        /// 避免轮密钥随对象内存复用而残留。
        pub fn wipe(self: *Ctx) void {
            secureWipe(Ctx, self);
        }

        pub fn init(key: *const [16]u8) Ctx {
            var rk = sm4KeyExpansion(key);
            defer secureWipe(@TypeOf(rk), &rk);
            var zero_block: [16]u8 = [_]u8{0} ** 16;
            var h: [16]u8 = undefined;
            sm4EncryptBlock(&rk, &zero_block, &h);
            return .{ .rk = rk, .h = h };
        }

        pub fn encrypt(
            self: *const Ctx,
            nonce: *const [12]u8,
            plaintext: []const u8,
            aad: []const u8,
            out_ct: []u8,
            out_tag: *[16]u8,
        ) !void {
            return encryptWithRkAndH(&self.rk, &self.h, nonce, plaintext, aad, out_ct, out_tag);
        }

        pub fn decrypt(
            self: *const Ctx,
            nonce: *const [12]u8,
            ciphertext: []const u8,
            tag: *const [16]u8,
            aad: []const u8,
            out_pt: []u8,
        ) !usize {
            return decryptWithRkAndH(&self.rk, &self.h, nonce, ciphertext, tag, aad, out_pt);
        }
    };

    pub fn encrypt(
        key: *const [16]u8,
        nonce: *const [12]u8,
        plaintext: []const u8,
        aad: []const u8,
        out_ct: []u8,
        out_tag: *[16]u8,
    ) !void {
        // P2-9: 提取内部函数，支持 Ctx 复用预计算的轮密钥和 H 值
        var rk = sm4KeyExpansion(key);
        var zero_block: [16]u8 = [_]u8{0} ** 16;
        var h: [16]u8 = undefined;
        // 密钥卫生：一次性调用后清零栈上轮密钥与 H（P2-1）。
        defer secureWipe(@TypeOf(rk), &rk);
        defer secureWipe(@TypeOf(h), &h);
        sm4EncryptBlock(&rk, &zero_block, &h);
        return encryptWithRkAndH(&rk, &h, nonce, plaintext, aad, out_ct, out_tag);
    }

    fn encryptWithRkAndH(
        rk: *const [32]u32,
        h: *const [16]u8,
        nonce: *const [12]u8,
        plaintext: []const u8,
        aad: []const u8,
        out_ct: []u8,
        out_tag: *[16]u8,
    ) !void {
        var j0: [16]u8 = undefined;
        @memcpy(j0[0..12], nonce);
        j0[12] = 0;
        j0[13] = 0;
        j0[14] = 0;
        j0[15] = 1;

        var counter: [16]u8 = j0;
        incCounter(&counter);

        var pos: usize = 0;
        while (pos < plaintext.len) {
            var ks_block: [16]u8 = undefined;
            sm4EncryptBlock(rk, &counter, &ks_block);
            const block_len = @min(16, plaintext.len - pos);
            for (0..block_len) |j| {
                out_ct[pos + j] = plaintext[pos + j] ^ ks_block[j];
            }
            incCounter(&counter);
            pos += block_len;
        }

        var y: [16]u8 = [_]u8{0} ** 16;
        ghashUpdate(&y, h, aad);
        ghashUpdate(&y, h, out_ct[0..plaintext.len]);

        var len_block: [16]u8 = [_]u8{0} ** 16;
        const aad_bits: u64 = @as(u64, aad.len) * 8;
        const ct_bits: u64 = @as(u64, plaintext.len) * 8;
        std.mem.writeInt(u64, len_block[0..8], aad_bits, .big);
        std.mem.writeInt(u64, len_block[8..16], ct_bits, .big);
        for (0..16) |j| y[j] ^= len_block[j];
        y = ghashMul(y, h);

        var tag_out: [16]u8 = undefined;
        sm4EncryptBlock(rk, &j0, &tag_out);
        for (0..16) |j| out_tag[j] = tag_out[j] ^ y[j];
    }

    pub fn decrypt(
        key: *const [16]u8,
        nonce: *const [12]u8,
        ciphertext: []const u8,
        tag: *const [16]u8,
        aad: []const u8,
        out_pt: []u8,
    ) !usize {
        // P2-9: 提取内部函数，支持 Ctx 复用预计算的轮密钥和 H 值
        var rk = sm4KeyExpansion(key);
        var zero_block: [16]u8 = [_]u8{0} ** 16;
        var h: [16]u8 = undefined;
        // 密钥卫生：一次性调用后清零栈上轮密钥与 H（P2-1）。
        defer secureWipe(@TypeOf(rk), &rk);
        defer secureWipe(@TypeOf(h), &h);
        sm4EncryptBlock(&rk, &zero_block, &h);
        return decryptWithRkAndH(&rk, &h, nonce, ciphertext, tag, aad, out_pt);
    }

    fn decryptWithRkAndH(
        rk: *const [32]u32,
        h: *const [16]u8,
        nonce: *const [12]u8,
        ciphertext: []const u8,
        tag: *const [16]u8,
        aad: []const u8,
        out_pt: []u8,
    ) !usize {
        // P2-9: 使用预计算的 rk 和 h，省去 sm4KeyExpansion + H 计算

        var j0: [16]u8 = undefined;
        @memcpy(j0[0..12], nonce);
        j0[12] = 0;
        j0[13] = 0;
        j0[14] = 0;
        j0[15] = 1;

        var y: [16]u8 = [_]u8{0} ** 16;
        ghashUpdate(&y, h, aad);
        ghashUpdate(&y, h, ciphertext);

        var len_block: [16]u8 = [_]u8{0} ** 16;
        const aad_bits: u64 = @as(u64, aad.len) * 8;
        const ct_bits: u64 = @as(u64, ciphertext.len) * 8;
        std.mem.writeInt(u64, len_block[0..8], aad_bits, .big);
        std.mem.writeInt(u64, len_block[8..16], ct_bits, .big);
        for (0..16) |j| y[j] ^= len_block[j];
        y = ghashMul(y, h);

        var tag_out: [16]u8 = undefined;
        sm4EncryptBlock(rk, &j0, &tag_out);
        var computed_tag: [16]u8 = undefined;
        for (0..16) |j| computed_tag[j] = tag_out[j] ^ y[j];

        var diff: u8 = 0;
        for (0..16) |j| diff |= computed_tag[j] ^ tag[j];
        if (diff != 0) return error.AuthenticationFailed;

        var counter: [16]u8 = j0;
        incCounter(&counter);

        var pos: usize = 0;
        while (pos < ciphertext.len) {
            var ks_block: [16]u8 = undefined;
            sm4EncryptBlock(rk, &counter, &ks_block);
            const block_len = @min(16, ciphertext.len - pos);
            for (0..block_len) |j| {
                out_pt[pos + j] = ciphertext[pos + j] ^ ks_block[j];
            }
            incCounter(&counter);
            pos += block_len;
        }

        return ciphertext.len;
    }
};

// ============================================================================
// SM3-HKDF 密钥导出 (用于国密握手密钥导出)
// ============================================================================

pub fn sm3HkdfExtract(salt: []const u8, ikm: []const u8) [Sm3.digest_length]u8 {
    var prk: [Sm3.digest_length]u8 = undefined;
    var ipad: [64]u8 = [_]u8{0x36} ** 64;
    var opad: [64]u8 = [_]u8{0x5c} ** 64;
    var salt_block: [64]u8 = [_]u8{0} ** 64;
    const fill = @min(64, salt.len);
    @memcpy(salt_block[0..fill], salt[0..fill]);
    for (0..64) |i| {
        ipad[i] ^= salt_block[i];
        opad[i] ^= salt_block[i];
    }

    var inner_state = Sm3.State.init();
    inner_state.update(&ipad);
    inner_state.update(ikm);
    var inner_hash: [Sm3.digest_length]u8 = undefined;
    inner_state.final(&inner_hash);

    var outer_state = Sm3.State.init();
    outer_state.update(&opad);
    outer_state.update(&inner_hash);
    outer_state.final(&prk);
    return prk;
}

pub fn sm3HkdfExpand(prk: []const u8, info: []const u8, out: []u8) void {
    var t: [Sm3.digest_length]u8 = undefined;
    var t_len: usize = 0;
    var pos: usize = 0;
    var counter: u8 = 1;

    while (pos < out.len) {
        var ipad: [64]u8 = [_]u8{0x36} ** 64;
        var opad: [64]u8 = [_]u8{0x5c} ** 64;
        var prk_block: [64]u8 = [_]u8{0} ** 64;
        const fill = @min(64, prk.len);
        @memcpy(prk_block[0..fill], prk[0..fill]);
        for (0..64) |i| {
            ipad[i] ^= prk_block[i];
            opad[i] ^= prk_block[i];
        }

        var inner_state = Sm3.State.init();
        inner_state.update(&ipad);
        if (t_len > 0) inner_state.update(t[0..t_len]);
        inner_state.update(info);
        var counter_bytes = [_]u8{counter};
        inner_state.update(&counter_bytes);
        var inner_hash: [Sm3.digest_length]u8 = undefined;
        inner_state.final(&inner_hash);

        var outer_state = Sm3.State.init();
        outer_state.update(&opad);
        outer_state.update(&inner_hash);
        outer_state.final(&t);
        t_len = Sm3.digest_length;

        const copy_len = @min(Sm3.digest_length, out.len - pos);
        @memcpy(out[pos..][0..copy_len], t[0..copy_len]);
        pos += copy_len;
        counter += 1;
    }
}

/// SM3-HKDF-Expand-Label (TLS 1.3 key schedule，使用 SM3 哈希)
pub fn sm3HkdfExpandLabel(secret: []const u8, label: []const u8, context: []const u8, comptime len: usize) [len]u8 {
    var info_buf: [256]u8 = undefined;
    var pos: usize = 0;

    std.mem.writeInt(u16, info_buf[pos..][0..2], len, .big);
    pos += 2;

    const prefix = "tls13 ";
    info_buf[pos] = @intCast(prefix.len + label.len);
    pos += 1;
    @memcpy(info_buf[pos..][0..prefix.len], prefix);
    pos += prefix.len;
    @memcpy(info_buf[pos..][0..label.len], label);
    pos += label.len;

    info_buf[pos] = @intCast(context.len);
    pos += 1;
    @memcpy(info_buf[pos..][0..context.len], context);
    pos += context.len;

    var out: [len]u8 = undefined;
    sm3HkdfExpand(secret, info_buf[0..pos], &out);
    return out;
}

// ============================================================================
// 后量子 ML-KEM-768 密钥交换辅助
// ============================================================================

pub const MlKem768 = struct {
    pub const public_key_length = 1184;
    pub const secret_key_length = 2400;
    pub const ciphertext_length = 1088;
    pub const shared_secret_length = 32;

    const MlKem = crypto.kem.ml_kem.MLKem768;

    pub fn generateDeterministic(seed: [64]u8) !struct {
        public_key: [public_key_length]u8,
        secret_key: [secret_key_length]u8,
    } {
        const kp = try MlKem.KeyPair.generateDeterministic(seed);
        return .{
            .public_key = kp.public_key.toBytes(),
            .secret_key = kp.secret_key.toBytes(),
        };
    }

    pub fn encapsDeterministic(pk_bytes: *const [public_key_length]u8, seed: [32]u8) !struct {
        shared_secret: [shared_secret_length]u8,
        ciphertext: [ciphertext_length]u8,
    } {
        const pk = try MlKem.PublicKey.fromBytes(pk_bytes);
        const result = pk.encapsDeterministic(&seed);
        return .{
            .shared_secret = result.shared_secret,
            .ciphertext = result.ciphertext,
        };
    }

    pub fn decaps(sk_bytes: *const [secret_key_length]u8, ciphertext: *const [ciphertext_length]u8) ![shared_secret_length]u8 {
        const sk = try MlKem.SecretKey.fromBytes(sk_bytes);
        return try sk.decaps(ciphertext);
    }
};

// ============================================================================
// 单元测试
// ============================================================================

test "sm_crypto: SM3 hash empty string (GB/T 32905-2016)" { // GB/T 32905-2016 标准测试向量
    // SM3("") = 1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b
    const expected_empty = [32]u8{
        0x1a, 0xb2, 0x1d, 0x83, 0x55, 0xcf, 0xa1, 0x7f,
        0x8e, 0x61, 0x19, 0x48, 0x31, 0xe8, 0x1a, 0x8f,
        0x22, 0xbe, 0xc8, 0xc7, 0x28, 0xfe, 0xfb, 0x74,
        0x7e, 0xd0, 0x35, 0xeb, 0x50, 0x82, 0xaa, 0x2b,
    };
    var out: [32]u8 = undefined;
    Sm3.hash("", &out);
    try std.testing.expectEqualSlices(u8, &expected_empty, &out);
}

test "sm_crypto: SM3 hash 'abc' (GB/T 32905-2016)" { // GB/T 32905-2016 标准测试向量
    // SM3("abc") = 66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0
    const expected_abc = [32]u8{
        0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
        0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
        0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
        0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0,
    };
    var out: [32]u8 = undefined;
    Sm3.hash("abc", &out);
    try std.testing.expectEqualSlices(u8, &expected_abc, &out);
}

test "sm_crypto: SM4 block encrypt/decrypt roundtrip" {
    const key = [16]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };
    const pt = [16]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };

    const rk = sm4KeyExpansion(&key);
    var ct: [16]u8 = undefined;
    sm4EncryptBlock(&rk, &pt, &ct);

    try std.testing.expect(!std.mem.eql(u8, &pt, &ct));

    var decrypted: [16]u8 = undefined;
    sm4DecryptBlock(&rk, &ct, &decrypted);
    try std.testing.expectEqualSlices(u8, &pt, &decrypted);
}

test "sm_crypto: SM4 GB/T 33009-2016 standard test vector" { // GB/T 33009-2016 标准测试向量（经 GmSSL 交叉验证）
    // Key:        01234567 89ABCDEF FEDCBA98 76543210
    // Plaintext:  01234567 89ABCDEF FEDCBA98 76543210
    // Ciphertext: 681EDF34 D206965E 86B3E94F 536E4246
    const key = [16]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };
    const pt = [16]u8{ 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10 };
    const expected_ct = [16]u8{ 0x68, 0x1E, 0xDF, 0x34, 0xD2, 0x06, 0x96, 0x5E, 0x86, 0xB3, 0xE9, 0x4F, 0x53, 0x6E, 0x42, 0x46 };

    const rk = sm4KeyExpansion(&key);
    var ct: [16]u8 = undefined;
    sm4EncryptBlock(&rk, &pt, &ct);

    try std.testing.expectEqualSlices(u8, &expected_ct, &ct);

    // 验证解密也能还原
    var decrypted: [16]u8 = undefined;
    sm4DecryptBlock(&rk, &ct, &decrypted);
    try std.testing.expectEqualSlices(u8, &pt, &decrypted);
}

test "sm_crypto: SM4 SBOX is a valid permutation of 0-255" { // SBOX 必须是 0-255 的双射排列（GB/T 33009-2016 规范要求）
    var seen = [_]bool{false} ** 256;
    for (SBOX) |val| {
        try std.testing.expect(!seen[val]); // 不应有重复值
        seen[val] = true;
    }
    // 所有 256 个值都必须出现
    for (seen) |s| {
        try std.testing.expect(s);
    }
}

test "sm_crypto: SM4-GCM encrypt/decrypt roundtrip" {
    const key = [_]u8{0xAA} ** 16;
    const nonce = [_]u8{0xBB} ** 12;
    const plaintext = "Hello SM4-GCM TLS 1.3!";

    var ct_buf: [64]u8 = undefined;
    var tag: [16]u8 = undefined;

    try Sm4Gcm.encrypt(&key, &nonce, plaintext, &.{}, &ct_buf, &tag);

    var pt_buf: [64]u8 = undefined;
    const pt_len = try Sm4Gcm.decrypt(&key, &nonce, ct_buf[0..plaintext.len], &tag, &.{}, &pt_buf);

    try std.testing.expectEqualStrings(plaintext, pt_buf[0..pt_len]);
}

test "sm_crypto: SM3-HKDF extract and expand" {
    const salt = [_]u8{0} ** 32;
    const ikm = [_]u8{0x42} ** 32;
    const prk = sm3HkdfExtract(&salt, &ikm);

    var okm: [32]u8 = undefined;
    sm3HkdfExpand(&prk, "test", &okm);

    var has_nonzero = false;
    for (okm) |b| {
        if (b != 0) {
            has_nonzero = true;
            break;
        }
    }
    try std.testing.expect(has_nonzero);
}

test "sm_crypto: SM3-HKDF-Expand-Label" {
    const secret = [_]u8{0x55} ** 32;
    const derived = sm3HkdfExpandLabel(&secret, "derived", &.{}, 32);

    var has_nonzero = false;
    for (derived) |b| {
        if (b != 0) {
            has_nonzero = true;
            break;
        }
    }
    try std.testing.expect(has_nonzero);
}
