const std = @import("std");

pub const Crypto = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        
        // 对称加密 (AEAD)
        aeadInit: *const fn (*anyopaque, AeadAlgorithm, []const u8, []const u8) anyerror!*AeadContext,
        aeadEncrypt: *const fn (*anyopaque, *AeadContext, []u8, []const u8, []const u8, []const u8) anyerror!usize,
        aeadDecrypt: *const fn (*anyopaque, *AeadContext, []u8, []const u8, []const u8, []const u8) anyerror!usize,
        aeadDeinit: *const fn (*anyopaque, *AeadContext) void,
        
        // 哈希
        hashInit: *const fn (*anyopaque, HashAlgorithm) anyerror!*HashContext,
        hashUpdate: *const fn (*anyopaque, *HashContext, []const u8) void,
        hashFinal: *const fn (*anyopaque, *HashContext, []u8) anyerror!usize,
        hashDeinit: *const fn (*anyopaque, *HashContext) void,
        
        // HMAC
        hmacInit: *const fn (*anyopaque, HashAlgorithm, []const u8) anyerror!*HmacContext,
        hmacUpdate: *const fn (*anyopaque, *HmacContext, []const u8) void,
        hmacFinal: *const fn (*anyopaque, *HmacContext, []u8) anyerror!usize,
        hmacDeinit: *const fn (*anyopaque, *HmacContext) void,
        
        // HKDF
        hkdfExtract: *const fn (*anyopaque, HashAlgorithm, []u8, []const u8, []const u8) anyerror!usize,
        hkdfExpand: *const fn (*anyopaque, HashAlgorithm, []u8, []const u8, []const u8, usize) anyerror!usize,
        
        // 密钥交换
        keyExchangeGenerate: *const fn (*anyopaque, KeyExchangeAlgorithm, []u8, []u8) anyerror!void,
        keyExchangeCompute: *const fn (*anyopaque, KeyExchangeAlgorithm, []u8, []const u8, []const u8) anyerror!usize,
        
        // 随机数
        randomBytes: *const fn (*anyopaque, []u8) void,
    };

    pub fn init(self: *Crypto) !void {
        return self.vtable.init(self.ptr);
    }

    pub fn deinit(self: *Crypto) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn aeadInit(self: *Crypto, algo: AeadAlgorithm, key: []const u8, nonce: []const u8) !*AeadContext {
        return self.vtable.aeadInit(self.ptr, algo, key, nonce);
    }

    pub fn aeadEncrypt(self: *Crypto, ctx: *AeadContext, out: []u8, plaintext: []const u8, aad: []const u8, tag: []const u8) !usize {
        return self.vtable.aeadEncrypt(self.ptr, ctx, out, plaintext, aad, tag);
    }

    pub fn aeadDecrypt(self: *Crypto, ctx: *AeadContext, out: []u8, ciphertext: []const u8, aad: []const u8, tag: []const u8) !usize {
        return self.vtable.aeadDecrypt(self.ptr, ctx, out, ciphertext, aad, tag);
    }

    pub fn aeadDeinit(self: *Crypto, ctx: *AeadContext) void {
        self.vtable.aeadDeinit(self.ptr, ctx);
    }

    pub fn hashInit(self: *Crypto, algo: HashAlgorithm) !*HashContext {
        return self.vtable.hashInit(self.ptr, algo);
    }

    pub fn hashUpdate(self: *Crypto, ctx: *HashContext, data: []const u8) void {
        self.vtable.hashUpdate(self.ptr, ctx, data);
    }

    pub fn hashFinal(self: *Crypto, ctx: *HashContext, out: []u8) !usize {
        return self.vtable.hashFinal(self.ptr, ctx, out);
    }

    pub fn hashDeinit(self: *Crypto, ctx: *HashContext) void {
        self.vtable.hashDeinit(self.ptr, ctx);
    }

    pub fn hmacInit(self: *Crypto, algo: HashAlgorithm, key: []const u8) !*HmacContext {
        return self.vtable.hmacInit(self.ptr, algo, key);
    }

    pub fn hmacUpdate(self: *Crypto, ctx: *HmacContext, data: []const u8) void {
        self.vtable.hmacUpdate(self.ptr, ctx, data);
    }

    pub fn hmacFinal(self: *Crypto, ctx: *HmacContext, out: []u8) !usize {
        return self.vtable.hmacFinal(self.ptr, ctx, out);
    }

    pub fn hmacDeinit(self: *Crypto, ctx: *HmacContext) void {
        self.vtable.hmacDeinit(self.ptr, ctx);
    }

    pub fn hkdfExtract(self: *Crypto, algo: HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) !usize {
        return self.vtable.hkdfExtract(self.ptr, algo, out, salt, ikm);
    }

    pub fn hkdfExpand(self: *Crypto, algo: HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) !usize {
        return self.vtable.hkdfExpand(self.ptr, algo, out, prk, info, len);
    }

    pub fn keyExchangeGenerate(self: *Crypto, algo: KeyExchangeAlgorithm, public_key: []u8, private_key: []u8) !void {
        return self.vtable.keyExchangeGenerate(self.ptr, algo, public_key, private_key);
    }

    pub fn keyExchangeCompute(self: *Crypto, algo: KeyExchangeAlgorithm, shared_secret: []u8, private_key: []const u8, peer_public_key: []const u8) !usize {
        return self.vtable.keyExchangeCompute(self.ptr, algo, shared_secret, private_key, peer_public_key);
    }

    pub fn randomBytes(self: *Crypto, out: []u8) void {
        self.vtable.randomBytes(self.ptr, out);
    }
};

pub const AeadAlgorithm = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,
};

pub const HashAlgorithm = enum {
    sha256,
    sha384,
    sha512,
};

pub const KeyExchangeAlgorithm = enum {
    x25519,
    p256,
    p384,
};

pub const AeadContext = opaque {};
pub const HashContext = opaque {};
pub const HmacContext = opaque {};
