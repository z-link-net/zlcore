// 加密抽象接口 - 定义 AEAD 加密、哈希、HMAC、HKDF、密钥交换和随机数生成等密码学操作
const std = @import("std");

/// 加密抽象对象，提供对称加密、哈希、消息认证码、密钥派生和密钥交换等能力
pub const Crypto = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque) anyerror!void,                  // 初始化加密模块
        deinit: *const fn (*anyopaque) void,                         // 反初始化加密模块，清理敏感数据

        aeadInit: *const fn (*anyopaque, AeadAlgorithm, []const u8, []const u8) anyerror!*AeadContext,    // 初始化 AEAD 加密上下文
        aeadEncrypt: *const fn (*anyopaque, *AeadContext, []u8, []const u8, []const u8, []const u8) anyerror!usize, // AEAD 加密
        aeadDecrypt: *const fn (*anyopaque, *AeadContext, []u8, []const u8, []const u8, []const u8) anyerror!usize, // AEAD 解密
        aeadDeinit: *const fn (*anyopaque, *AeadContext) void,       // 销毁 AEAD 上下文

        hashInit: *const fn (*anyopaque, HashAlgorithm) anyerror!*HashContext,   // 初始化哈希上下文
        hashUpdate: *const fn (*anyopaque, *HashContext, []const u8) void,       // 更新哈希输入数据
        hashFinal: *const fn (*anyopaque, *HashContext, []u8) anyerror!usize,    // 完成哈希计算，输出摘要
        hashDeinit: *const fn (*anyopaque, *HashContext) void,       // 销毁哈希上下文

        hmacInit: *const fn (*anyopaque, HashAlgorithm, []const u8) anyerror!*HmacContext, // 初始化 HMAC 上下文
        hmacUpdate: *const fn (*anyopaque, *HmacContext, []const u8) void,                 // 更新 HMAC 输入数据
        hmacFinal: *const fn (*anyopaque, *HmacContext, []u8) anyerror!usize,              // 完成 HMAC 计算
        hmacDeinit: *const fn (*anyopaque, *HmacContext) void,       // 销毁 HMAC 上下文

        hkdfExtract: *const fn (*anyopaque, HashAlgorithm, []u8, []const u8, []const u8) anyerror!usize, // HKDF 提取阶段
        hkdfExpand: *const fn (*anyopaque, HashAlgorithm, []u8, []const u8, []const u8, usize) anyerror!usize, // HKDF 扩展阶段

        keyExchangeGenerate: *const fn (*anyopaque, KeyExchangeAlgorithm, []u8, []u8) anyerror!void,     // 生成密钥交换密钥对
        keyExchangeCompute: *const fn (*anyopaque, KeyExchangeAlgorithm, []u8, []const u8, []const u8) anyerror!usize, // 计算共享密钥

        randomBytes: *const fn (*anyopaque, []u8) void,              // 生成密码学安全的随机字节
    };

    /// 初始化加密模块
    pub fn init(self: *Crypto) !void {
        return self.vtable.init(self.ptr);
    }

    /// 销毁加密模块
    pub fn deinit(self: *Crypto) void {
        self.vtable.deinit(self.ptr);
    }

    /// 初始化 AEAD 加密上下文
    pub fn aeadInit(self: *Crypto, algo: AeadAlgorithm, key: []const u8, nonce: []const u8) !*AeadContext {
        return self.vtable.aeadInit(self.ptr, algo, key, nonce);
    }

    /// 执行 AEAD 加密操作
    pub fn aeadEncrypt(self: *Crypto, ctx: *AeadContext, out: []u8, plaintext: []const u8, aad: []const u8, tag: []const u8) !usize {
        return self.vtable.aeadEncrypt(self.ptr, ctx, out, plaintext, aad, tag);
    }

    /// 执行 AEAD 解密操作
    pub fn aeadDecrypt(self: *Crypto, ctx: *AeadContext, out: []u8, ciphertext: []const u8, aad: []const u8, tag: []const u8) !usize {
        return self.vtable.aeadDecrypt(self.ptr, ctx, out, ciphertext, aad, tag);
    }

    /// 销毁 AEAD 上下文
    pub fn aeadDeinit(self: *Crypto, ctx: *AeadContext) void {
        self.vtable.aeadDeinit(self.ptr, ctx);
    }

    /// 初始化哈希计算上下文
    pub fn hashInit(self: *Crypto, algo: HashAlgorithm) !*HashContext {
        return self.vtable.hashInit(self.ptr, algo);
    }

    /// 向哈希上下文添加输入数据
    pub fn hashUpdate(self: *Crypto, ctx: *HashContext, data: []const u8) void {
        self.vtable.hashUpdate(self.ptr, ctx, data);
    }

    /// 完成哈希计算，输出摘要结果
    pub fn hashFinal(self: *Crypto, ctx: *HashContext, out: []u8) !usize {
        return self.vtable.hashFinal(self.ptr, ctx, out);
    }

    /// 销毁哈希上下文
    pub fn hashDeinit(self: *Crypto, ctx: *HashContext) void {
        self.vtable.hashDeinit(self.ptr, ctx);
    }

    /// 初始化 HMAC 计算上下文
    pub fn hmacInit(self: *Crypto, algo: HashAlgorithm, key: []const u8) !*HmacContext {
        return self.vtable.hmacInit(self.ptr, algo, key);
    }

    /// 向 HMAC 上下文添加输入数据
    pub fn hmacUpdate(self: *Crypto, ctx: *HmacContext, data: []const u8) void {
        self.vtable.hmacUpdate(self.ptr, ctx, data);
    }

    /// 完成 HMAC 计算，输出消息认证码
    pub fn hmacFinal(self: *Crypto, ctx: *HmacContext, out: []u8) !usize {
        return self.vtable.hmacFinal(self.ptr, ctx, out);
    }

    /// 销毁 HMAC 上下文
    pub fn hmacDeinit(self: *Crypto, ctx: *HmacContext) void {
        self.vtable.hmacDeinit(self.ptr, ctx);
    }

    /// HKDF 提取阶段：使用盐值从输入密钥材料中提取伪随机密钥
    pub fn hkdfExtract(self: *Crypto, algo: HashAlgorithm, out: []u8, salt: []const u8, ikm: []const u8) !usize {
        return self.vtable.hkdfExtract(self.ptr, algo, out, salt, ikm);
    }

    /// HKDF 扩展阶段：将伪随机密钥扩展为所需长度的输出密钥
    pub fn hkdfExpand(self: *Crypto, algo: HashAlgorithm, out: []u8, prk: []const u8, info: []const u8, len: usize) !usize {
        return self.vtable.hkdfExpand(self.ptr, algo, out, prk, info, len);
    }

    /// 生成密钥交换密钥对（公钥和私钥）
    pub fn keyExchangeGenerate(self: *Crypto, algo: KeyExchangeAlgorithm, public_key: []u8, private_key: []u8) !void {
        return self.vtable.keyExchangeGenerate(self.ptr, algo, public_key, private_key);
    }

    /// 使用对方的公钥和自己的私钥计算共享密钥
    pub fn keyExchangeCompute(self: *Crypto, algo: KeyExchangeAlgorithm, shared_secret: []u8, private_key: []const u8, peer_public_key: []const u8) !usize {
        return self.vtable.keyExchangeCompute(self.ptr, algo, shared_secret, private_key, peer_public_key);
    }

    /// 生成密码学安全的随机字节序列
    pub fn randomBytes(self: *Crypto, out: []u8) void {
        self.vtable.randomBytes(self.ptr, out);
    }
};

/// AEAD（Authenticated Encryption with Associated Data）加密算法类型
pub const AeadAlgorithm = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,
};

/// 哈希算法类型
pub const HashAlgorithm = enum {
    sha256,
    sha384,
    sha512,
};

/// 密钥交换算法类型
pub const KeyExchangeAlgorithm = enum {
    x25519,
    p256,
    p384,
};

/// AEAD 加密上下文（不透明类型）
pub const AeadContext = opaque {};
/// 哈希计算上下文（不透明类型）
pub const HashContext = opaque {};
/// HMAC 计算上下文（不透明类型）
pub const HmacContext = opaque {};