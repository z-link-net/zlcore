// TLS 抽象接口 - 定义 TLS/SSL 安全传输层协议的服务端、客户端、会话管理和握手功能
const std = @import("std");
const crypto = @import("crypto.zig");

/// TLS 抽象对象，管理 TLS 配置、服务端和客户端实例的创建以及会话缓存
pub const Tls = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, TlsConfig) anyerror!void,  // 初始化 TLS 模块，加载配置
        deinit: *const fn (*anyopaque) void,                     // 销毁 TLS 模块

        newServer: *const fn (*anyopaque) anyerror!TlsServer,   // 创建新的 TLS 服务端实例

        newClient: *const fn (*anyopaque) anyerror!TlsClient,   // 创建新的 TLS 客户端实例

        getSession: *const fn (*anyopaque, []const u8) ?*TlsSession,  // 根据会话 ID 获取缓存的 TLS 会话
        saveSession: *const fn (*anyopaque, *TlsSession) void,        // 保存 TLS 会话到缓存
        clearSessions: *const fn (*anyopaque) void,             // 清除所有缓存的 TLS 会话
    };

    /// 使用指定配置初始化 TLS 模块
    pub fn init(self: *Tls, config: TlsConfig) !void {
        return self.vtable.init(self.ptr, config);
    }

    /// 销毁 TLS 模块
    pub fn deinit(self: *Tls) void {
        self.vtable.deinit(self.ptr);
    }

    /// 创建新的 TLS 服务端实例
    pub fn newServer(self: *Tls) !TlsServer {
        return self.vtable.newServer(self.ptr);
    }

    /// 创建新的 TLS 客户端实例
    pub fn newClient(self: *Tls) !TlsClient {
        return self.vtable.newClient(self.ptr);
    }

    /// 根据会话 ID 获取缓存的 TLS 会话
    pub fn getSession(self: *Tls, session_id: []const u8) ?*TlsSession {
        return self.vtable.getSession(self.ptr, session_id);
    }

    /// 保存 TLS 会话到会话缓存
    pub fn saveSession(self: *Tls, session: *TlsSession) void {
        self.vtable.saveSession(self.ptr, session);
    }
};

/// TLS 配置结构，包含证书、密钥、CA、TLS 版本、加密套件、ALPN 和会话缓存配置
pub const TlsConfig = struct {
    crypto: crypto.Crypto,

    cert_file: ?[]const u8 = null,                  // 服务端证书文件路径
    key_file: ?[]const u8 = null,                   // 私钥文件路径
    ca_file: ?[]const u8 = null,                    // CA 证书文件路径

    min_version: TlsVersion = .tls_1_3,             // 最低 TLS 版本
    max_version: TlsVersion = .tls_1_3,             // 最高 TLS 版本

    cipher_suites: []const CipherSuite = &.{        // 支持的加密套件列表
        .tls_aes_128_gcm_sha256,
        .tls_aes_256_gcm_sha384,
        .tls_chacha20_poly1305_sha256,
        .tls_sm4_gcm_sm3,
        .tls_mlkem768_x25519_sha256,
    },

    alpn_protocols: ?[]const []const u8 = null,     // ALPN 协议列表

    session_timeout: u32 = 86400,                   // 会话超时时间（秒），默认 24 小时
    max_sessions: usize = 10000,                    // 最大会话缓存数量

    enable_0rtt: bool = false,                      // 是否启用 0-RTT 快速握手
    max_early_data: u32 = 0,                        // 最大早期数据大小
};

/// TLS 协议版本
pub const TlsVersion = enum {
    tls_1_2,
    tls_1_3,
};

/// TLS 加密套件类型
pub const CipherSuite = enum {
    tls_aes_128_gcm_sha256,
    tls_aes_256_gcm_sha384,
    tls_chacha20_poly1305_sha256,
    // 国密套件 (GB/T 38636-2020 TLS 1.3 国密扩展)
    tls_sm4_gcm_sm3,
    // 后量子混合套件 (X25519 + ML-KEM-768)
    tls_mlkem768_x25519_sha256,
};

/// TLS 服务端实例，处理服务端的握手、读写和证书获取
pub const TlsServer = struct {
    ptr: *anyopaque,
    vtable: *const ServerVTable,

    pub const ServerVTable = struct {
        handshake: *const fn (*anyopaque, []const u8, []u8) anyerror!HandshakeResult,  // 执行 TLS 握手
        read: *const fn (*anyopaque, []u8) anyerror!usize,                              // 从 TLS 连接读取解密数据
        write: *const fn (*anyopaque, []const u8) anyerror!usize,                       // 向 TLS 连接写入加密数据
        close: *const fn (*anyopaque) void,                                             // 关闭 TLS 连接
        getPeerCertificate: *const fn (*anyopaque) ?Certificate,                        // 获取对端证书
        getNegotiatedCipherSuite: *const fn (*anyopaque) CipherSuite,                   // 获取协商后的加密套件
    };

    /// 执行服务端 TLS 握手
    pub fn handshake(self: *TlsServer, input: []const u8, out: []u8) !HandshakeResult {
        return self.vtable.handshake(self.ptr, input, out);
    }

    /// 从 TLS 连接读取解密后的数据
    pub fn read(self: *TlsServer, out: []u8) !usize {
        return self.vtable.read(self.ptr, out);
    }

    /// 向 TLS 连接写入数据（自动加密）
    pub fn write(self: *TlsServer, data: []const u8) !usize {
        return self.vtable.write(self.ptr, data);
    }

    /// 关闭 TLS 连接
    pub fn close(self: *TlsServer) void {
        self.vtable.close(self.ptr);
    }

    /// 获取对端证书
    pub fn getPeerCertificate(self: *TlsServer) ?Certificate {
        return self.vtable.getPeerCertificate(self.ptr);
    }

    /// 获取服务端协商确定的加密套件
    pub fn getNegotiatedCipherSuite(self: *TlsServer) CipherSuite {
        return self.vtable.getNegotiatedCipherSuite(self.ptr);
    }
};

/// TLS 客户端实例，处理客户端的连接、握手、读写和会话管理
pub const TlsClient = struct {
    ptr: *anyopaque,
    vtable: *const ClientVTable,

    pub const ClientVTable = struct {
        connect: *const fn (*anyopaque, []const u8, u16, []u8) anyerror!HandshakeResult, // 发起 TLS 连接握手
        read: *const fn (*anyopaque, []u8) anyerror!usize,                                // 从 TLS 连接读取解密数据
        write: *const fn (*anyopaque, []const u8) anyerror!usize,                         // 向 TLS 连接写入加密数据
        close: *const fn (*anyopaque) void,                                               // 关闭 TLS 连接
        getPeerCertificate: *const fn (*anyopaque) ?Certificate,                          // 获取服务端证书
        getNegotiatedCipherSuite: *const fn (*anyopaque) CipherSuite,                     // 获取协商后的加密套件
        getSession: *const fn (*anyopaque) ?*TlsSession,                                  // 获取当前 TLS 会话
    };

    /// 连接到远程 TLS 服务端
    pub fn connect(self: *TlsClient, host: []const u8, port: u16, out: []u8) !HandshakeResult {
        return self.vtable.connect(self.ptr, host, port, out);
    }

    /// 从 TLS 连接读取解密后的数据
    pub fn read(self: *TlsClient, out: []u8) !usize {
        return self.vtable.read(self.ptr, out);
    }

    /// 向 TLS 连接写入数据（自动加密）
    pub fn write(self: *TlsClient, data: []const u8) !usize {
        return self.vtable.write(self.ptr, data);
    }

    /// 关闭 TLS 连接
    pub fn close(self: *TlsClient) void {
        self.vtable.close(self.ptr);
    }

    /// 获取服务端证书
    pub fn getPeerCertificate(self: *TlsClient) ?Certificate {
        return self.vtable.getPeerCertificate(self.ptr);
    }

    /// 获取客户端协商确定的加密套件
    pub fn getNegotiatedCipherSuite(self: *TlsClient) CipherSuite {
        return self.vtable.getNegotiatedCipherSuite(self.ptr);
    }

    /// 获取当前 TLS 会话
    pub fn getSession(self: *TlsClient) ?*TlsSession {
        return self.vtable.getSession(self.ptr);
    }
};

/// TLS 握手结果，可能是已完成、需要继续读/写或发生错误
pub const HandshakeResult = union(enum) {
    completed,               // 握手完成
    need_read: usize,        // 需要读取更多数据
    need_write: usize,       // 需要写入数据
    err: anyerror,           // 握手出错
};

/// 证书信息，包含主题、颁发者、有效期
pub const Certificate = struct {
    subject: []const u8,     // 证书主题（Common Name）
    issuer: []const u8,      // 证书颁发者
    not_before: i64,         // 证书生效时间
    not_after: i64,          // 证书过期时间
};

/// TLS 会话（不透明类型）
pub const TlsSession = opaque {};