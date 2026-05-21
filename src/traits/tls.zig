const std = @import("std");
const crypto = @import("crypto.zig");

pub const Tls = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        init: *const fn (*anyopaque, TlsConfig) anyerror!void,
        deinit: *const fn (*anyopaque) void,
        
        // 服务端
        newServer: *const fn (*anyopaque) anyerror!TlsServer,
        
        // 客户端
        newClient: *const fn (*anyopaque) anyerror!TlsClient,
        
        // 会话管理
        getSession: *const fn (*anyopaque, []const u8) ?TlsSession,
        saveSession: *const fn (*anyopaque, TlsSession) void,
        clearSessions: *const fn (*anyopaque) void,
    };

    pub fn init(self: *Tls, config: TlsConfig) !void {
        return self.vtable.init(self.ptr, config);
    }

    pub fn deinit(self: *Tls) void {
        self.vtable.deinit(self.ptr);
    }

    pub fn newServer(self: *Tls) !TlsServer {
        return self.vtable.newServer(self.ptr);
    }

    pub fn newClient(self: *Tls) !TlsClient {
        return self.vtable.newClient(self.ptr);
    }

    pub fn getSession(self: *Tls, session_id: []const u8) ?TlsSession {
        return self.vtable.getSession(self.ptr, session_id);
    }

    pub fn saveSession(self: *Tls, session: TlsSession) void {
        self.vtable.saveSession(self.ptr, session);
    }
};

pub const TlsConfig = struct {
    crypto: crypto.Crypto,
    
    // 证书配置
    cert_file: ?[]const u8 = null,
    key_file: ?[]const u8 = null,
    ca_file: ?[]const u8 = null,
    
    // 协议配置
    min_version: TlsVersion = .tls_1_3,
    max_version: TlsVersion = .tls_1_3,
    
    // 密码套件
    cipher_suites: []const CipherSuite = &.{
        .tls_aes_128_gcm_sha256,
        .tls_aes_256_gcm_sha384,
        .tls_chacha20_poly1305_sha256,
    },
    
    // ALPN
    alpn_protocols: ?[]const []const u8 = null,
    
    // 会话恢复
    session_timeout: u32 = 86400,
    max_sessions: usize = 10000,
    
    // 0-RTT
    enable_0rtt: bool = false,
    max_early_data: u32 = 0,
};

pub const TlsVersion = enum {
    tls_1_2,
    tls_1_3,
};

pub const CipherSuite = enum {
    tls_aes_128_gcm_sha256,
    tls_aes_256_gcm_sha384,
    tls_chacha20_poly1305_sha256,
};

pub const TlsServer = struct {
    ptr: *anyopaque,
    vtable: *const ServerVTable,

    pub const ServerVTable = struct {
        handshake: *const fn (*anyopaque, []const u8, []u8) anyerror!HandshakeResult,
        read: *const fn (*anyopaque, []u8) anyerror!usize,
        write: *const fn (*anyopaque, []const u8) anyerror!usize,
        close: *const fn (*anyopaque) void,
        getPeerCertificate: *const fn (*anyopaque) ?Certificate,
        getNegotiatedCipherSuite: *const fn (*anyopaque) CipherSuite,
    };

    pub fn handshake(self: *TlsServer, input: []const u8, out: []u8) !HandshakeResult {
        return self.vtable.handshake(self.ptr, input, out);
    }

    pub fn read(self: *TlsServer, out: []u8) !usize {
        return self.vtable.read(self.ptr, out);
    }

    pub fn write(self: *TlsServer, data: []const u8) !usize {
        return self.vtable.write(self.ptr, data);
    }

    pub fn close(self: *TlsServer) void {
        self.vtable.close(self.ptr);
    }

    pub fn getPeerCertificate(self: *TlsServer) ?Certificate {
        return self.vtable.getPeerCertificate(self.ptr);
    }

    pub fn getNegotiatedCipherSuite(self: *TlsServer) CipherSuite {
        return self.vtable.getNegotiatedCipherSuite(self.ptr);
    }
};

pub const TlsClient = struct {
    ptr: *anyopaque,
    vtable: *const ClientVTable,

    pub const ClientVTable = struct {
        connect: *const fn (*anyopaque, []const u8, u16, []u8) anyerror!HandshakeResult,
        read: *const fn (*anyopaque, []u8) anyerror!usize,
        write: *const fn (*anyopaque, []const u8) anyerror!usize,
        close: *const fn (*anyopaque) void,
        getPeerCertificate: *const fn (*anyopaque) ?Certificate,
        getNegotiatedCipherSuite: *const fn (*anyopaque) CipherSuite,
        getSession: *const fn (*anyopaque) ?*TlsSession,
    };

    pub fn connect(self: *TlsClient, host: []const u8, port: u16, out: []u8) !HandshakeResult {
        return self.vtable.connect(self.ptr, host, port, out);
    }

    pub fn read(self: *TlsClient, out: []u8) !usize {
        return self.vtable.read(self.ptr, out);
    }

    pub fn write(self: *TlsClient, data: []const u8) !usize {
        return self.vtable.write(self.ptr, data);
    }

    pub fn close(self: *TlsClient) void {
        self.vtable.close(self.ptr);
    }

    pub fn getPeerCertificate(self: *TlsClient) ?Certificate {
        return self.vtable.getPeerCertificate(self.ptr);
    }

    pub fn getNegotiatedCipherSuite(self: *TlsClient) CipherSuite {
        return self.vtable.getNegotiatedCipherSuite(self.ptr);
    }

    pub fn getSession(self: *TlsClient) ?*TlsSession {
        return self.vtable.getSession(self.ptr);
    }
};

pub const HandshakeResult = union(enum) {
    completed,
    need_read: usize,
    need_write: usize,
    err: anyerror,
};

pub const Certificate = struct {
    subject: []const u8,
    issuer: []const u8,
    not_before: i64,
    not_after: i64,
};

pub const TlsSession = opaque {};
