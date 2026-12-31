//! tls_handshake 套件/失败关闭测试（从 tls_handshake.zig 拆出以守行数上限）。
const std = @import("std");
const record = @import("tls_record.zig");
const tls_handshake = @import("tls_handshake.zig");

const HandshakeKeys = tls_handshake.HandshakeKeys;
const CipherSuite = tls_handshake.CipherSuite;
const HashKind = tls_handshake.HashKind;
const hashLenFor = tls_handshake.hashLenFor;
const processClientHello = tls_handshake.processClientHello;
const buildServerHelloResponse = tls_handshake.buildServerHelloResponse;

fn allZeros(data: []const u8) bool {
    for (data) |b| {
        if (b != 0) return false;
    }
    return true;
}

test "tls_handshake: TLS 1.3 0x1302 (AES-256-GCM-SHA384) derives SHA-384 material and 48-byte Finished" {
    const testing = std.testing;

    // ClientHello: 唯一套件 0x1302 + X25519 key_share
    var ch_buf: [512]u8 = undefined;
    ch_buf[0] = 0x01;
    ch_buf[4] = 0x03;
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x42);
    ch_buf[38] = 0;
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 2, .big);
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0x1302, .big);
    ch_buf[43] = 1;
    ch_buf[44] = 0;

    var pos: usize = 47;
    const ext_start = pos;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 0x0033, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 2 + 32, .big);
    pos += 2;
    std.mem.writeInt(u16, ch_buf[pos..][0..2], 2 + 2 + 32, .big);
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

    var keys: HandshakeKeys = .{};
    try processClientHello(&keys, ch_buf[0..pos]);
    try testing.expectEqual(CipherSuite.aes_256_gcm_sha384, keys.cipher_suite);
    try testing.expectEqual(@as(usize, 48), hashLenFor(keys.cipher_suite));
    try testing.expectEqual(HashKind.sha384, keys.transcript.kind());

    var resp_buf: [4096]u8 = undefined;
    const resp_len = try buildServerHelloResponse(&keys, &resp_buf);
    try testing.expect(resp_len > 0);

    // 流量密钥 = AES-256 的 32B；Finished key 与 Transcript-Hash 长度 == Hash.length = 48，
    // 故 32..48 区间必须被 SHA-384 输出填充（SHA-256 路径该区间恒为 0）。
    try testing.expect(!allZeros(keys.handshake_tx_key[0..32]));
    try testing.expect(allZeros(keys.handshake_tx_key[32..48]));
    try testing.expect(!allZeros(keys.app_tx_key[0..32]));
    try testing.expect(!allZeros(keys.app_rx_key[0..32]));
    try testing.expect(!allZeros(keys.c_finished_key[32..48]));
    try testing.expect(!allZeros(keys.s_finished_key[32..48]));
    try testing.expect(!allZeros(keys.transcript_after_sf[32..48]));

    // 解密服务端加密飞行，确认 Finished verify_data 长度为 48（而非 32）
    const sh_len = std.mem.readInt(u16, resp_buf[3..5], .big);
    var cursor: usize = 5 + sh_len;
    try testing.expectEqual(@as(u8, 0x14), resp_buf[cursor]); // ChangeCipherSpec
    cursor += 6;
    try testing.expectEqual(@as(u8, 0x17), resp_buf[cursor]);
    const ct_len = std.mem.readInt(u16, resp_buf[cursor + 3 ..][0..2], .big);
    var plain: [4096]u8 = undefined;
    const dec = try record.decryptRecordWithAad(
        keys.cipher_suite,
        keys.handshake_tx_key[0..32],
        &keys.handshake_tx_iv,
        0,
        resp_buf[cursor + 5 .. cursor + 5 + ct_len],
        resp_buf[cursor .. cursor + 5],
        &plain,
    );
    try testing.expectEqual(@as(u8, 0x16), dec[dec.len - 1]); // inner ContentType
    const inner = dec[0 .. dec.len - 1];
    const fin_off = inner.len - (4 + 48);
    try testing.expectEqual(@as(u8, 0x14), inner[fin_off]);
    const fin_len = (@as(usize, inner[fin_off + 1]) << 16) | (@as(usize, inner[fin_off + 2]) << 8) | @as(usize, inner[fin_off + 3]);
    try testing.expectEqual(@as(usize, 48), fin_len);
}

test "tls_handshake: TLS 1.3 client hello without any supported cipher suite fails closed" {
    const testing = std.testing;

    var ch_buf: [128]u8 = undefined;
    ch_buf[0] = 0x01;
    ch_buf[4] = 0x03;
    ch_buf[5] = 0x03;
    @memset(ch_buf[6..38], 0x11);
    ch_buf[38] = 0;
    std.mem.writeInt(u16, ch_buf[39..41][0..2], 2, .big);
    std.mem.writeInt(u16, ch_buf[41..43][0..2], 0x1305, .big); // 未支持的套件
    ch_buf[43] = 1;
    ch_buf[44] = 0;
    std.mem.writeInt(u16, ch_buf[45..47][0..2], 0, .big); // 无扩展
    const body_len = 49 - 4;
    ch_buf[1] = @intCast((body_len >> 16) & 0xFF);
    ch_buf[2] = @intCast((body_len >> 8) & 0xFF);
    ch_buf[3] = @intCast(body_len & 0xFF);

    var keys: HandshakeKeys = .{};
    try testing.expectError(error.NoSupportedCipherSuite, processClientHello(&keys, ch_buf[0..49]));
}
