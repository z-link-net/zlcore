// zlcore/src/impl/tls/tls_test.zig
// 阶段三：软件零拷贝 TLS 引擎与 Custom Memory BIO 综合集成测试

const std = @import("std");
const testing = std.testing;
const traits = @import("../../traits/tls.zig");
const custom_bio = @import("custom_bio.zig");
const sw_engine = @import("sw_engine.zig");
const zabi = @import("zlstack_abi");

test "custom memory bio end-to-end flow" {
    // 模拟网卡进来的 32 字节数据
    const raw_pkt = "TLS13_RECORD_DATA_1234567890ABC";
    var in_bio = custom_bio.ZeroCopyInputBio.init(raw_pkt);

    // 验证消费行为
    try testing.expectEqual(raw_pkt.len, in_bio.readableBytes());
    const hdr = in_bio.consume(5).?;
    try testing.expectEqualStrings("TLS13", hdr);
    try testing.expectEqual(@as(usize, raw_pkt.len - 5), in_bio.readableBytes());

    // 模拟输出到 UMEM
    var out_slice: [128]u8 = undefined;
    var out_bio = custom_bio.ZeroCopyOutputBio.init(&out_slice);
    _ = try out_bio.write(hdr);
    try testing.expectEqualStrings("TLS13", out_bio.getCommitted());
}

test "software tls engine to abi hardware offload handshake bridge" {
    var sw_tls = try sw_engine.SoftwareTls.create(testing.allocator);
    defer sw_tls.destroy();

    var tls_mod = sw_tls.tls();
    var server = try tls_mod.newServer();
    defer server.close();

    var handshake_buf: [128]u8 = undefined;
    const res = try server.handshake("CLIENT_HELLO_INITIAL", &handshake_buf);
    try testing.expectEqual(traits.HandshakeResult.completed, res);

    const conn: *sw_engine.SoftwareServerConn = @ptrCast(@alignCast(server.ptr));
    try testing.expectEqual(sw_engine.HandshakeState.established, conn.state);

    // 握手完成后，导出对称密钥，检验与 zlstack-abi 的二进制一致性
    const tx_info = conn.keys.toAbiCryptoInfo(zabi.TLS_TX);
    try testing.expectEqual(zabi.TlsCipherType.aes_gcm_128, tx_info.cipher_type);
    try testing.expectEqual(@as(u16, zabi.TLS_TX), tx_info.direction);
    try testing.expectEqual(@as(u16, 16), tx_info.key_len);

    const rx_info = conn.keys.toAbiCryptoInfo(zabi.TLS_RX);
    try testing.expectEqual(zabi.TlsCipherType.aes_gcm_128, rx_info.cipher_type);
    try testing.expectEqual(@as(u16, zabi.TLS_RX), rx_info.direction);
    try testing.expectEqual(@as(u16, 16), rx_info.key_len);

    // 测试当标记硬件卸载激活时，读写直接穿透
    conn.is_hw_offloaded = true;
    var read_buf: [64]u8 = undefined;
    const read_bytes = try server.read(&read_buf);
    try testing.expectEqual(@as(usize, 0), read_bytes);
}
