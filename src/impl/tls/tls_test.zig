// zlcore/src/impl/tls/tls_test.zig
// 阶段三：软件零拷贝 TLS 引擎与 Custom Memory BIO 综合集成测试

const std = @import("std");
const testing = std.testing;
const traits = @import("../../traits/tls.zig");
const custom_bio = @import("custom_bio.zig");
const sw_engine = @import("sw_engine.zig");
const zabi = @import("zlstack_abi");
const tls_handshake = @import("tls_handshake.zig");
const sm = @import("sm_crypto.zig");

test "tls: custom memory bio end-to-end flow" { // 模拟网卡进来的 32 字节数据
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

test "tls: software tls engine to abi hardware offload handshake bridge" { // 该用例依赖显式构建选项 -Denable_tls_test_stub=true 开启的简化握手/无 AAD 记录桩；
    // 默认（fail-closed）下按设计返回 InvalidHandshake/InvalidOffset，故未开启时显式跳过。
    if (comptime !@import("build_options").enable_tls_test_stub) return error.SkipZigTest;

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

test "tls: tls 1.3 full rfc8446 server handshake and encrypted data flow" {
    // tls_handshake is imported at file scope.
    const tls_record = @import("tls_record.zig");
    const crypto = std.crypto;
    const Sha256 = crypto.hash.sha2.Sha256;
    const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
    const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
    const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;

    // 1. 生成客户端 X25519 临时密钥对
    var client_seed: [32]u8 = undefined;
    @memset(&client_seed, 0x5a);
    const client_kp = try crypto.dh.X25519.KeyPair.generateDeterministic(client_seed);

    // 2. 构造客户端 ClientHello (包含 TLS 1.3 与 X25519 key_share)
    var ch_buf: [512]u8 = undefined;
    ch_buf[0] = 0x16; // Record: Handshake
    ch_buf[1] = 0x03;
    ch_buf[2] = 0x01; // Record version: 0x0301 (RFC 8446 §5.1)

    var ch_p: usize = 5;
    const ch_body_start = ch_p;
    ch_buf[ch_p] = 0x01; // ClientHello
    ch_p += 4; // reserve length

    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 0x0303, .big); // legacy_version
    ch_p += 2;

    @memset(ch_buf[ch_p .. ch_p + 32], 0x77); // client random
    ch_p += 32;

    ch_buf[ch_p] = 32; // session id len
    ch_p += 1;
    @memset(ch_buf[ch_p .. ch_p + 32], 0x88);
    ch_p += 32;

    // Cipher suites: TLS_AES_128_GCM_SHA256
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 2, .big);
    ch_p += 2;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 0x1301, .big);
    ch_p += 2;

    ch_buf[ch_p] = 1; // compression len
    ch_p += 1;
    ch_buf[ch_p] = 0;
    ch_p += 1;

    // Extensions
    const ext_len_pos = ch_p;
    ch_p += 2;
    const ext_start = ch_p;

    // supported_versions -> TLS 1.3
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 0x002b, .big);
    ch_p += 2;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 3, .big);
    ch_p += 2;
    ch_buf[ch_p] = 2;
    ch_p += 1;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 0x0304, .big);
    ch_p += 2;

    // key_share -> X25519
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 0x0033, .big);
    ch_p += 2;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 2 + 2 + 2 + 32, .big);
    ch_p += 2;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 2 + 2 + 32, .big);
    ch_p += 2;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 0x001d, .big);
    ch_p += 2;
    std.mem.writeInt(u16, ch_buf[ch_p..][0..2], 32, .big);
    ch_p += 2;
    @memcpy(ch_buf[ch_p..][0..32], &client_kp.public_key);
    ch_p += 32;

    const ext_total = ch_p - ext_start;
    std.mem.writeInt(u16, ch_buf[ext_len_pos..][0..2], @intCast(ext_total), .big);

    const ch_body_len = ch_p - ch_body_start - 4;
    ch_buf[ch_body_start + 1] = @intCast((ch_body_len >> 16) & 0xff);
    ch_buf[ch_body_start + 2] = @intCast((ch_body_len >> 8) & 0xff);
    ch_buf[ch_body_start + 3] = @intCast(ch_body_len & 0xff);

    const ch_rec_len = ch_p - 5;
    std.mem.writeInt(u16, ch_buf[3..5], @intCast(ch_rec_len), .big);

    // 3. 服务端处理 ClientHello 并生成完整 ServerHello 飞行响应
    var s_keys: tls_handshake.HandshakeKeys = .{};
    try tls_handshake.processClientHello(&s_keys, ch_buf[0..ch_p]);

    var server_flight: [4096]u8 = undefined;
    const flight_len = try tls_handshake.buildServerHelloResponse(&s_keys, &server_flight);
    try testing.expect(flight_len > 0);

    // 4. 验证服务端飞行响应包含 ServerHello (0x16), CCS (0x14), 以及 Encrypted Flight (0x17)
    try testing.expectEqual(@as(u8, 0x16), server_flight[0]);

    // 提取并验证 ServerHello 长度
    const sh_len = std.mem.readInt(u16, server_flight[3..5], .big);
    var cursor: usize = 5 + sh_len;

    // ChangeCipherSpec (0x14)
    try testing.expectEqual(@as(u8, 0x14), server_flight[cursor]);
    cursor += 6;

    // Encrypted Extensions + Cert + CV + Finished (0x17)
    try testing.expectEqual(@as(u8, 0x17), server_flight[cursor]);
    const enc_hs_len = std.mem.readInt(u16, server_flight[cursor + 3 ..][0..2], .big);
    const enc_aad = server_flight[cursor .. cursor + 5];
    const enc_ct = server_flight[cursor + 5 .. cursor + 5 + enc_hs_len];

    // 5. 客户端根据 ServerHello 导出对称密钥并解密服务端握手信息
    const c_shared_secret = try crypto.dh.X25519.scalarmult(client_kp.secret_key, s_keys.server_x25519_public);
    var zero_32 = [_]u8{0} ** 32;
    const c_early_secret = HkdfSha256.extract(&zero_32, &zero_32);
    var empty_hash: [32]u8 = undefined;
    Sha256.hash(&.{}, &empty_hash, .{});
    const c_derived_secret = crypto.tls.hkdfExpandLabel(HkdfSha256, c_early_secret, "derived", &empty_hash, 32);
    const c_handshake_secret = HkdfSha256.extract(&c_derived_secret, &c_shared_secret);

    // 客户端计算 H(ClientHello || ServerHello)
    var c_transcript = Sha256.init(.{});
    c_transcript.update(ch_buf[5..ch_p]); // ClientHello body
    c_transcript.update(server_flight[5 .. 5 + sh_len]); // ServerHello body
    var c_th_sh: [32]u8 = undefined;
    var c_snap = c_transcript;
    c_snap.final(&c_th_sh);

    const c_s_hs_traffic = crypto.tls.hkdfExpandLabel(HkdfSha256, c_handshake_secret, "s hs traffic", &c_th_sh, 32);
    const c_c_hs_traffic = crypto.tls.hkdfExpandLabel(HkdfSha256, c_handshake_secret, "c hs traffic", &c_th_sh, 32);

    const c_s_hs_key = crypto.tls.hkdfExpandLabel(HkdfSha256, c_s_hs_traffic, "key", &.{}, 16);
    const c_s_hs_iv = crypto.tls.hkdfExpandLabel(HkdfSha256, c_s_hs_traffic, "iv", &.{}, 12);
    const c_c_finished_key = crypto.tls.hkdfExpandLabel(HkdfSha256, c_c_hs_traffic, "finished", &.{}, 32);

    // 客户端解密服务端 Encrypted Handshake
    var plain_hs: [4096]u8 = undefined;
    const plain_hs_len = enc_ct.len - 16;
    const s_nonce_hs0 = tls_record.buildNonce(&c_s_hs_iv, 0);
    try Aes128Gcm.decrypt(
        plain_hs[0..plain_hs_len],
        enc_ct[0..plain_hs_len],
        enc_ct[plain_hs_len..][0..16].*,
        enc_aad,
        s_nonce_hs0,
        c_s_hs_key,
    );
    // 验证内部类型为 0x16 Handshake
    try testing.expectEqual(@as(u8, 0x16), plain_hs[plain_hs_len - 1]);

    // 6. 客户端构造 Client Finished 报文
    const creds = try tls_handshake.getDefaultCredentials();
    _ = creds;

    // 更新客户端 transcript 包含服务端的 EE + Cert + CV + SF
    c_transcript.update(plain_hs[0 .. plain_hs_len - 1]);
    var c_th_after_sf: [32]u8 = undefined;
    c_transcript.final(&c_th_after_sf);

    var cf_verify: [32]u8 = undefined;
    HmacSha256.create(&cf_verify, &c_th_after_sf, &c_c_finished_key);

    var cf_plain: [4 + 32 + 1]u8 = undefined;
    cf_plain[0] = 0x14; // Finished
    cf_plain[1] = 0x00;
    cf_plain[2] = 0x00;
    cf_plain[3] = 0x20;
    @memcpy(cf_plain[4..36], &cf_verify);
    cf_plain[36] = 0x16; // inner type

    var cf_record: [128]u8 = undefined;
    cf_record[0] = 0x17;
    cf_record[1] = 0x03;
    cf_record[2] = 0x03;
    const cf_ct_len = cf_plain.len + 16;
    std.mem.writeInt(u16, cf_record[3..5], @intCast(cf_ct_len), .big);
    const cf_aad = cf_record[0..5];

    const c_hs_key = crypto.tls.hkdfExpandLabel(HkdfSha256, c_c_hs_traffic, "key", &.{}, 16);
    const c_hs_iv = crypto.tls.hkdfExpandLabel(HkdfSha256, c_c_hs_traffic, "iv", &.{}, 12);
    const c_nonce_hs0 = tls_record.buildNonce(&c_hs_iv, 0);

    Aes128Gcm.encrypt(
        cf_record[5..][0..cf_plain.len],
        cf_record[5 + cf_plain.len ..][0..16],
        &cf_plain,
        cf_aad,
        c_nonce_hs0,
        c_hs_key,
    );

    // 7. 服务端校验客户端 Finished
    const cf_consumed = try tls_handshake.verifyClientFinished(&s_keys, cf_record[0 .. 5 + cf_ct_len]);
    try testing.expectEqual(@as(usize, 5 + cf_ct_len), cf_consumed);
    try testing.expect(s_keys.client_finished_processed);

    // 8. 双向数据通信测试：客户端发送 HTTP 请求，服务端解密
    const http_req = "GET /index.html HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
    // 派生应用流量秘钥
    const c_derived_hs = crypto.tls.hkdfExpandLabel(HkdfSha256, c_handshake_secret, "derived", &empty_hash, 32);
    const c_master_secret = HkdfSha256.extract(&c_derived_hs, &zero_32);
    const c_c_ap_traffic = crypto.tls.hkdfExpandLabel(HkdfSha256, c_master_secret, "c ap traffic", &c_th_after_sf, 32);
    const c_s_ap_traffic = crypto.tls.hkdfExpandLabel(HkdfSha256, c_master_secret, "s ap traffic", &c_th_after_sf, 32);
    try testing.expectEqualSlices(u8, &c_c_ap_traffic, s_keys.app_rx_secret[0..32]);
    try testing.expectEqualSlices(u8, &c_s_ap_traffic, s_keys.app_tx_secret[0..32]);

    const c_ap_key = crypto.tls.hkdfExpandLabel(HkdfSha256, c_c_ap_traffic, "key", &.{}, 16);
    const c_ap_iv = crypto.tls.hkdfExpandLabel(HkdfSha256, c_c_ap_traffic, "iv", &.{}, 12);
    const s_ap_key = crypto.tls.hkdfExpandLabel(HkdfSha256, c_s_ap_traffic, "key", &.{}, 16);
    const s_ap_iv = crypto.tls.hkdfExpandLabel(HkdfSha256, c_s_ap_traffic, "iv", &.{}, 12);

    var client_req_rec: [512]u8 = undefined;
    const req_rec_len = try tls_record.encryptTls13Record(
        .aes_128_gcm_sha256,
        &c_ap_key,
        &c_ap_iv,
        0,
        0x17,
        http_req,
        &client_req_rec,
    );

    // 服务端使用 decryptRecord 解密 (传入 record payload，即 client_req_rec[5..req_rec_len])
    var server_dec_buf: [512]u8 = undefined;
    const server_pt = try tls_record.decryptRecord(
        s_keys.cipher_suite,
        &s_keys.app_rx_key,
        &s_keys.app_rx_iv,
        0,
        client_req_rec[5..req_rec_len],
        &server_dec_buf,
    );
    try testing.expectEqualStrings(http_req, server_pt);

    // 9. 服务端加密 HTTP 响应，客户端解密
    const http_resp = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nHello TLS 1.3";
    var server_resp_rec: [512]u8 = undefined;
    const resp_ct_len = try tls_record.encryptRecord(
        s_keys.cipher_suite,
        &s_keys.app_tx_key,
        &s_keys.app_tx_iv,
        0,
        http_resp,
        &server_resp_rec,
        5,
    );
    // 补全外层 5 字节记录头
    server_resp_rec[0] = 0x17;
    server_resp_rec[1] = 0x03;
    server_resp_rec[2] = 0x03;
    std.mem.writeInt(u16, server_resp_rec[3..5], @intCast(resp_ct_len), .big);

    // 客户端使用 decryptTls13Record 解密整条记录
    var client_dec_resp: [512]u8 = undefined;
    const client_resp_dec = try tls_record.decryptTls13Record(
        .aes_128_gcm_sha256,
        &s_ap_key,
        &s_ap_iv,
        0,
        server_resp_rec[0 .. 5 + resp_ct_len],
        &client_dec_resp,
    );
    try testing.expectEqual(@as(u8, 0x17), client_resp_dec.content_type);
    try testing.expectEqualStrings(http_resp, client_resp_dec.plaintext);
}

// P3-15: TLS 0x1302 (AES-256-GCM-SHA384) 套件加解密往返测试
test "tls: tls 0x1302 aes-256-gcm-sha384 encrypt/decrypt roundtrip" {
    const tls_record = @import("tls_record.zig");

    // AES-256-GCM 需要 32 字节密钥
    const key: [32]u8 = [_]u8{0x42} ** 32;
    const iv: [12]u8 = [_]u8{0x24} ** 12;
    const plaintext = "AES_256_GCM_SHA384_TEST_PAYLOAD_1234567890";

    // 使用 offset=5 路径（带 TLS 1.3 Record header AAD）
    var ct_buf: [256]u8 = undefined;
    const ct_len = try tls_record.encryptRecord(
        .aes_256_gcm_sha384,
        &key,
        &iv,
        0,
        plaintext,
        &ct_buf,
        5,
    );

    // 验证密文长度 > 明文（含 5 字节 header + 16 字节 tag + 1 字节 content_type）
    try testing.expect(ct_len > plaintext.len);

    // decryptRecord 期望密文部分（不含 5 字节 header）
    var pt_buf: [256]u8 = undefined;
    const result = try tls_record.decryptRecord(
        .aes_256_gcm_sha384,
        &key,
        &iv,
        0,
        ct_buf[5 .. 5 + ct_len],
        &pt_buf,
    );
    try testing.expectEqualStrings(plaintext, result);

    // 篡改密文验证 AEAD 完整性
    ct_buf[10] ^= 0x01;
    const tampered = tls_record.decryptRecord(
        .aes_256_gcm_sha384,
        &key,
        &iv,
        0,
        ct_buf[5 .. 5 + ct_len],
        &pt_buf,
    );
    try testing.expectError(error.DecryptFailed, tampered);
}

// P3-19: TLS record 层 Fuzz 测试——随机输入不应导致 panic
test "tls: KeyUpdate SHA256 SHA384 independent vectors and direction isolation" {
    const hs = @import("tls_handshake.zig");
    // Python hashlib/hmac 独立生成：secret=bytes(range(Hash.length))，
    // HMAC(secret, uint16(length)||len(label)||"tls13 "||label||0||1)。
    const cases = [_]struct { suite: hs.CipherSuite, secret: []const u8, key: []const u8, iv: []const u8 }{
        .{
            .suite = .aes_128_gcm_sha256,
            .secret = "2cecd0a17506ef5fa73edc062d6e7b5397cf074ec1b4d8f99a120772932f0b45",
            .key = "05cdc7251fb9f925889f80ebc1fd385f",
            .iv = "4ef68fed17d39b5f23bb4b30",
        },
        .{
            .suite = .aes_256_gcm_sha384,
            .secret = "401331b63e9d59f202e8f041042d9516f4cd7fa2e2ee14631d3b49fc340d7af37fc2c0c9f252d8036f81ec5b85cbe5db",
            .key = "eb354f3b48924ed78de34dd8aa6a6a0a51d857ddad1454d5cfa7b69f60712911",
            .iv = "8478ffbe4f2e5450789775b3",
        },
    };
    for (cases) |case| {
        var keys: hs.HandshakeKeys = .{ .cipher_suite = case.suite, .transcript = hs.TranscriptHash.initFor(case.suite) };
        const hlen = hs.hashLenFor(case.suite);
        for (&keys.app_rx_secret, 0..) |*v, i| v.* = @intCast(i);
        keys.app_tx_secret = keys.app_rx_secret;
        keys.rx_seq = 17;
        keys.tx_seq = 23;
        keys.transcript.update("unchanged after KeyUpdate");
        var before: [48]u8 = [_]u8{0} ** 48;
        keys.transcript.final(before[0..hlen]);
        const old_tx_secret = keys.app_tx_secret;
        const old_tx_key = keys.app_tx_key;
        const old_tx_iv = keys.app_tx_iv;
        var expected_secret: [48]u8 = [_]u8{0} ** 48;
        var expected_key: [48]u8 = [_]u8{0} ** 48;
        var expected_iv: [12]u8 = undefined;
        _ = try std.fmt.hexToBytes(&expected_secret, case.secret);
        _ = try std.fmt.hexToBytes(&expected_key, case.key);
        _ = try std.fmt.hexToBytes(&expected_iv, case.iv);
        hs.updateApplicationRx(&keys);
        try testing.expectEqualSlices(u8, &expected_secret, &keys.app_rx_secret);
        try testing.expectEqualSlices(u8, &expected_key, &keys.app_rx_key);
        try testing.expectEqualSlices(u8, &expected_iv, &keys.app_rx_iv);
        try testing.expectEqual(@as(u64, 0), keys.rx_seq);
        try testing.expectEqual(@as(u64, 23), keys.tx_seq);
        try testing.expectEqualSlices(u8, &old_tx_secret, &keys.app_tx_secret);
        try testing.expectEqualSlices(u8, &old_tx_key, &keys.app_tx_key);
        try testing.expectEqualSlices(u8, &old_tx_iv, &keys.app_tx_iv);
        hs.updateApplicationTx(&keys);
        try testing.expectEqualSlices(u8, &expected_secret, &keys.app_tx_secret);
        try testing.expectEqualSlices(u8, &expected_key, &keys.app_tx_key);
        try testing.expectEqualSlices(u8, &expected_iv, &keys.app_tx_iv);
        try testing.expectEqualSlices(u8, &expected_secret, &keys.app_rx_secret);
        try testing.expectEqual(@as(u64, 0), keys.tx_seq);
        var after: [48]u8 = [_]u8{0} ** 48;
        keys.transcript.final(after[0..hlen]);
        try testing.expectEqualSlices(u8, &before, &after);
    }
}

test "tls record fuzz: random inputs do not panic" {
    const tls_record = @import("tls_record.zig");
    var prng = std.Random.DefaultPrng.init(0xDEADBEEF);
    const random = prng.random();

    var i: usize = 0;
    while (i < 100) : (i += 1) {
        const key_len = random.uintLessThan(usize, 33);
        var key_buf: [32]u8 = undefined;
        random.bytes(key_buf[0..key_len]);

        const data_len = random.uintLessThan(usize, 128);
        var data_buf: [128]u8 = undefined;
        random.bytes(data_buf[0..data_len]);

        const iv: [12]u8 = [_]u8{0} ** 12;
        var ct_buf: [256]u8 = undefined;
        var pt_buf: [256]u8 = undefined;

        // 用合法密钥加密
        const valid_key: [16]u8 = [_]u8{0x42} ** 16;
        const ct_len = tls_record.encryptRecord(.aes_128_gcm_sha256, &valid_key, &iv, 0, data_buf[0..data_len], &ct_buf, 5) catch continue;

        // 用随机密钥解密——应失败但不 panic
        if (key_len == 32) {
            _ = tls_record.decryptRecord(.aes_256_gcm_sha384, &key_buf, &iv, 0, ct_buf[0..ct_len], &pt_buf) catch {};
        } else {
            if (key_len >= 16) {
                _ = tls_record.decryptRecord(.aes_128_gcm_sha256, &key_buf, &iv, 0, ct_buf[0..ct_len], &pt_buf) catch {};
            }
        }
    }
    try testing.expect(true);
}

test "tls: software tls newClient wires impl client and rejects empty host" {
    const allocator = testing.allocator;
    const default_crypto = try @import("../default/default_crypto.zig").DefaultCrypto.create(allocator);
    defer default_crypto.destroy();

    const engine = try sw_engine.SoftwareTls.create(allocator);
    defer engine.destroy();
    var tls = engine.tls();
    try tls.init(.{ .crypto = default_crypto.crypto(), .allow_mldsa = true });

    var client = try tls.newClient();
    defer client.close();
    try testing.expect(client.getSession() == null);
    try testing.expectEqual(traits.CipherSuite.tls_aes_128_gcm_sha256, client.getNegotiatedCipherSuite());
    var out: [64]u8 = undefined;
    try testing.expectError(error.InvalidPeerName, client.connect("", 443, &out));
}

test "tls_handshake: extractKeyShare prefers X25519 for AES suites but honors MLKEM suite" {
    const mlkem_len = sm.MlKem768.public_key_length;
    const hybrid_key_len = mlkem_len + 32;

    var ext: [2048]u8 = undefined;
    var p: usize = 0;
    std.mem.writeInt(u16, ext[p..][0..2], 0x0033, .big); // key_share
    p += 2;
    const ext_len_pos = p;
    p += 2;
    const ext_start = p;

    const shares_len_pos = p;
    p += 2;
    // hybrid share first
    std.mem.writeInt(u16, ext[p..][0..2], 0x11ec, .big);
    p += 2;
    std.mem.writeInt(u16, ext[p..][0..2], hybrid_key_len, .big);
    p += 2;
    @memset(ext[p .. p + mlkem_len], 0xAA);
    p += mlkem_len;
    @memset(ext[p .. p + 32], 0xBB);
    p += 32;
    // standalone X25519 share second
    std.mem.writeInt(u16, ext[p..][0..2], 0x001d, .big);
    p += 2;
    std.mem.writeInt(u16, ext[p..][0..2], 32, .big);
    p += 2;
    @memset(ext[p .. p + 32], 0xCC);
    p += 32;

    std.mem.writeInt(u16, ext[shares_len_pos..][0..2], @intCast(p - ext_start - 2), .big);
    std.mem.writeInt(u16, ext[ext_len_pos..][0..2], @intCast(p - ext_start), .big);

    var keys: tls_handshake.HandshakeKeys = .{ .cipher_suite = .aes_128_gcm_sha256 };
    tls_handshake.extractKeyShare(&keys, ext[0..p]);
    try testing.expect(!keys.is_pqc_hybrid);
    try testing.expectEqual(@as(u16, 0x001d), keys.negotiated_group);
    for (keys.client_x25519_pubkey) |b| try testing.expectEqual(@as(u8, 0xCC), b);
    for (keys.client_mlkem_pubkey) |b| try testing.expectEqual(@as(u8, 0), b);

    var pq_keys: tls_handshake.HandshakeKeys = .{ .cipher_suite = .mlkem768_x25519_sha256 };
    tls_handshake.extractKeyShare(&pq_keys, ext[0..p]);
    try testing.expect(pq_keys.is_pqc_hybrid);
    try testing.expectEqual(@as(u16, 0x11ec), pq_keys.negotiated_group);
    try testing.expectEqual(@as(u8, 0xAA), pq_keys.client_mlkem_pubkey[0]);
}
