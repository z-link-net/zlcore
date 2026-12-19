//! ClientHello SNI（server_name，RFC 6066 §3）扩展解析。
const std = @import("std");

/// 解析 server_name 扩展体；返回指向输入缓冲的 host_name（无拷贝）。
/// 只接受单个 host_name 条目；格式非法时返回 null。
pub fn parseExtension(ext_data: []const u8) ?[]const u8 {
    if (ext_data.len < 5) return null;
    const list_len: usize = std.mem.readInt(u16, ext_data[0..2], .big);
    if (list_len + 2 != ext_data.len) return null;
    if (ext_data[2] != 0) return null;
    const name_len: usize = std.mem.readInt(u16, ext_data[3..5], .big);
    if (name_len == 0 or name_len + 5 != ext_data.len) return null;
    return ext_data[5..][0..name_len];
}

/// 从完整 ClientHello（可带 TLS record 头，也可是 QUIC 的裸握手消息）提取 SNI。
/// 返回指向输入缓冲的切片；结构非法或未携带 SNI 时返回 null。
pub fn extractFromClientHello(data: []const u8) ?[]const u8 {
    var msg = data;
    if (data.len >= 5 and data[0] == 0x16 and data[1] == 0x03) {
        const rec_len: usize = std.mem.readInt(u16, data[3..5], .big);
        if (rec_len > data.len - 5) return null;
        msg = data[5 .. 5 + rec_len];
    }
    if (msg.len < 4 + 2 + 32 or msg[0] != 0x01) return null;
    var pos: usize = 4;
    pos += 2;
    pos += 32;
    if (pos >= msg.len) return null;
    const sid_len = msg[pos];
    pos += 1;
    if (sid_len > 32 or pos + sid_len > msg.len) return null;
    pos += sid_len;
    if (pos + 2 > msg.len) return null;
    const suites_len = std.mem.readInt(u16, msg[pos..][0..2], .big);
    pos += 2;
    if (suites_len > msg.len - pos) return null;
    pos += suites_len;
    if (pos >= msg.len) return null;
    const comp_len = msg[pos];
    pos += 1;
    if (comp_len > msg.len - pos) return null;
    pos += comp_len;
    if (pos + 2 > msg.len) return null;
    const ext_len = std.mem.readInt(u16, msg[pos..][0..2], .big);
    pos += 2;
    if (ext_len > msg.len - pos) return null;
    const extensions = msg[pos .. pos + ext_len];
    var epos: usize = 0;
    while (epos + 4 <= extensions.len) {
        const ext_type = std.mem.readInt(u16, extensions[epos..][0..2], .big);
        const len = std.mem.readInt(u16, extensions[epos + 2 ..][0..2], .big);
        epos += 4;
        if (len > extensions.len - epos) return null;
        if (ext_type == 0x0000) return parseExtension(extensions[epos .. epos + len]);
        epos += len;
    }
    return null;
}

test "tls_sni: parse host_name and reject malformed extensions" {
    const host = "a.example";
    var ext: [5 + host.len]u8 = undefined;
    std.mem.writeInt(u16, ext[0..2], 3 + host.len, .big);
    ext[2] = 0;
    std.mem.writeInt(u16, ext[3..5], host.len, .big);
    @memcpy(ext[5..], host);
    try std.testing.expectEqualStrings(host, parseExtension(&ext).?);
    try std.testing.expect(parseExtension(&.{}) == null);
    try std.testing.expect(parseExtension(&[_]u8{ 0, 3, 0, 0, 0 }) == null);
    try std.testing.expect(parseExtension(&[_]u8{ 0xFF, 0xFF, 0, 0xFF, 0xFF }) == null);
    try std.testing.expect(parseExtension(&[_]u8{ 0x00, 0x05, 0, 0xFF, 0xFF, 'a', 'b' }) == null);
}
