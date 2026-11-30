//! Bounded DNS A-query encoding. Transport and response handling are separate.
const std = @import("std");

pub const max_message_len = 512;
pub const max_tcp_message_len = 4096;

/// Writes a recursive IN/A query for an ASCII absolute domain name.
/// The optional trailing dot denotes the root and is not part of a label.
pub fn encodeAQuery(out: []u8, name: []const u8, id: u16) !usize {
    return encodeQuery(out, name, id, 1);
}

/// Writes a recursive IN/AAAA query for an ASCII absolute domain name.
pub fn encodeAaaaQuery(out: []u8, name: []const u8, id: u16) !usize {
    return encodeQuery(out, name, id, 28);
}

fn encodeQuery(out: []u8, name: []const u8, id: u16, qtype: u16) !usize {
    var domain = name;
    if (domain.len > 0 and domain[domain.len - 1] == '.') domain = domain[0 .. domain.len - 1];
    if (domain.len == 0 or domain.len > 253) return error.InvalidName;

    var wire_name_len: usize = 1;
    var labels = std.mem.splitScalar(u8, domain, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidName;
        for (label) |ch| {
            if (ch <= 0x20 or ch >= 0x7f) return error.InvalidName;
        }
        wire_name_len += 1 + label.len;
    }
    if (wire_name_len > 255) return error.InvalidName;
    const len = 12 + wire_name_len + 4;
    if (out.len < len) return error.BufferTooSmall;

    @memset(out[0..len], 0);
    std.mem.writeInt(u16, out[0..2], id, .big);
    out[2] = 1; // RD
    out[5] = 1; // QDCOUNT
    var offset: usize = 12;
    labels = std.mem.splitScalar(u8, domain, '.');
    while (labels.next()) |label| {
        out[offset] = @intCast(label.len);
        offset += 1;
        @memcpy(out[offset..][0..label.len], label);
        offset += label.len;
    }
    offset += 1; // root label
    std.mem.writeInt(u16, out[offset..][0..2], qtype, .big);
    std.mem.writeInt(u16, out[offset + 2 ..][0..2], 1, .big);
    return len;
}

test "dns: A query encodes header and absolute name" {
    var buf: [max_message_len]u8 = undefined;
    const len = try encodeAQuery(&buf, "example.com.", 0x1234);
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1 }, buf[0..len]);
}

test "dns: A query rejects invalid names and short buffers" {
    var buf: [max_message_len]u8 = undefined;
    try std.testing.expectError(error.InvalidName, encodeAQuery(&buf, "a..b", 1));
    try std.testing.expectError(error.InvalidName, encodeAQuery(&buf, "a.é", 1));
    try std.testing.expectError(error.InvalidName, encodeAQuery(&buf, "", 1));
    try std.testing.expectError(error.InvalidName, encodeAQuery(&buf, "a" ** 64, 1));
    try std.testing.expectError(error.BufferTooSmall, encodeAQuery(buf[0..8], "example.com", 1));
}

const Name = struct {
    bytes: [253]u8 = undefined,
    len: usize = 0,

    fn slice(self: *const Name) []const u8 {
        return self.bytes[0..self.len];
    }
};

fn readName(packet: []const u8, cursor: *usize) !Name {
    var name: Name = .{};
    var pos = cursor.*;
    var jumped = false;
    var steps: usize = 0;
    while (true) {
        if (pos >= packet.len or steps >= packet.len) return error.InvalidResponse;
        steps += 1;
        const n = packet[pos];
        if (n & 0xc0 == 0xc0) {
            if (pos + 1 >= packet.len) return error.InvalidResponse;
            const target = (@as(usize, n & 0x3f) << 8) | packet[pos + 1];
            if (target >= pos) return error.InvalidResponse;
            if (!jumped) cursor.* = pos + 2;
            jumped = true;
            pos = target;
            continue;
        }
        if (n & 0xc0 != 0) return error.InvalidResponse;
        pos += 1;
        if (n == 0) {
            if (!jumped) cursor.* = pos;
            return name;
        }
        if (pos + n > packet.len) return error.InvalidResponse;
        const extra: usize = if (name.len == 0) 0 else 1;
        if (name.len + extra + n > name.bytes.len) return error.InvalidResponse;
        if (extra != 0) {
            name.bytes[name.len] = '.';
            name.len += 1;
        }
        for (packet[pos..][0..n]) |ch| {
            if (ch <= 0x20 or ch >= 0x7f or ch == '.') return error.InvalidResponse;
            name.bytes[name.len] = std.ascii.toLower(ch);
            name.len += 1;
        }
        pos += n;
    }
}

fn readU16(packet: []const u8, offset: usize) !u16 {
    if (offset > packet.len or packet.len - offset < 2) return error.InvalidResponse;
    return std.mem.readInt(u16, packet[offset..][0..2], .big);
}

const Record = struct {
    owner: Name,
    kind: u16,
    class: u16,
    data: usize,
    len: usize,
    ttl: u32,
};

fn readRecord(packet: []const u8, cursor: *usize) !Record {
    const owner = try readName(packet, cursor);
    const kind = try readU16(packet, cursor.*);
    const class = try readU16(packet, cursor.* + 2);
    const len = try readU16(packet, cursor.* + 8);
    const data = cursor.* + 10;
    if (data > packet.len or len > packet.len - data) return error.InvalidResponse;
    cursor.* = data + len;
    return .{ .owner = owner, .kind = kind, .class = class, .data = data, .len = len, .ttl = std.mem.readInt(u32, packet[data - 6 ..][0..4], .big) };
}

/// Parses a response for one A query. Only addresses belonging to the queried
/// name or its CNAME chain are accepted. A CNAME without an A returns its
/// canonical target so the caller can issue a bounded follow-up query.
pub const AResponse = struct {
    addresses: [8][4]u8 = undefined,
    count: usize = 0,
    cname_steps: usize = 0,
    min_ttl: u32 = std.math.maxInt(u32),
    canonical: [253]u8 = undefined,
    canonical_len: usize = 0,
};

pub fn parseAResponse(packet: []const u8, query: []const u8, id: u16) !AResponse {
    return parseAResponseWithLimit(packet, query, id, max_message_len);
}

pub fn parseAResponseTcp(packet: []const u8, query: []const u8, id: u16) !AResponse {
    return parseAResponseWithLimit(packet, query, id, max_tcp_message_len);
}

fn parseAResponseWithLimit(packet: []const u8, query: []const u8, id: u16, max_len: usize) !AResponse {
    if (packet.len < 12 or packet.len > max_len) return error.InvalidResponse;
    if (try readU16(packet, 0) != id) return error.MismatchedResponse;
    const flags = try readU16(packet, 2);
    if (flags & 0x8000 == 0 or flags & 0x7800 != 0 or flags & 0x0040 != 0) return error.InvalidResponse;
    const questions = try readU16(packet, 4);
    const answers = try readU16(packet, 6);
    const authorities = try readU16(packet, 8);
    const additionals = try readU16(packet, 10);
    const record_count = @as(u32, answers) + authorities + additionals;
    if (questions != 1 or record_count > 64) return error.InvalidResponse;
    var pos: usize = 12;
    var current = try readName(packet, &pos);
    const normalized = if (query.len > 0 and query[query.len - 1] == '.') query[0 .. query.len - 1] else query;
    if (!std.ascii.eqlIgnoreCase(current.slice(), normalized)) return error.MismatchedResponse;
    if (try readU16(packet, pos) != 1 or try readU16(packet, pos + 2) != 1) return error.MismatchedResponse;
    pos += 4;
    if (flags & 0x0200 != 0) return error.Truncated;
    const answer_start = pos;
    // Validate all sections before interpreting an rcode or returning data.
    var extended_rcode: u8 = 0;
    var has_opt = false;
    for (0..record_count) |index| {
        const rr = try readRecord(packet, &pos);
        if (rr.kind == 41) {
            if (index < @as(usize, answers) + authorities or rr.owner.len != 0 or has_opt) return error.InvalidResponse;
            has_opt = true;
            // The high byte of OPT's TTL field contains extended RCODE bits.
            extended_rcode = packet[rr.data - 6];
        }
    }
    if (extended_rcode != 0) return error.DnsFailure;
    switch (flags & 0x000f) {
        0 => {},
        3 => return error.NameNotFound,
        2 => return error.ServerFailure,
        else => return error.DnsFailure,
    }
    var result: AResponse = .{};
    var depth: usize = 0;
    while (true) {
        var next: ?Name = null;
        pos = answer_start;
        result.count = 0;
        for (0..answers) |_| {
            const rr = try readRecord(packet, &pos);
            if (rr.class != 1 or !std.mem.eql(u8, rr.owner.slice(), current.slice())) continue;
            if (rr.kind == 1) {
                if (rr.len != 4) return error.InvalidResponse;
                result.min_ttl = @min(result.min_ttl, rr.ttl);
                const addr: [4]u8 = packet[rr.data..][0..4].*;
                var duplicate = false;
                for (result.addresses[0..result.count]) |existing| {
                    if (std.mem.eql(u8, &existing, &addr)) duplicate = true;
                }
                if (!duplicate) {
                    if (result.count == result.addresses.len) return error.TooManyAddresses;
                    result.addresses[result.count] = addr;
                    result.count += 1;
                }
            } else if (rr.kind == 5) {
                result.min_ttl = @min(result.min_ttl, rr.ttl);
                var data_pos = rr.data;
                const target = try readName(packet, &data_pos);
                if (data_pos != rr.data + rr.len or target.len == 0 or next != null) return error.InvalidResponse;
                next = target;
            }
        }
        if (result.count != 0) {
            if (next != null) return error.InvalidResponse;
            result.cname_steps = depth;
            return result;
        }
        if (next) |target| {
            if (depth == 8 or std.mem.eql(u8, current.slice(), target.slice())) return error.InvalidResponse;
            depth += 1;
            current = target;
            continue;
        }
        if (depth == 0) return error.NoData;
        result.cname_steps = depth;
        @memcpy(result.canonical[0..current.len], current.slice());
        result.canonical_len = current.len;
        return result;
    }
}

/// Parses a response for one AAAA query.
pub const AaaaResponse = struct {
    addresses: [8][16]u8 = undefined,
    count: usize = 0,
    cname_steps: usize = 0,
    min_ttl: u32 = std.math.maxInt(u32),
    canonical: [253]u8 = undefined,
    canonical_len: usize = 0,
};

pub fn parseAaaaResponse(packet: []const u8, query: []const u8, id: u16) !AaaaResponse {
    return parseAaaaResponseWithLimit(packet, query, id, max_message_len);
}

pub fn parseAaaaResponseTcp(packet: []const u8, query: []const u8, id: u16) !AaaaResponse {
    return parseAaaaResponseWithLimit(packet, query, id, max_tcp_message_len);
}

fn parseAaaaResponseWithLimit(packet: []const u8, query: []const u8, id: u16, max_len: usize) !AaaaResponse {
    if (packet.len < 12 or packet.len > max_len) return error.InvalidResponse;
    if (try readU16(packet, 0) != id) return error.MismatchedResponse;
    const flags = try readU16(packet, 2);
    if (flags & 0x8000 == 0 or flags & 0x7800 != 0 or flags & 0x0040 != 0) return error.InvalidResponse;
    const questions = try readU16(packet, 4);
    const answers = try readU16(packet, 6);
    const authorities = try readU16(packet, 8);
    const additionals = try readU16(packet, 10);
    const record_count = @as(u32, answers) + authorities + additionals;
    if (questions != 1 or record_count > 64) return error.InvalidResponse;
    var pos: usize = 12;
    var current = try readName(packet, &pos);
    const normalized = if (query.len > 0 and query[query.len - 1] == '.') query[0 .. query.len - 1] else query;
    if (!std.ascii.eqlIgnoreCase(current.slice(), normalized)) return error.MismatchedResponse;
    if (try readU16(packet, pos) != 28 or try readU16(packet, pos + 2) != 1) return error.MismatchedResponse;
    pos += 4;
    if (flags & 0x0200 != 0) return error.Truncated;
    const answer_start = pos;
    // Validate all sections before interpreting an rcode or returning data.
    var extended_rcode: u8 = 0;
    var has_opt = false;
    for (0..record_count) |index| {
        const rr = try readRecord(packet, &pos);
        if (rr.kind == 41) {
            if (index < @as(usize, answers) + authorities or rr.owner.len != 0 or has_opt) return error.InvalidResponse;
            has_opt = true;
            // The high byte of OPT's TTL field contains extended RCODE bits.
            extended_rcode = packet[rr.data - 6];
        }
    }
    if (extended_rcode != 0) return error.DnsFailure;
    switch (flags & 0x000f) {
        0 => {},
        3 => return error.NameNotFound,
        2 => return error.ServerFailure,
        else => return error.DnsFailure,
    }
    var result: AaaaResponse = .{};
    var depth: usize = 0;
    while (true) {
        var next: ?Name = null;
        pos = answer_start;
        result.count = 0;
        for (0..answers) |_| {
            const rr = try readRecord(packet, &pos);
            if (rr.class != 1 or !std.mem.eql(u8, rr.owner.slice(), current.slice())) continue;
            if (rr.kind == 28) {
                if (rr.len != 16) return error.InvalidResponse;
                result.min_ttl = @min(result.min_ttl, rr.ttl);
                const addr: [16]u8 = packet[rr.data..][0..16].*;
                var duplicate = false;
                for (result.addresses[0..result.count]) |existing| {
                    if (std.mem.eql(u8, &existing, &addr)) duplicate = true;
                }
                if (!duplicate) {
                    if (result.count == result.addresses.len) return error.TooManyAddresses;
                    result.addresses[result.count] = addr;
                    result.count += 1;
                }
            } else if (rr.kind == 5) {
                result.min_ttl = @min(result.min_ttl, rr.ttl);
                var data_pos = rr.data;
                const target = try readName(packet, &data_pos);
                if (data_pos != rr.data + rr.len or target.len == 0 or next != null) return error.InvalidResponse;
                next = target;
            }
        }
        if (result.count != 0) {
            if (next != null) return error.InvalidResponse;
            result.cname_steps = depth;
            return result;
        }
        if (next) |target| {
            if (depth == 8 or std.mem.eql(u8, current.slice(), target.slice())) return error.InvalidResponse;
            depth += 1;
            current = target;
            continue;
        }
        if (depth == 0) return error.NoData;
        result.cname_steps = depth;
        @memcpy(result.canonical[0..current.len], current.slice());
        result.canonical_len = current.len;
        return result;
    }
}

test "dns: parse matching A response and reject unrelated records" {
    var packet: [512]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 42);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
    @memcpy(packet[n..][0..rr.len], &rr);
    const response = try parseAResponse(packet[0 .. n + rr.len], "Example.COM.", 42);
    try std.testing.expectEqual(@as(usize, 1), response.count);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 1 }, &response.addresses[0]);
    try std.testing.expectError(error.MismatchedResponse, parseAResponse(packet[0 .. n + rr.len], "example.com", 43));
    try std.testing.expectError(error.InvalidResponse, parseAResponse(packet[0 .. n + rr.len - 1], "example.com", 42));
    packet[n + 1] = @intCast(n); // pointer to itself
    try std.testing.expectError(error.InvalidResponse, parseAResponse(packet[0 .. n + rr.len], "example.com", 42));
}

test "dns: malformed authority and additional sections cannot produce an A result" {
    var packet: [512]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 41);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1 };
    @memcpy(packet[n..][0..rr.len], &rr);
    const end = n + rr.len;
    packet[9] = 1;
    try std.testing.expectError(error.InvalidResponse, parseAResponse(packet[0..end], "example.com", 41));
    packet[9] = 0;
    packet[11] = 1;
    try std.testing.expectError(error.InvalidResponse, parseAResponse(packet[0..end], "example.com", 41));
    @memcpy(packet[end..][0..rr.len], &rr);
    const valid = try parseAResponse(packet[0 .. end + rr.len], "example.com", 41);
    try std.testing.expectEqual(@as(usize, 1), valid.count);
}

test "dns: extended response code in OPT cannot be treated as success" {
    var packet: [max_message_len]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 51);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[11] = 1;
    // OPT pseudo-record with extended RCODE 1 (BADVERS when header RCODE is 0).
    const opt = [_]u8{ 0, 0, 41, 2, 0, 1, 0, 0, 0, 0, 0 };
    @memcpy(packet[n..][0..opt.len], &opt);
    try std.testing.expectError(error.DnsFailure, parseAResponse(packet[0 .. n + opt.len], "example.com", 51));
    packet[n + 5] = 0;
    try std.testing.expectError(error.NoData, parseAResponse(packet[0 .. n + opt.len], "example.com", 51));
    @memcpy(packet[n + opt.len ..][0..opt.len], &opt);
    packet[11] = 2;
    try std.testing.expectError(error.InvalidResponse, parseAResponse(packet[0 .. n + 2 * opt.len], "example.com", 51));
    packet[11] = 0;
    packet[7] = 1;
    try std.testing.expectError(error.InvalidResponse, parseAResponse(packet[0 .. n + opt.len], "example.com", 51));
}

test "dns: CNAME chain and response status" {
    var packet: [512]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 7);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 2;
    const rr = [_]u8{
        0xc0, 0x0c, 0,   5,   0,   1,   0,    0,    0,    1,                         0,   8,
        5,    'a',  'l', 'i', 'a', 's', 0xc0, 0x0c, 0xc0, @as(u8, @intCast(n + 12)), 0,   1,
        0,    1,    0,   0,   0,   1,   0,    4,    203,  0,                         113, 5,
    };
    @memcpy(packet[n..][0..rr.len], &rr);
    const result = try parseAResponse(packet[0 .. n + rr.len], "example.com", 7);
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 5 }, &result.addresses[0]);
    packet[7] = 1;
    const alias = try parseAResponse(packet[0 .. n + 20], "example.com", 7);
    try std.testing.expectEqualStrings("alias.example.com", alias.canonical[0..alias.canonical_len]);
    packet[7] = 0;
    packet[3] = 0x83;
    try std.testing.expectError(error.NameNotFound, parseAResponse(packet[0..n], "example.com", 7));
    packet[2] = 0x83;
    try std.testing.expectError(error.Truncated, parseAResponse(packet[0..n], "example.com", 7));
}

test "dns: truncated response must match the question" {
    var packet: [max_message_len]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 42);
    packet[2] = 0x83;
    packet[3] = 0x80;
    try std.testing.expectError(error.MismatchedResponse, parseAResponse(packet[0..n], "other.example", 42));
    try std.testing.expectError(error.Truncated, parseAResponse(packet[0..n], "example.com", 42));
}

test "dns: every truncated A response is rejected" {
    var packet: [max_message_len]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 46);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 9 };
    @memcpy(packet[n..][0..rr.len], &rr);
    for (0..n + rr.len) |len| {
        if (parseAResponse(packet[0..len], "example.com", 46)) |_| {
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "dns: AAAA query encodes header and absolute name" {
    var buf: [max_message_len]u8 = undefined;
    const len = try encodeAaaaQuery(&buf, "example.com.", 0x1234);
    // QTYPE for AAAA is 28 (0x001c)
    try std.testing.expectEqualSlices(u8, &.{ 0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 28, 0, 1 }, buf[0..len]);
}

test "dns: parse matching AAAA response and reject unrelated records" {
    var packet: [512]u8 = undefined;
    const n = try encodeAaaaQuery(&packet, "example.com", 99);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 1;
    const ip6_expected = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88 };
    const rr = [_]u8{
        0xc0, 0x0c, 0,    28,   0, 1, 0, 0, 0, 60, 0, 16,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0,  0, 0,
        0,    0,    0,    0x88,
    };
    @memcpy(packet[n..][0..rr.len], &rr);
    const response = try parseAaaaResponse(packet[0 .. n + rr.len], "Example.COM.", 99);
    try std.testing.expectEqual(@as(usize, 1), response.count);
    try std.testing.expectEqualSlices(u8, &ip6_expected, &response.addresses[0]);
    try std.testing.expectError(error.MismatchedResponse, parseAaaaResponse(packet[0 .. n + rr.len], "example.com", 100));
}

test "dns: TCP parser accepts responses and respects TCP message limit" {
    var packet: [1024]u8 = undefined;
    const n = try encodeAQuery(&packet, "example.com", 123);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 88 };
    @memcpy(packet[n..][0..rr.len], &rr);
    const valid_len = n + rr.len;

    const resp = try parseAResponseTcp(packet[0..valid_len], "example.com", 123);
    try std.testing.expectEqual(@as(usize, 1), resp.count);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 88 }, &resp.addresses[0]);

    // Truncated bit in TCP should still trigger error.Truncated
    packet[2] = 0x83; // TC bit set (flags & 0x0200)
    try std.testing.expectError(error.Truncated, parseAResponseTcp(packet[0..valid_len], "example.com", 123));

    // AAAA TCP parser
    const n6 = try encodeAaaaQuery(&packet, "example.com", 124);
    packet[2] = 0x81;
    packet[3] = 0x80;
    packet[7] = 1;
    const ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99 };
    const rr6 = [_]u8{
        0xc0, 0x0c, 0,    28,   0, 1, 0, 0, 0, 60, 0, 16,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0,  0, 0,
        0,    0,    0,    0x99,
    };
    @memcpy(packet[n6..][0..rr6.len], &rr6);
    const resp6 = try parseAaaaResponseTcp(packet[0 .. n6 + rr6.len], "example.com", 124);
    try std.testing.expectEqual(@as(usize, 1), resp6.count);
    try std.testing.expectEqualSlices(u8, &ip6, &resp6.addresses[0]);
}
