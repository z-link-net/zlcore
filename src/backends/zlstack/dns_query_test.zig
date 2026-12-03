// dns_query_test.zig — 从 dns_query.zig 拆分出的单测套件与 Mock。

const std = @import("std");
const wire = @import("dns_wire.zig");
const dns_query = @import("dns_query.zig");

const Mock = struct {
    sent: usize = 0,
    response: ?[]const u8 = null,
    source: dns_query.Server = .{ .ip = 0, .port = 0 },
    send_failure: bool = false,
    tcp_enabled: bool = false,
    tcp_connect_calls: usize = 0,
    tcp_connected: bool = false,
    tcp_send_limit: usize = std.math.maxInt(usize),
    tcp_sent_bytes: usize = 0,
    tcp_response: ?[]const u8 = null,
    tcp_recv_limit: usize = std.math.maxInt(usize),
    tcp_response_offset: usize = 0,
    tcp_closed: bool = false,
    tcp_connect_fail: bool = false,

    fn send(raw: *anyopaque, _: dns_query.Server, _: []const u8) anyerror!void {
        const self: *Mock = @ptrCast(@alignCast(raw));
        if (self.send_failure) {
            self.send_failure = false;
            return error.NetworkUnreachable;
        }
        self.sent += 1;
    }

    fn recv(raw: *anyopaque, out: []u8) anyerror!dns_query.Datagram {
        const self: *Mock = @ptrCast(@alignCast(raw));
        const response = self.response orelse return error.WouldBlock;
        if (response.len > out.len) return error.InvalidTransportResult;
        @memcpy(out[0..response.len], response);
        self.response = null;
        return .{ .len = response.len, .source_ip = self.source.ip, .source_port = self.source.port };
    }

    fn tcpConnect(raw: *anyopaque, _: dns_query.Server) anyerror!void {
        const self: *Mock = @ptrCast(@alignCast(raw));
        self.tcp_connect_calls += 1;
        if (self.tcp_connect_fail) return error.ConnectionRefused;
        self.tcp_connected = true;
    }

    fn tcpSend(raw: *anyopaque, bytes: []const u8) anyerror!usize {
        const self: *Mock = @ptrCast(@alignCast(raw));
        const accepted = @min(bytes.len, self.tcp_send_limit);
        self.tcp_sent_bytes += accepted;
        return accepted;
    }

    fn tcpRecv(raw: *anyopaque, out: []u8) anyerror!usize {
        const self: *Mock = @ptrCast(@alignCast(raw));
        const resp = self.tcp_response orelse return error.WouldBlock;
        if (self.tcp_response_offset >= resp.len) return error.WouldBlock;
        const available = resp.len - self.tcp_response_offset;
        const to_copy = @min(out.len, available, self.tcp_recv_limit);
        @memcpy(out[0..to_copy], resp[self.tcp_response_offset .. self.tcp_response_offset + to_copy]);
        self.tcp_response_offset += to_copy;
        return to_copy;
    }

    fn tcpClose(raw: *anyopaque) void {
        const self: *Mock = @ptrCast(@alignCast(raw));
        self.tcp_closed = true;
        self.tcp_connected = false;
    }

    fn transport(self: *Mock) dns_query.Transport {
        return .{
            .context = self,
            .send_fn = send,
            .recv_fn = recv,
            .tcp_connect_fn = if (self.tcp_enabled) tcpConnect else null,
            .tcp_send_fn = if (self.tcp_enabled) tcpSend else null,
            .tcp_recv_fn = if (self.tcp_enabled) tcpRecv else null,
            .tcp_close_fn = if (self.tcp_enabled) tcpClose else null,
        };
    }
};

test "dns: query retries then rotates upstream and cancellation is terminal" {
    const servers = [_]dns_query.Server{ .{ .ip = 1 }, .{ .ip = 2 } };
    var query = try dns_query.Query.initWithId("example.com.", .{ .servers = &servers, .timeout_ms = 100, .attempts_per_server = 2, .deadline_ms = 1000 }, 9);
    var mock: Mock = .{};
    const transport = mock.transport();
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(transport, 10));
    try std.testing.expectEqual(@as(usize, 1), mock.sent);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(transport, 109));
    try std.testing.expectEqual(@as(usize, 1), mock.sent);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(transport, 110));
    try std.testing.expectEqual(@as(usize, 2), mock.sent);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(transport, 210));
    try std.testing.expectEqual(@as(usize, 3), mock.sent);
    try std.testing.expectEqual(@as(u32, 2), query.config_servers[query.server_index].ip);
    query.cancel();
    query.cancel();
    try std.testing.expectEqual(dns_query.State.cancelled, query.state);
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(transport, 211));
}

test "dns: query validates upstream source and reaches deadline" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 250 }, 11);
    var mock: Mock = .{ .source = .{ .ip = 0x05060708, .port = 53 } };
    const transport = mock.transport();
    _ = try query.poll(transport, 1);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(transport, 2));
    try std.testing.expectEqual(dns_query.State.active, query.state);
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(transport, 250));
    try std.testing.expectEqual(dns_query.State.timed_out, query.state);
}

test "dns: query accepts a matching A response" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 42);
    var mock: Mock = .{ .source = servers[0] };
    var response: [wire.max_message_len]u8 = undefined;
    const question_len = try wire.encodeAQuery(&response, "example.com", 42);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 9 };
    @memcpy(response[question_len..][0..rr.len], &rr);
    mock.response = response[0 .. question_len + rr.len];
    const transport = mock.transport();
    _ = try query.poll(transport, 1);
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(transport, 2));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 9 }, &query.result.addresses[0]);
}

test "dns: extended upstream error cannot produce an address" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 44);
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 44);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    response[11] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 9 };
    const opt = [_]u8{ 0, 0, 41, 2, 0, 1, 0, 0, 0, 0, 0 };
    @memcpy(response[n..][0..rr.len], &rr);
    @memcpy(response[n + rr.len ..][0..opt.len], &opt);
    var mock: Mock = .{ .source = servers[0], .response = response[0 .. n + rr.len + opt.len] };
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 1));
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.State.failed, query.state);
    try std.testing.expectEqual(@as(usize, 0), query.result.count);
}

test "dns: oversized UDP response is ignored before a valid reply" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 43);
    var response: [wire.max_message_len + 1]u8 = @splat(0);
    const n = try wire.encodeAQuery(&response, "example.com", 43);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 9 };
    @memcpy(response[n..][0..rr.len], &rr);
    var mock: Mock = .{ .source = servers[0] };
    _ = try query.poll(mock.transport(), 1);
    mock.response = &response;
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.State.active, query.state);
    mock.response = response[0 .. n + rr.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 3));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
}

test "dns: send failure advances to the next upstream" {
    const servers = [_]dns_query.Server{ .{ .ip = 1 }, .{ .ip = 2 } };
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 12);
    var mock: Mock = .{ .send_failure = true };
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 1));
    try std.testing.expectEqual(@as(usize, 1), query.server_index);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(@as(usize, 1), mock.sent);
}

test "dns: response from wrong source is ignored" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 33);
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 33);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 7 };
    @memcpy(response[n..][0..rr.len], &rr);
    var mock: Mock = .{ .source = .{ .ip = 0x05060708, .port = 53 } };
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0 .. n + rr.len];
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.State.active, query.state);
    mock.source = servers[0];
    mock.response = response[0 .. n + rr.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 3));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
}

test "dns: CNAME follow-up works with one attempt per name" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .attempts_per_server = 1, .deadline_ms = 500 }, 44);
    var cname: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&cname, "example.com", 44);
    cname[2] = 0x81;
    cname[3] = 0x80;
    cname[7] = 1;
    const alias = [_]u8{ 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 8, 5, 'a', 'l', 'i', 'a', 's', 0xc0, 0x0c };
    @memcpy(cname[n..][0..alias.len], &alias);
    var answer: [wire.max_message_len]u8 = undefined;
    const m = try wire.encodeAQuery(&answer, "alias.example.com", 44);
    answer[2] = 0x81;
    answer[3] = 0x80;
    answer[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 11 };
    @memcpy(answer[m..][0..rr.len], &rr);
    var mock: Mock = .{ .source = servers[0] };
    _ = try query.poll(mock.transport(), 1);
    mock.response = cname[0 .. n + alias.len];
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 3));
    mock.response = answer[0 .. m + rr.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 4));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
    try std.testing.expectEqual(@as(usize, 2), query.total_transmissions);
}

test "dns: CNAME depth is cumulative and an A at the limit succeeds" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 1000 }, 45);
    var mock: Mock = .{ .source = servers[0] };
    var response: [wire.max_message_len]u8 = undefined;
    var now: u64 = 1;
    for (0..dns_query.max_cname_depth) |_| {
        try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), now));
        now += 1;
        const n = try wire.encodeAQuery(&response, query.question[0..query.question_len], 45);
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        const rr = [_]u8{ 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, 'x', 0xc0, 0x0c };
        @memcpy(response[n..][0..rr.len], &rr);
        mock.response = response[0 .. n + rr.len];
        try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), now));
        now += 1;
    }
    try std.testing.expectEqual(@as(usize, dns_query.max_cname_depth), query.cname_depth);
    var excessive = query;
    try std.testing.expectEqual(dns_query.Progress.pending, try excessive.poll(mock.transport(), now));
    const n = try wire.encodeAQuery(&response, excessive.question[0..excessive.question_len], 45);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const cname_rr = [_]u8{ 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, 'x', 0xc0, 0x0c };
    @memcpy(response[n..][0..cname_rr.len], &cname_rr);
    mock.response = response[0 .. n + cname_rr.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try excessive.poll(mock.transport(), now + 1));
    try std.testing.expectEqual(dns_query.State.failed, excessive.state);

    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), now));
    const answer_len = try wire.encodeAQuery(&response, query.question[0..query.question_len], 45);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const a_rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 4 };
    @memcpy(response[answer_len..][0..a_rr.len], &a_rr);
    mock.response = response[0 .. answer_len + a_rr.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), now + 1));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
}

test "dns: a multi-record CNAME chain cannot exceed the remaining depth" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 46);
    query.cname_depth = dns_query.max_cname_depth - 1;
    var mock: Mock = .{ .source = servers[0] };
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 46);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 3;
    const records = [_]u8{
        0xc0, 0x0c,             0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1,   'x', 0xc0, 0x0c,
        0xc0, @intCast(n + 12), 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1,   'y', 0xc0, 0x0c,
        0xc0, @intCast(n + 28), 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0,   2,    4,
    };
    @memcpy(response[n..][0..records.len], &records);
    const parsed = try wire.parseAResponse(response[0 .. n + records.len], "example.com", 46);
    try std.testing.expectEqual(@as(usize, 2), parsed.cname_steps);
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0 .. n + records.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.State.failed, query.state);
}

test "dns: exhausted SERVFAIL is distinct from a timeout" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 45);
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 45);
    response[2] = 0x81;
    response[3] = 0x82;
    var mock: Mock = .{ .source = servers[0] };
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0..n];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.State.server_failure, query.state);
}

test "dns: AAAA query succeeds with IPv6 address" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithIdAndType("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 77, .aaaa);
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAaaaQuery(&response, "example.com", 77);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const ip6_expected = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88 };
    const records = [_]u8{
        0xc0, 0x0c, 0,    28,   0, 1, 0, 0, 0, 1, 0, 16,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0,
        0,    0,    0,    0x88,
    };
    @memcpy(response[n..][0..records.len], &records);
    var mock: Mock = .{ .source = servers[0] };
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0 .. n + records.len];
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
    try std.testing.expectEqual(@as(usize, 1), query.result6.count);
    try std.testing.expectEqualSlices(u8, &ip6_expected, &query.result6.addresses[0]);
}

test "dns: UDP truncated response triggers TCP fallback and resolves A" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 55);
    var mock: Mock = .{ .source = servers[0], .tcp_enabled = true };

    // 1. Prepare truncated UDP response (TC bit set)
    var udp_resp: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&udp_resp, "example.com", 55);
    udp_resp[2] = 0x83; // TC=1 (flags & 0x0200)
    udp_resp[3] = 0x80;
    mock.response = udp_resp[0..n];

    // 2. Prepare full TCP response (2-byte length prefix + DNS message)
    var tcp_resp_buf: [1024]u8 = undefined;
    var tcp_dns_msg: [wire.max_message_len]u8 = undefined;
    const m = try wire.encodeAQuery(&tcp_dns_msg, "example.com", 55);
    tcp_dns_msg[2] = 0x81;
    tcp_dns_msg[3] = 0x80;
    tcp_dns_msg[7] = 1;
    const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 192, 0, 2, 55 };
    @memcpy(tcp_dns_msg[m..][0..rr.len], &rr);
    const tcp_msg_len = m + rr.len;

    std.mem.writeInt(u16, tcp_resp_buf[0..2], @intCast(tcp_msg_len), .big);
    @memcpy(tcp_resp_buf[2 .. 2 + tcp_msg_len], tcp_dns_msg[0..tcp_msg_len]);
    mock.tcp_response = tcp_resp_buf[0 .. 2 + tcp_msg_len];

    // Poll 1: UDP send
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 1));
    // Poll 2: UDP recv (truncated) -> switches to TCP fallback
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(dns_query.Phase.tcp_connecting, query.phase);
    // Connect, send, read the prefix, then read the answer.
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 3));
    try std.testing.expect(mock.tcp_connected);
    try std.testing.expectEqual(@as(usize, 0), mock.tcp_sent_bytes);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 4));
    try std.testing.expect(mock.tcp_sent_bytes > 0);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 5));
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 6));
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
    try std.testing.expect(mock.tcp_closed);
    try std.testing.expectEqual(@as(usize, 1), query.result.count);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 55 }, &query.result.addresses[0]);
}

test "dns: TCP fallback reassembles partial writes and AAAA response reads" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithIdAndType("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 56, .aaaa);
    var mock: Mock = .{
        .source = servers[0],
        .tcp_enabled = true,
        .tcp_send_limit = 7,
        .tcp_recv_limit = 1,
    };

    var udp_resp: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAaaaQuery(&udp_resp, "example.com", 56);
    udp_resp[2] = 0x83; // TC=1
    udp_resp[3] = 0x80;
    mock.response = udp_resp[0..n];

    var tcp_resp_buf: [1024]u8 = undefined;
    var tcp_dns_msg: [wire.max_message_len]u8 = undefined;
    const m = try wire.encodeAaaaQuery(&tcp_dns_msg, "example.com", 56);
    tcp_dns_msg[2] = 0x81;
    tcp_dns_msg[3] = 0x80;
    tcp_dns_msg[7] = 1;
    const ip6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x56 };
    const rr = [_]u8{
        0xc0, 0x0c, 0,    28,   0, 1, 0, 0, 0, 60, 0, 16,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0,  0, 0,
        0,    0,    0,    0x56,
    };
    @memcpy(tcp_dns_msg[m..][0..rr.len], &rr);
    const tcp_msg_len = m + rr.len;

    std.mem.writeInt(u16, tcp_resp_buf[0..2], @intCast(tcp_msg_len), .big);
    @memcpy(tcp_resp_buf[2 .. 2 + tcp_msg_len], tcp_dns_msg[0..tcp_msg_len]);
    mock.tcp_response = tcp_resp_buf[0 .. 2 + tcp_msg_len];

    _ = try query.poll(mock.transport(), 1);
    _ = try query.poll(mock.transport(), 2);
    _ = try query.poll(mock.transport(), 3);
    try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), 4));
    try std.testing.expectEqual(@as(usize, 7), mock.tcp_sent_bytes);
    for (5..100) |now| {
        if (try query.poll(mock.transport(), now) == .complete) break;
    }
    try std.testing.expectEqual(dns_query.State.succeeded, query.state);
    try std.testing.expect(mock.tcp_closed);
    try std.testing.expectEqual(@as(usize, 1), query.result6.count);
    try std.testing.expectEqualSlices(u8, &ip6, &query.result6.addresses[0]);
}

test "dns: TCP fallback connect failure rotates to next upstream" {
    const servers = [_]dns_query.Server{ .{ .ip = 1 }, .{ .ip = 2 } };
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 57);
    var mock: Mock = .{ .source = servers[0], .tcp_enabled = true, .tcp_connect_fail = true };

    var udp_resp: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&udp_resp, "example.com", 57);
    udp_resp[2] = 0x83;
    udp_resp[3] = 0x80;
    mock.response = udp_resp[0..n];

    _ = try query.poll(mock.transport(), 1);
    _ = try query.poll(mock.transport(), 2);
    // Poll 3: TCP connect fails -> rotates to server 2 and resets to UDP phase
    _ = try query.poll(mock.transport(), 3);
    try std.testing.expectEqual(@as(usize, 1), query.server_index);
    try std.testing.expectEqual(dns_query.Phase.udp, query.phase);
}

test "dns: TCP fallback cancellation cleans up connection" {
    const servers = [_]dns_query.Server{.{ .ip = 0x01020304 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 58);
    var mock: Mock = .{ .source = servers[0], .tcp_enabled = true };

    var udp_resp: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&udp_resp, "example.com", 58);
    udp_resp[2] = 0x83;
    udp_resp[3] = 0x80;
    mock.response = udp_resp[0..n];

    _ = try query.poll(mock.transport(), 1);
    _ = try query.poll(mock.transport(), 2);
    _ = try query.poll(mock.transport(), 3);
    try std.testing.expect(mock.tcp_connected);

    query.cancel();
    try std.testing.expectEqual(dns_query.State.cancelled, query.state);
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 4));
    try std.testing.expect(mock.tcp_closed);
}

test "dns: TCP connect and send use separate deadline checks" {
    const servers = [_]dns_query.Server{.{ .ip = 1 }};
    var query = try dns_query.Query.initWithId("example.com", .{ .servers = &servers, .deadline_ms = 4 }, 59);
    var mock: Mock = .{ .source = servers[0], .tcp_enabled = true };
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 59);
    response[2] = 0x83;
    response[3] = 0x80;
    mock.response = response[0..n];
    for (1..4) |now| try std.testing.expectEqual(dns_query.Progress.pending, try query.poll(mock.transport(), now));
    try std.testing.expect(mock.tcp_connected);
    try std.testing.expectEqual(dns_query.Progress.complete, try query.poll(mock.transport(), 4));
    try std.testing.expectEqual(dns_query.State.timed_out, query.state);
    try std.testing.expectEqual(@as(usize, 0), mock.tcp_sent_bytes);
    try std.testing.expect(mock.tcp_closed);
}
