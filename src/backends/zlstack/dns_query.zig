//! Caller-driven, non-blocking DNS A query state machine.
//! The caller owns transport polling and supplies a monotonic clock.
const std = @import("std");
const wire = @import("dns_wire.zig");

pub const max_upstreams = 2;
pub const max_attempts_per_upstream = 3;
pub const max_cname_depth = 8;
pub const max_addresses = 8;
pub const max_total_transmissions = (max_cname_depth + 1) * max_upstreams * max_attempts_per_upstream;
pub const max_name_len = 253;

pub const Server = struct { ip: u32, port: u16 = 53 };
pub const Datagram = struct {
    len: usize,
    source_ip: u32,
    source_port: u16,
};

/// Callbacks must not block. recv returns WouldBlock when no datagram is ready.
pub const Transport = struct {
    context: *anyopaque,
    send_fn: *const fn (*anyopaque, Server, []const u8) anyerror!void,
    recv_fn: *const fn (*anyopaque, []u8) anyerror!Datagram,

    pub fn send(self: Transport, server: Server, bytes: []const u8) !void {
        return self.send_fn(self.context, server, bytes);
    }

    pub fn recv(self: Transport, bytes: []u8) !Datagram {
        return self.recv_fn(self.context, bytes);
    }
};

pub const Config = struct {
    servers: []const Server,
    timeout_ms: u32 = 1000,
    attempts_per_server: u8 = 2,
    deadline_ms: u64,
};

pub const State = enum { active, succeeded, name_not_found, no_data, timed_out, truncated, server_failure, failed, cancelled };
pub const QueryType = enum { a, aaaa };
pub const Result = struct { addresses: [max_addresses][4]u8 = undefined, count: usize = 0 };
pub const Result6 = struct { addresses: [max_addresses][16]u8 = undefined, count: usize = 0 };
pub const Progress = enum { pending, complete };

pub const Query = struct {
    config_servers: [max_upstreams]Server = undefined,
    server_count: usize = 0,
    timeout_ms: u32 = 0,
    attempts_per_server: u8 = 0,
    deadline_ms: u64 = 0,
    started: bool = false,
    qtype: QueryType = .a,
    state: State = .active,
    result: Result = .{},
    result6: Result6 = .{},
    id: u16 = 0,
    question: [max_name_len]u8 = undefined,
    question_len: usize = 0,
    visited: [max_cname_depth + 1][max_name_len]u8 = undefined,
    visited_lens: [max_cname_depth + 1]usize = undefined,
    visited_count: usize = 0,
    cname_depth: usize = 0,
    server_index: usize = 0,
    attempt_index: u8 = 0,
    total_transmissions: usize = 0,
    sent_at_ms: u64 = 0,
    request: [wire.max_message_len]u8 = undefined,
    request_len: usize = 0,

    pub fn init(name: []const u8, config: Config) !Query {
        return initWithType(name, config, .a);
    }

    pub fn initAaaa(name: []const u8, config: Config) !Query {
        return initWithType(name, config, .aaaa);
    }

    pub fn initWithType(name: []const u8, config: Config, qtype: QueryType) !Query {
        var random: [2]u8 = undefined;
        try getRandomBytes(&random);
        return initWithIdAndType(name, config, std.mem.readInt(u16, &random, .big), qtype);
    }

    /// Deterministic ID injection for local tests.
    fn initWithId(name: []const u8, config: Config, id: u16) !Query {
        return initWithIdAndType(name, config, id, .a);
    }

    fn initWithIdAndType(name: []const u8, config: Config, id: u16, qtype: QueryType) !Query {
        if (config.servers.len == 0 or config.servers.len > max_upstreams) return error.InvalidConfiguration;
        if (config.timeout_ms < 100 or config.timeout_ms > 5000) return error.InvalidConfiguration;
        if (config.attempts_per_server == 0 or config.attempts_per_server > max_attempts_per_upstream) return error.InvalidConfiguration;
        if (config.deadline_ms == 0) return error.InvalidConfiguration;
        const normalized = normalizeName(name) catch return error.InvalidName;

        var query: Query = .{
            .server_count = config.servers.len,
            .timeout_ms = config.timeout_ms,
            .attempts_per_server = config.attempts_per_server,
            .deadline_ms = config.deadline_ms,
            .id = id,
            .qtype = qtype,
        };
        @memcpy(query.config_servers[0..config.servers.len], config.servers);
        @memcpy(query.question[0..normalized.len], normalized);
        query.question_len = normalized.len;
        @memcpy(query.visited[0][0..normalized.len], normalized);
        query.visited_lens[0] = normalized.len;
        query.visited_count = 1;
        return query;
    }

    /// Advances at most one send or one receive. now_ms must be monotonic.
    pub fn poll(self: *Query, transport: Transport, now_ms: u64) !Progress {
        if (self.state != .active) return .complete;
        if (now_ms >= self.deadline_ms) {
            self.state = .timed_out;
            return .complete;
        }
        if (!self.started or now_ms -| self.sent_at_ms >= self.timeout_ms) {
            if (self.started) self.rotateAfterTimeout();
            if (self.server_index >= self.server_count) {
                self.state = .timed_out;
                return .complete;
            }
            if (self.total_transmissions >= max_total_transmissions) {
                self.state = .timed_out;
                return .complete;
            }
            self.sendCurrent(transport, now_ms) catch |err| switch (err) {
                error.WouldBlock => return .pending,
                else => {
                    self.rotateServer();
                    if (self.server_index >= self.server_count) {
                        self.state = .failed;
                        return .complete;
                    }
                    return .pending;
                },
            };
            return .pending;
        }

        // One extra byte distinguishes an oversized datagram from an exact
        // 512-byte response when the UDP receive API truncates its output.
        var packet: [wire.max_message_len + 1]u8 = undefined;
        const datagram = transport.recv(&packet) catch |err| switch (err) {
            error.WouldBlock => return .pending,
            else => {
                self.rotateServer();
                if (self.server_index >= self.server_count) {
                    self.state = .failed;
                    return .complete;
                }
                return .pending;
            },
        };
        if (datagram.len > packet.len) return error.InvalidTransportResult;
        const expected = self.config_servers[self.server_index];
        if (datagram.source_ip != expected.ip or datagram.source_port != expected.port) return .pending;

        var cname_steps: usize = 0;
        var canonical_slice: []const u8 = "";
        var addr_count: usize = 0;

        if (self.qtype == .a) {
            const parsed = wire.parseAResponse(packet[0..datagram.len], self.question[0..self.question_len], self.id) catch |err| {
                switch (err) {
                    error.Truncated => { self.state = .truncated; return .complete; },
                    error.NameNotFound => { self.state = .name_not_found; return .complete; },
                    error.NoData => { self.state = .no_data; return .complete; },
                    error.ServerFailure => {
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .server_failure;
                            return .complete;
                        }
                        return .pending;
                    },
                    error.MismatchedResponse, error.InvalidResponse => return .pending,
                    error.DnsFailure, error.TooManyAddresses => {
                        self.state = .failed;
                        return .complete;
                    },
                }
            };
            cname_steps = parsed.cname_steps;
            addr_count = parsed.count;
            if (addr_count != 0) {
                self.result.count = addr_count;
                @memcpy(self.result.addresses[0..addr_count], parsed.addresses[0..addr_count]);
            }
            if (parsed.canonical_len > 0) canonical_slice = parsed.canonical[0..parsed.canonical_len];
        } else {
            const parsed = wire.parseAaaaResponse(packet[0..datagram.len], self.question[0..self.question_len], self.id) catch |err| {
                switch (err) {
                    error.Truncated => { self.state = .truncated; return .complete; },
                    error.NameNotFound => { self.state = .name_not_found; return .complete; },
                    error.NoData => { self.state = .no_data; return .complete; },
                    error.ServerFailure => {
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .server_failure;
                            return .complete;
                        }
                        return .pending;
                    },
                    error.MismatchedResponse, error.InvalidResponse => return .pending,
                    error.DnsFailure, error.TooManyAddresses => {
                        self.state = .failed;
                        return .complete;
                    },
                }
            };
            cname_steps = parsed.cname_steps;
            addr_count = parsed.count;
            if (addr_count != 0) {
                self.result6.count = addr_count;
                @memcpy(self.result6.addresses[0..addr_count], parsed.addresses[0..addr_count]);
            }
            if (parsed.canonical_len > 0) canonical_slice = parsed.canonical[0..parsed.canonical_len];
        }

        if (self.cname_depth > max_cname_depth or cname_steps > max_cname_depth - self.cname_depth) {
            self.state = .failed;
            return .complete;
        }
        self.cname_depth += cname_steps;
        if (addr_count != 0) {
            self.state = .succeeded;
            return .complete;
        }
        if (canonical_slice.len == 0 or self.visited_count >= self.visited.len) {
            self.state = .failed;
            return .complete;
        }
        const canonical = canonical_slice;
        for (self.visited_lens[0..self.visited_count], 0..) |len, index| {
            if (std.ascii.eqlIgnoreCase(self.visited[index][0..len], canonical)) {
                self.state = .failed;
                return .complete;
            }
        }
        @memcpy(self.question[0..canonical.len], canonical);
        self.question_len = canonical.len;
        @memcpy(self.visited[self.visited_count][0..canonical.len], canonical);
        self.visited_lens[self.visited_count] = canonical.len;
        self.visited_count += 1;
        self.resetServers();
        self.started = false;
        return .pending;
    }

    pub fn cancel(self: *Query) void {
        if (self.state == .active) self.state = .cancelled;
    }

    fn sendCurrent(self: *Query, transport: Transport, now_ms: u64) !void {
        self.request_len = switch (self.qtype) {
            .a => try wire.encodeAQuery(&self.request, self.question[0..self.question_len], self.id),
            .aaaa => try wire.encodeAaaaQuery(&self.request, self.question[0..self.question_len], self.id),
        };
        try transport.send(self.config_servers[self.server_index], self.request[0..self.request_len]);
        self.started = true;
        self.sent_at_ms = now_ms;
        self.attempt_index += 1;
        self.total_transmissions += 1;
    }

    fn rotateAfterTimeout(self: *Query) void {
        if (self.attempt_index < self.attempts_per_server) return;
        self.rotateServer();
    }

    fn rotateServer(self: *Query) void {
        self.server_index += 1;
        self.attempt_index = 0;
        self.started = false;
    }

    fn resetServers(self: *Query) void {
        self.server_index = 0;
        self.attempt_index = 0;
    }
};

fn getRandomBytes(buf: []u8) error{RandomFailed}!void {
    if (comptime @import("builtin").os.tag != .linux) return error.RandomFailed;
    var offset: usize = 0;
    while (offset < buf.len) {
        // GRND_NONBLOCK prevents initialization from blocking an event loop.
        const rc = std.os.linux.getrandom(buf[offset..].ptr, buf.len - offset, 1);
        const signed_rc: isize = @bitCast(rc);
        if (signed_rc < 0) {
            if (-signed_rc == @intFromEnum(std.os.linux.E.INTR)) continue;
            return error.RandomFailed;
        }
        if (signed_rc == 0) return error.RandomFailed;
        offset += @intCast(signed_rc);
    }
}

fn normalizeName(name: []const u8) ![]const u8 {
    var normalized = name;
    if (normalized.len > 0 and normalized[normalized.len - 1] == '.') normalized = normalized[0 .. normalized.len - 1];
    if (normalized.len == 0 or normalized.len > max_name_len) return error.InvalidName;
    var labels = std.mem.splitScalar(u8, normalized, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return error.InvalidName;
        for (label) |ch| if (ch <= 0x20 or ch >= 0x7f) return error.InvalidName;
    }
    return normalized;
}

const Mock = struct {
    sent: usize = 0,
    response: ?[]const u8 = null,
    source: Server = .{ .ip = 0, .port = 0 },
    send_failure: bool = false,

    fn send(raw: *anyopaque, _: Server, _: []const u8) anyerror!void {
        const self: *Mock = @ptrCast(@alignCast(raw));
        if (self.send_failure) {
            self.send_failure = false;
            return error.NetworkUnreachable;
        }
        self.sent += 1;
    }

    fn recv(raw: *anyopaque, out: []u8) anyerror!Datagram {
        const self: *Mock = @ptrCast(@alignCast(raw));
        const response = self.response orelse return error.WouldBlock;
        if (response.len > out.len) return error.InvalidTransportResult;
        @memcpy(out[0..response.len], response);
        self.response = null;
        return .{ .len = response.len, .source_ip = self.source.ip, .source_port = self.source.port };
    }

    fn transport(self: *Mock) Transport {
        return .{ .context = self, .send_fn = send, .recv_fn = recv };
    }
};

test "dns: query retries then rotates upstream and cancellation is terminal" {
    const servers = [_]Server{ .{ .ip = 1 }, .{ .ip = 2 } };
    var query = try Query.initWithId("example.com.", .{ .servers = &servers, .timeout_ms = 100, .attempts_per_server = 2, .deadline_ms = 1000 }, 9);
    var mock: Mock = .{};
    const transport = mock.transport();
    try std.testing.expectEqual(Progress.pending, try query.poll(transport, 10));
    try std.testing.expectEqual(@as(usize, 1), mock.sent);
    try std.testing.expectEqual(Progress.pending, try query.poll(transport, 109));
    try std.testing.expectEqual(@as(usize, 1), mock.sent);
    try std.testing.expectEqual(Progress.pending, try query.poll(transport, 110));
    try std.testing.expectEqual(@as(usize, 2), mock.sent);
    try std.testing.expectEqual(Progress.pending, try query.poll(transport, 210));
    try std.testing.expectEqual(@as(usize, 3), mock.sent);
    try std.testing.expectEqual(@as(u32, 2), query.config_servers[query.server_index].ip);
    query.cancel();
    query.cancel();
    try std.testing.expectEqual(State.cancelled, query.state);
    try std.testing.expectEqual(Progress.complete, try query.poll(transport, 211));
}

test "dns: query validates upstream source and reaches deadline" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 250 }, 11);
    var mock: Mock = .{ .source = .{ .ip = 0x05060708, .port = 53 } };
    const transport = mock.transport();
    _ = try query.poll(transport, 1);
    try std.testing.expectEqual(Progress.pending, try query.poll(transport, 2));
    try std.testing.expectEqual(State.active, query.state);
    try std.testing.expectEqual(Progress.complete, try query.poll(transport, 250));
    try std.testing.expectEqual(State.timed_out, query.state);
}

test "dns: query accepts a matching A response" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 42);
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
    try std.testing.expectEqual(Progress.complete, try query.poll(transport, 2));
    try std.testing.expectEqual(State.succeeded, query.state);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 9 }, &query.result.addresses[0]);
}

test "dns: extended upstream error cannot produce an address" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 44);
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
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 1));
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(State.failed, query.state);
    try std.testing.expectEqual(@as(usize, 0), query.result.count);
}

test "dns: oversized UDP response is ignored before a valid reply" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 43);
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
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(State.active, query.state);
    mock.response = response[0 .. n + rr.len];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 3));
    try std.testing.expectEqual(State.succeeded, query.state);
}


test "dns: send failure advances to the next upstream" {
    const servers = [_]Server{ .{ .ip = 1 }, .{ .ip = 2 } };
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 12);
    var mock: Mock = .{ .send_failure = true };
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 1));
    try std.testing.expectEqual(@as(usize, 1), query.server_index);
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(@as(usize, 1), mock.sent);
}

test "dns: response from wrong source is ignored" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 33);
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
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(State.active, query.state);
    mock.source = servers[0];
    mock.response = response[0 .. n + rr.len];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 3));
    try std.testing.expectEqual(State.succeeded, query.state);
}


test "dns: CNAME follow-up works with one attempt per name" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .attempts_per_server = 1, .deadline_ms = 500 }, 44);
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
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 3));
    mock.response = answer[0 .. m + rr.len];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 4));
    try std.testing.expectEqual(State.succeeded, query.state);
    try std.testing.expectEqual(@as(usize, 2), query.total_transmissions);
}

test "dns: CNAME depth is cumulative and an A at the limit succeeds" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 1000 }, 45);
    var mock: Mock = .{ .source = servers[0] };
    var response: [wire.max_message_len]u8 = undefined;
    var now: u64 = 1;
    for (0..max_cname_depth) |_| {
        try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), now));
        now += 1;
        const n = try wire.encodeAQuery(&response, query.question[0..query.question_len], 45);
        response[2] = 0x81;
        response[3] = 0x80;
        response[7] = 1;
        const rr = [_]u8{ 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, 'x', 0xc0, 0x0c };
        @memcpy(response[n..][0..rr.len], &rr);
        mock.response = response[0 .. n + rr.len];
        try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), now));
        now += 1;
    }
    try std.testing.expectEqual(@as(usize, max_cname_depth), query.cname_depth);
    var excessive = query;
    try std.testing.expectEqual(Progress.pending, try excessive.poll(mock.transport(), now));
    const n = try wire.encodeAQuery(&response, excessive.question[0..excessive.question_len], 45);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const cname_rr = [_]u8{ 0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, 'x', 0xc0, 0x0c };
    @memcpy(response[n..][0..cname_rr.len], &cname_rr);
    mock.response = response[0 .. n + cname_rr.len];
    try std.testing.expectEqual(Progress.complete, try excessive.poll(mock.transport(), now + 1));
    try std.testing.expectEqual(State.failed, excessive.state);

    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), now));
    const answer_len = try wire.encodeAQuery(&response, query.question[0..query.question_len], 45);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const a_rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 4 };
    @memcpy(response[answer_len..][0..a_rr.len], &a_rr);
    mock.response = response[0 .. answer_len + a_rr.len];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), now + 1));
    try std.testing.expectEqual(State.succeeded, query.state);
}

test "dns: a multi-record CNAME chain cannot exceed the remaining depth" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 46);
    query.cname_depth = max_cname_depth - 1;
    var mock: Mock = .{ .source = servers[0] };
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 46);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 3;
    const records = [_]u8{
        0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, 'x', 0xc0, 0x0c,
        0xc0, @intCast(n + 12), 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1, 'y', 0xc0, 0x0c,
        0xc0, @intCast(n + 28), 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 4,
    };
    @memcpy(response[n..][0..records.len], &records);
    const parsed = try wire.parseAResponse(response[0 .. n + records.len], "example.com", 46);
    try std.testing.expectEqual(@as(usize, 2), parsed.cname_steps);
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0 .. n + records.len];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(State.failed, query.state);
}

test "dns: exhausted SERVFAIL is distinct from a timeout" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 45);
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 45);
    response[2] = 0x81;
    response[3] = 0x82;
    var mock: Mock = .{ .source = servers[0] };
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0..n];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(State.server_failure, query.state);
}

test "dns: AAAA query succeeds with IPv6 address" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithIdAndType("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 77, .aaaa);
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAaaaQuery(&response, "example.com", 77);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1;
    const ip6_expected = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88 };
    const records = [_]u8{
        0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 1, 0, 16,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
    };
    @memcpy(response[n..][0..records.len], &records);
    var mock: Mock = .{ .source = servers[0] };
    _ = try query.poll(mock.transport(), 1);
    mock.response = response[0 .. n + records.len];
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(State.succeeded, query.state);
    try std.testing.expectEqual(@as(usize, 1), query.result6.count);
    try std.testing.expectEqualSlices(u8, &ip6_expected, &query.result6.addresses[0]);
}
