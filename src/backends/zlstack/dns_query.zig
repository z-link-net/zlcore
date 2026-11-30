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

pub const Server = struct {
    ip: u32 = 0,
    port: u16 = 53,
    ip6: ?[16]u8 = null,
};
pub const Datagram = struct {
    len: usize,
    source_ip: u32 = 0,
    source_port: u16,
    source_ip6: ?[16]u8 = null,

    fn matches(self: Datagram, server: Server) bool {
        if (self.source_port != server.port) return false;
        if (server.ip6) |expected| {
            const source = self.source_ip6 orelse return false;
            return std.mem.eql(u8, &source, &expected);
        }
        return self.source_ip6 == null and self.source_ip == server.ip;
    }
};

test "dns: a reply must match the configured family, address and port" {
    const ip6 = [16]u8{ 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    var received: Datagram = .{ .len = 12, .source_ip6 = ip6, .source_port = 53 };
    try std.testing.expect(received.matches(.{ .ip6 = ip6 }));
    try std.testing.expect(!received.matches(.{}));
    try std.testing.expect(!received.matches(.{ .ip6 = ip6, .port = 5353 }));
    received.source_ip6.?[15] = 2;
    try std.testing.expect(!received.matches(.{ .ip6 = ip6 }));
}

/// Callbacks must not block. recv returns WouldBlock when no datagram is ready.
pub const Transport = struct {
    context: *anyopaque,
    send_fn: *const fn (*anyopaque, Server, []const u8) anyerror!void,
    recv_fn: *const fn (*anyopaque, []u8) anyerror!Datagram,
    tcp_connect_fn: ?*const fn (*anyopaque, Server) anyerror!void = null,
    tcp_send_fn: ?*const fn (*anyopaque, []const u8) anyerror!usize = null,
    tcp_recv_fn: ?*const fn (*anyopaque, []u8) anyerror!usize = null,
    tcp_close_fn: ?*const fn (*anyopaque) void = null,

    pub fn send(self: Transport, server: Server, bytes: []const u8) !void {
        return self.send_fn(self.context, server, bytes);
    }

    pub fn recv(self: Transport, bytes: []u8) !Datagram {
        return self.recv_fn(self.context, bytes);
    }

    pub fn tcpConnect(self: Transport, server: Server) !void {
        if (self.tcp_connect_fn) |f| return f(self.context, server);
        return error.NotSupported;
    }

    pub fn tcpSend(self: Transport, bytes: []const u8) !usize {
        if (self.tcp_send_fn) |f| return f(self.context, bytes);
        return error.NotSupported;
    }

    pub fn tcpRecv(self: Transport, bytes: []u8) !usize {
        if (self.tcp_recv_fn) |f| return f(self.context, bytes);
        return error.NotSupported;
    }

    pub fn tcpClose(self: Transport) void {
        if (self.tcp_close_fn) |f| f(self.context);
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
pub const Phase = enum { udp, tcp_connecting, tcp_sending, tcp_receiving };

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
    min_ttl: u32 = std.math.maxInt(u32),
    server_index: usize = 0,
    attempt_index: u8 = 0,
    total_transmissions: usize = 0,
    sent_at_ms: u64 = 0,
    request: [wire.max_message_len]u8 = undefined,
    request_len: usize = 0,

    phase: Phase = .udp,
    tcp_prefix_bytes: usize = 0,
    tcp_send_offset: usize = 0,
    tcp_send_total: usize = 0,
    tcp_recv_offset: usize = 0,
    tcp_expected_len: usize = 0,
    tcp_buf: [wire.max_tcp_message_len]u8 = undefined,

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
        var query = try initStream(name, qtype, config.deadline_ms, id);
        query.server_count = config.servers.len;
        query.timeout_ms = config.timeout_ms;
        query.attempts_per_server = config.attempts_per_server;
        @memcpy(query.config_servers[0..config.servers.len], config.servers);
        return query;
    }

    /// Initializes the shared DNS response state for a single-stream transport.
    pub fn initStream(name: []const u8, qtype: QueryType, deadline_ms: u64, id: u16) !Query {
        const normalized = normalizeName(name) catch return error.InvalidName;
        var query: Query = .{ .deadline_ms = deadline_ms, .id = id, .qtype = qtype };
        @memcpy(query.question[0..normalized.len], normalized);
        query.question_len = normalized.len;
        @memcpy(query.visited[0][0..normalized.len], normalized);
        query.visited_lens[0] = normalized.len;
        query.visited_count = 1;
        return query;
    }

    /// Advances at most one send or one receive. now_ms must be monotonic.
    pub fn poll(self: *Query, transport: Transport, now_ms: u64) !Progress {
        if (self.state != .active) {
            transport.tcpClose();
            return .complete;
        }
        if (now_ms >= self.deadline_ms) {
            transport.tcpClose();
            self.state = .timed_out;
            return .complete;
        }
        if (self.phase != .udp) {
            return self.pollTcp(transport, now_ms);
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
        if (!datagram.matches(expected)) return .pending;

        var cname_steps: usize = 0;
        var ttl: u32 = 0;
        var canonical_slice: []const u8 = "";
        var addr_count: usize = 0;

        if (self.qtype == .a) {
            const parsed = wire.parseAResponse(packet[0..datagram.len], self.question[0..self.question_len], self.id) catch |err| {
                switch (err) {
                    error.Truncated => {
                        if (transport.tcp_connect_fn != null) {
                            self.startTcpFallback(now_ms);
                            return .pending;
                        }
                        self.state = .truncated;
                        return .complete;
                    },
                    error.NameNotFound => {
                        self.state = .name_not_found;
                        return .complete;
                    },
                    error.NoData => {
                        self.state = .no_data;
                        return .complete;
                    },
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
            ttl = parsed.min_ttl;
            addr_count = parsed.count;
            if (addr_count != 0) {
                self.result.count = addr_count;
                @memcpy(self.result.addresses[0..addr_count], parsed.addresses[0..addr_count]);
            }
            if (parsed.canonical_len > 0) canonical_slice = parsed.canonical[0..parsed.canonical_len];
        } else {
            const parsed = wire.parseAaaaResponse(packet[0..datagram.len], self.question[0..self.question_len], self.id) catch |err| {
                switch (err) {
                    error.Truncated => {
                        if (transport.tcp_connect_fn != null) {
                            self.startTcpFallback(now_ms);
                            return .pending;
                        }
                        self.state = .truncated;
                        return .complete;
                    },
                    error.NameNotFound => {
                        self.state = .name_not_found;
                        return .complete;
                    },
                    error.NoData => {
                        self.state = .no_data;
                        return .complete;
                    },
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
            ttl = parsed.min_ttl;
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
        self.min_ttl = @min(self.min_ttl, ttl);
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
        self.phase = .udp;
    }

    fn resetServers(self: *Query) void {
        self.server_index = 0;
        self.attempt_index = 0;
        self.phase = .udp;
    }

    fn startTcpFallback(self: *Query, now_ms: u64) void {
        self.phase = .tcp_connecting;
        self.sent_at_ms = now_ms;
        self.total_transmissions += 1;
        std.mem.writeInt(u16, self.tcp_buf[0..2], @intCast(self.request_len), .big);
        @memcpy(self.tcp_buf[2 .. 2 + self.request_len], self.request[0..self.request_len]);
        self.tcp_send_total = 2 + self.request_len;
        self.tcp_send_offset = 0;
        self.tcp_prefix_bytes = 0;
        self.tcp_recv_offset = 0;
        self.tcp_expected_len = 0;
    }

    fn pollTcp(self: *Query, transport: Transport, now_ms: u64) !Progress {
        if (now_ms -| self.sent_at_ms >= self.timeout_ms) {
            transport.tcpClose();
            self.rotateAfterTimeout();
            if (self.server_index >= self.server_count) {
                self.state = .timed_out;
                return .complete;
            }
            if (self.total_transmissions >= max_total_transmissions) {
                self.state = .timed_out;
                return .complete;
            }
            self.phase = .udp;
            self.started = false;
            return .pending;
        }

        switch (self.phase) {
            .udp => return .pending,
            .tcp_connecting => {
                const expected = self.config_servers[self.server_index];
                transport.tcpConnect(expected) catch |err| switch (err) {
                    error.WouldBlock => return .pending,
                    else => {
                        transport.tcpClose();
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .failed;
                            return .complete;
                        }
                        self.phase = .udp;
                        self.started = false;
                        return .pending;
                    },
                };
                self.phase = .tcp_sending;
                return .pending;
            },
            .tcp_sending => {
                return self.pollTcpSend(transport);
            },
            .tcp_receiving => {
                return self.pollTcpRecv(transport);
            },
        }
    }

    fn pollTcpSend(self: *Query, transport: Transport) !Progress {
        if (self.tcp_send_offset < self.tcp_send_total) {
            const n = transport.tcpSend(self.tcp_buf[self.tcp_send_offset..self.tcp_send_total]) catch |err| switch (err) {
                error.WouldBlock => return .pending,
                else => {
                    transport.tcpClose();
                    self.rotateServer();
                    if (self.server_index >= self.server_count) {
                        self.state = .failed;
                        return .complete;
                    }
                    self.phase = .udp;
                    self.started = false;
                    return .pending;
                },
            };
            if (n > self.tcp_send_total - self.tcp_send_offset) return error.InvalidTransportResult;
            self.tcp_send_offset += n;
            if (self.tcp_send_offset < self.tcp_send_total) return .pending;
        }
        self.phase = .tcp_receiving;
        self.tcp_prefix_bytes = 0;
        self.tcp_recv_offset = 0;
        self.tcp_expected_len = 0;
        return .pending;
    }

    fn pollTcpRecv(self: *Query, transport: Transport) !Progress {
        if (self.tcp_prefix_bytes < 2) {
            const n = transport.tcpRecv(self.tcp_buf[self.tcp_prefix_bytes..2]) catch |err| switch (err) {
                error.WouldBlock => return .pending,
                else => {
                    transport.tcpClose();
                    self.rotateServer();
                    if (self.server_index >= self.server_count) {
                        self.state = .failed;
                        return .complete;
                    }
                    self.phase = .udp;
                    self.started = false;
                    return .pending;
                },
            };
            if (n == 0) {
                transport.tcpClose();
                self.rotateServer();
                if (self.server_index >= self.server_count) {
                    self.state = .failed;
                    return .complete;
                }
                self.phase = .udp;
                self.started = false;
                return .pending;
            }
            if (n > 2 - self.tcp_prefix_bytes) return error.InvalidTransportResult;
            self.tcp_prefix_bytes += n;
            return .pending;
        }

        if (self.tcp_expected_len == 0) {
            self.tcp_expected_len = std.mem.readInt(u16, self.tcp_buf[0..2], .big);
            if (self.tcp_expected_len < 12 or self.tcp_expected_len > wire.max_tcp_message_len) {
                transport.tcpClose();
                self.rotateServer();
                if (self.server_index >= self.server_count) {
                    self.state = .failed;
                    return .complete;
                }
                self.phase = .udp;
                self.started = false;
                return .pending;
            }
        }

        if (self.tcp_recv_offset < self.tcp_expected_len) {
            const n = transport.tcpRecv(self.tcp_buf[self.tcp_recv_offset..self.tcp_expected_len]) catch |err| switch (err) {
                error.WouldBlock => return .pending,
                else => {
                    transport.tcpClose();
                    self.rotateServer();
                    if (self.server_index >= self.server_count) {
                        self.state = .failed;
                        return .complete;
                    }
                    self.phase = .udp;
                    self.started = false;
                    return .pending;
                },
            };
            if (n == 0) {
                transport.tcpClose();
                self.rotateServer();
                if (self.server_index >= self.server_count) {
                    self.state = .failed;
                    return .complete;
                }
                self.phase = .udp;
                self.started = false;
                return .pending;
            }
            if (n > self.tcp_expected_len - self.tcp_recv_offset) return error.InvalidTransportResult;
            self.tcp_recv_offset += n;
            if (self.tcp_recv_offset < self.tcp_expected_len) return .pending;
        }

        defer transport.tcpClose();
        return self.acceptStreamResponse(self.tcp_buf[0..self.tcp_expected_len]);
    }

    pub fn acceptStreamResponse(self: *Query, packet: []const u8) !Progress {
        var cname_steps: usize = 0;
        var ttl: u32 = 0;
        var canonical_slice: []const u8 = "";
        var addr_count: usize = 0;

        if (self.qtype == .a) {
            const parsed = wire.parseAResponseTcp(packet, self.question[0..self.question_len], self.id) catch |err| {
                switch (err) {
                    error.Truncated => {
                        self.state = .failed;
                        return .complete;
                    },
                    error.NameNotFound => {
                        self.state = .name_not_found;
                        return .complete;
                    },
                    error.NoData => {
                        self.state = .no_data;
                        return .complete;
                    },
                    error.ServerFailure => {
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .server_failure;
                            return .complete;
                        }
                        self.phase = .udp;
                        self.started = false;
                        return .pending;
                    },
                    error.MismatchedResponse, error.InvalidResponse => {
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .failed;
                            return .complete;
                        }
                        self.phase = .udp;
                        self.started = false;
                        return .pending;
                    },
                    error.DnsFailure, error.TooManyAddresses => {
                        self.state = .failed;
                        return .complete;
                    },
                }
            };
            cname_steps = parsed.cname_steps;
            ttl = parsed.min_ttl;
            addr_count = parsed.count;
            if (addr_count != 0) {
                self.result.count = addr_count;
                @memcpy(self.result.addresses[0..addr_count], parsed.addresses[0..addr_count]);
            }
            if (parsed.canonical_len > 0) canonical_slice = parsed.canonical[0..parsed.canonical_len];
        } else {
            const parsed = wire.parseAaaaResponseTcp(packet, self.question[0..self.question_len], self.id) catch |err| {
                switch (err) {
                    error.Truncated => {
                        self.state = .failed;
                        return .complete;
                    },
                    error.NameNotFound => {
                        self.state = .name_not_found;
                        return .complete;
                    },
                    error.NoData => {
                        self.state = .no_data;
                        return .complete;
                    },
                    error.ServerFailure => {
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .server_failure;
                            return .complete;
                        }
                        self.phase = .udp;
                        self.started = false;
                        return .pending;
                    },
                    error.MismatchedResponse, error.InvalidResponse => {
                        self.rotateServer();
                        if (self.server_index >= self.server_count) {
                            self.state = .failed;
                            return .complete;
                        }
                        self.phase = .udp;
                        self.started = false;
                        return .pending;
                    },
                    error.DnsFailure, error.TooManyAddresses => {
                        self.state = .failed;
                        return .complete;
                    },
                }
            };
            cname_steps = parsed.cname_steps;
            ttl = parsed.min_ttl;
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
        self.min_ttl = @min(self.min_ttl, ttl);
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
        self.phase = .udp;
        return .pending;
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

    fn tcpConnect(raw: *anyopaque, _: Server) anyerror!void {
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

    fn transport(self: *Mock) Transport {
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
        0xc0, 0x0c,             0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1,   'x', 0xc0, 0x0c,
        0xc0, @intCast(n + 12), 0, 5, 0, 1, 0, 0, 0, 1, 0, 4, 1,   'y', 0xc0, 0x0c,
        0xc0, @intCast(n + 28), 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0,   2,    4,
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
        0xc0, 0x0c, 0,    28,   0, 1, 0, 0, 0, 1, 0, 16,
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0,
        0,    0,    0,    0x88,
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

test "dns: UDP truncated response triggers TCP fallback and resolves A" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 55);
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
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 1));
    // Poll 2: UDP recv (truncated) -> switches to TCP fallback
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 2));
    try std.testing.expectEqual(Phase.tcp_connecting, query.phase);
    // Connect, send, read the prefix, then read the answer.
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 3));
    try std.testing.expect(mock.tcp_connected);
    try std.testing.expectEqual(@as(usize, 0), mock.tcp_sent_bytes);
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 4));
    try std.testing.expect(mock.tcp_sent_bytes > 0);
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 5));
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 6));
    try std.testing.expectEqual(State.succeeded, query.state);
    try std.testing.expect(mock.tcp_closed);
    try std.testing.expectEqual(@as(usize, 1), query.result.count);
    try std.testing.expectEqualSlices(u8, &.{ 192, 0, 2, 55 }, &query.result.addresses[0]);
}

test "dns: TCP fallback reassembles partial writes and AAAA response reads" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithIdAndType("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 56, .aaaa);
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
    try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), 4));
    try std.testing.expectEqual(@as(usize, 7), mock.tcp_sent_bytes);
    for (5..100) |now| {
        if (try query.poll(mock.transport(), now) == .complete) break;
    }
    try std.testing.expectEqual(State.succeeded, query.state);
    try std.testing.expect(mock.tcp_closed);
    try std.testing.expectEqual(@as(usize, 1), query.result6.count);
    try std.testing.expectEqualSlices(u8, &ip6, &query.result6.addresses[0]);
}

test "dns: TCP fallback connect failure rotates to next upstream" {
    const servers = [_]Server{ .{ .ip = 1 }, .{ .ip = 2 } };
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 57);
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
    try std.testing.expectEqual(Phase.udp, query.phase);
}

test "dns: TCP fallback cancellation cleans up connection" {
    const servers = [_]Server{.{ .ip = 0x01020304 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .timeout_ms = 100, .deadline_ms = 500 }, 58);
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
    try std.testing.expectEqual(State.cancelled, query.state);
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 4));
    try std.testing.expect(mock.tcp_closed);
}

test "dns: TCP connect and send use separate deadline checks" {
    const servers = [_]Server{.{ .ip = 1 }};
    var query = try Query.initWithId("example.com", .{ .servers = &servers, .deadline_ms = 4 }, 59);
    var mock: Mock = .{ .source = servers[0], .tcp_enabled = true };
    var response: [wire.max_message_len]u8 = undefined;
    const n = try wire.encodeAQuery(&response, "example.com", 59);
    response[2] = 0x83;
    response[3] = 0x80;
    mock.response = response[0..n];
    for (1..4) |now| try std.testing.expectEqual(Progress.pending, try query.poll(mock.transport(), now));
    try std.testing.expect(mock.tcp_connected);
    try std.testing.expectEqual(Progress.complete, try query.poll(mock.transport(), 4));
    try std.testing.expectEqual(State.timed_out, query.state);
    try std.testing.expectEqual(@as(usize, 0), mock.tcp_sent_bytes);
    try std.testing.expect(mock.tcp_closed);
}
