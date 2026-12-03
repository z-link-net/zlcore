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
    pub fn initWithId(name: []const u8, config: Config, id: u16) !Query {
        return initWithIdAndType(name, config, id, .a);
    }

    pub fn initWithIdAndType(name: []const u8, config: Config, id: u16, qtype: QueryType) !Query {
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


comptime {
    if (@import("builtin").is_test) _ = @import("dns_query_test.zig");
}
