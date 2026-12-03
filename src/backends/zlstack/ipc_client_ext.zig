//! Extended control-plane IPC helpers: DNS config and UDP ownership sidecar setup.
const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const runtime = @import("runtime.zig");
const ipc_client = @import("ipc_client.zig");

/// Returns the daemon DNS settings without probing old daemons.
pub fn getDnsConfig() !zabi.ipc.GetDnsConfigResp {
    try ipc_client.initRuntime();
    if (!ipc_client.dns_config_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutex("getDnsConfig");
    defer runtime.default_runtime.control_mutex.unlock();
    const resp = try ipc_client.issueIpcCommand(ipc.default_ipc.uds_fd, zabi.ipc.GetDnsConfigResp, .get_dns_config, zabi.ipc.GetDnsConfigReq{}, null, null);
    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);
    try validateDnsConfig(resp);
    return resp;
}

pub fn validateDnsConfig(resp: zabi.ipc.GetDnsConfigResp) !void {
    if (resp.version != 1 or resp.server_count > resp.servers.len or resp.timeout_ms < 100 or resp.timeout_ms > 5000 or resp.attempts == 0 or resp.attempts > 3) return error.InvalidDnsConfig;
    for (resp.servers[0..resp.server_count]) |server| {
        if (server.port == 0 or server.reserved != 0 or server.ipv4[0] == 0 or server.ipv4[0] == 127 or server.ipv4[0] >= 224) return error.InvalidDnsConfig;
    }
}

/// Only call after initRuntime; absent capability means an older daemon.
pub fn prepareUdpOwnershipInternal() !zabi.udp_ownership.Mapping {
    if (!ipc_client.udp_ownership_prepare_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutex("prepareUdpOwnership");
    defer runtime.default_runtime.control_mutex.unlock();
    const req = zabi.ipc.PrepareUdpOwnershipReq{};
    var record = try ipc_client.sendSyncRecord(.prepare_udp_ownership, std.mem.asBytes(&req));
    defer record.closeFds();
    return decodePreparedUdpOwnership(&record, shm.default_context.buffer_count);
}

pub fn prepareUdpOwnership() !zabi.udp_ownership.Mapping {
    try ipc_client.initRuntime();
    return prepareUdpOwnershipInternal();
}

pub fn activateUdpOwnershipInternal(incarnation: [16]u8) !void {
    if (!ipc_client.udp_ownership_prepare_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutex("activateUdpOwnership");
    defer runtime.default_runtime.control_mutex.unlock();
    const req = zabi.ipc.ActivateUdpOwnershipReq{ .incarnation = incarnation };
    var record = try ipc_client.sendSyncRecord(.activate_udp_ownership, std.mem.asBytes(&req));
    defer record.closeFds();
    if (record.payload_len != @sizeOf(zabi.ipc.ActivateUdpOwnershipResp)) return error.InvalidResponse;
    const resp: *align(1) const zabi.ipc.ActivateUdpOwnershipResp = @ptrCast(record.payload[0..@sizeOf(zabi.ipc.ActivateUdpOwnershipResp)].ptr);
    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);
    if (resp.version != 1 or resp.reserved != 0 or !std.mem.eql(u8, &resp.incarnation, &incarnation)) {
        return error.InvalidResponse;
    }
}

pub fn activateUdpOwnership(incarnation: [16]u8) !void {
    try ipc_client.initRuntime();
    return activateUdpOwnershipInternal(incarnation);
}

pub fn decodePreparedUdpOwnership(record: *ipc.IpcRecord, expected_count: u32) !zabi.udp_ownership.Mapping {
    if (record.payload_len != @sizeOf(zabi.ipc.PrepareUdpOwnershipResp)) return error.InvalidResponse;
    const resp: *align(1) const zabi.ipc.PrepareUdpOwnershipResp = @ptrCast(record.payload[0..@sizeOf(zabi.ipc.PrepareUdpOwnershipResp)].ptr);
    if (resp.status != 0) {
        if (record.fd_count != 0) return error.InvalidResponse;
        return ipc_client.mapIpcError(resp.status);
    }
    if (record.fd_count != 1 or record.fds[0] < 0 or resp.version != 1 or resp.reserved != 0 or resp.entry_count != expected_count) return error.InvalidResponse;
    const size = zabi.udp_ownership.Table.requiredBytes(expected_count) catch return error.InvalidResponse;
    if (resp.mapped_bytes != size) return error.InvalidResponse;
    return zabi.udp_ownership.Mapping.attach(record.fds[0], expected_count, resp.incarnation) catch return error.InvalidResponse;
}

pub fn supportsUdpAuto() bool {
    return ipc_client.udp_auto_supported.load(.acquire);
}

test "ipc_client_ext: DNS config does not probe an unsupported daemon" {
    const old_state = runtime.default_runtime.init_state.load(.acquire);
    const old_capability = ipc_client.dns_config_supported.load(.acquire);
    defer {
        runtime.default_runtime.init_state.store(old_state, .release);
        ipc_client.dns_config_supported.store(old_capability, .release);
    }
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    ipc_client.dns_config_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, getDnsConfig());
}

test "ipc_client_ext: DNS settings reject malformed daemon responses" {
    var resp = zabi.ipc.GetDnsConfigResp{ .server_count = 1, .timeout_ms = 1000, .attempts = 2 };
    resp.servers[0] = .{ .ipv4 = .{ 192, 0, 2, 53 }, .port = 53 };
    try validateDnsConfig(resp);
    resp.servers[0].ipv4[0] = 127;
    try std.testing.expectError(error.InvalidDnsConfig, validateDnsConfig(resp));
    resp.servers[0].ipv4[0] = 192;
    resp.servers[0].reserved = 1;
    try std.testing.expectError(error.InvalidDnsConfig, validateDnsConfig(resp));
    resp.servers[0].reserved = 0;
    resp.server_count = 3;
    try std.testing.expectError(error.InvalidDnsConfig, validateDnsConfig(resp));
}

test "ipc_client_ext: automatic UDP bind does not probe an older daemon" {
    const old_state = runtime.default_runtime.init_state.load(.acquire);
    const old_capability = ipc_client.udp_auto_supported.load(.acquire);
    defer {
        runtime.default_runtime.init_state.store(old_state, .release);
        ipc_client.udp_auto_supported.store(old_capability, .release);
    }
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    ipc_client.udp_auto_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, @import("udp.zig").udpOpenAuto());
}
