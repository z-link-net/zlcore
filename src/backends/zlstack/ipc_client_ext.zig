//! Extended control-plane IPC helpers: DNS config and UDP ownership sidecar setup.
const std = @import("std");
const zabi = @import("zlstack_abi");
const ipc = @import("ipc.zig");
const shm = @import("shm.zig");
const runtime = @import("runtime.zig");
const ipc_client = @import("ipc_client.zig");
const context = @import("context.zig");
const ZlstackContext = context.ZlstackContext;
const default_zlstack_context = &context.default_zlstack_context;

/// Returns the daemon DNS settings without probing old daemons.
pub fn getDnsConfigIn(zlctx: *ZlstackContext) !zabi.ipc.GetDnsConfigResp {
    try ipc_client.initRuntimeWithContext(zlctx);
    if (!zlctx.ipc_ctx.dns_config_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutexIn(zlctx.runtime_ctx, "getDnsConfig");
    defer zlctx.runtime_ctx.control_mutex.unlock();
    const resp = try ipc_client.issueIpcCommandIn(zlctx, zlctx.ipc_ctx.uds_fd, zabi.ipc.GetDnsConfigResp, .get_dns_config, zabi.ipc.GetDnsConfigReq{}, null, null);
    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);
    try validateDnsConfig(resp);
    return resp;
}

pub fn getDnsConfig() !zabi.ipc.GetDnsConfigResp {
    return getDnsConfigIn(default_zlstack_context);
}

pub fn validateDnsConfig(resp: zabi.ipc.GetDnsConfigResp) !void {
    if (resp.version != 1 or resp.server_count > resp.servers.len or resp.timeout_ms < 100 or resp.timeout_ms > 5000 or resp.attempts == 0 or resp.attempts > 3) return error.InvalidDnsConfig;
    for (resp.servers[0..resp.server_count]) |server| {
        if (server.port == 0 or server.reserved != 0 or server.ipv4[0] == 0 or server.ipv4[0] == 127 or server.ipv4[0] >= 224) return error.InvalidDnsConfig;
    }
}

/// Only call after initRuntime; absent capability means an older daemon.
pub fn prepareUdpOwnershipInternalIn(zlctx: *ZlstackContext) !zabi.udp_ownership.Mapping {
    if (!zlctx.ipc_ctx.udp_ownership_prepare_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutexIn(zlctx.runtime_ctx, "prepareUdpOwnership");
    defer zlctx.runtime_ctx.control_mutex.unlock();
    const req = zabi.ipc.PrepareUdpOwnershipReq{};
    var record = try ipc_client.sendSyncRecordIn(zlctx, .prepare_udp_ownership, std.mem.asBytes(&req));
    defer record.closeFds();
    return decodePreparedUdpOwnership(&record, zlctx.shm_ctx.buffer_count);
}

pub fn prepareUdpOwnershipInternal() !zabi.udp_ownership.Mapping {
    return prepareUdpOwnershipInternalIn(default_zlstack_context);
}

pub fn prepareUdpOwnership() !zabi.udp_ownership.Mapping {
    try ipc_client.initRuntime();
    return prepareUdpOwnershipInternal();
}

pub fn activateUdpOwnershipInternalIn(zlctx: *ZlstackContext, incarnation: [16]u8) !void {
    if (!zlctx.ipc_ctx.udp_ownership_prepare_supported.load(.acquire)) return error.Unsupported;
    runtime.lockControlMutexIn(zlctx.runtime_ctx, "activateUdpOwnership");
    defer zlctx.runtime_ctx.control_mutex.unlock();
    const req = zabi.ipc.ActivateUdpOwnershipReq{ .incarnation = incarnation };
    var record = try ipc_client.sendSyncRecordIn(zlctx, .activate_udp_ownership, std.mem.asBytes(&req));
    defer record.closeFds();
    if (record.payload_len != @sizeOf(zabi.ipc.ActivateUdpOwnershipResp)) return error.InvalidResponse;
    const resp: *align(1) const zabi.ipc.ActivateUdpOwnershipResp = @ptrCast(record.payload[0..@sizeOf(zabi.ipc.ActivateUdpOwnershipResp)].ptr);
    if (resp.status != 0) return ipc_client.mapIpcError(resp.status);
    if (resp.version != 1 or resp.reserved != 0 or !std.mem.eql(u8, &resp.incarnation, &incarnation)) {
        return error.InvalidResponse;
    }
}

pub fn activateUdpOwnershipInternal(incarnation: [16]u8) !void {
    return activateUdpOwnershipInternalIn(default_zlstack_context, incarnation);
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

pub fn supportsUdpAutoIn(zlctx: *ZlstackContext) bool {
    return zlctx.ipc_ctx.udp_auto_supported.load(.acquire);
}

pub fn supportsUdpAuto() bool {
    return supportsUdpAutoIn(default_zlstack_context);
}

test "ipc_client_ext: DNS config does not probe an unsupported daemon" {
    const old_state = runtime.default_runtime.init_state.load(.acquire);
    const old_capability = ipc.default_ipc.dns_config_supported.load(.acquire);
    defer {
        runtime.default_runtime.init_state.store(old_state, .release);
        ipc.default_ipc.dns_config_supported.store(old_capability, .release);
    }
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    ipc.default_ipc.dns_config_supported.store(false, .release);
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
    const old_capability = ipc.default_ipc.udp_auto_supported.load(.acquire);
    defer {
        runtime.default_runtime.init_state.store(old_state, .release);
        ipc.default_ipc.udp_auto_supported.store(old_capability, .release);
    }
    runtime.default_runtime.init_state.store(@intFromEnum(runtime.InitState.ready), .release);
    ipc.default_ipc.udp_auto_supported.store(false, .release);
    try std.testing.expectError(error.Unsupported, @import("udp.zig").udpOpenAuto());
}
