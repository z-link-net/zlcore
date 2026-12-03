// Keep backend regressions in the test root module: Zig does not discover
// tests in dependency modules imported by a test artifact.
test {
    _ = @import("backends/zlstack/socket_test.zig");
    _ = @import("backends/zlstack/event_queue.zig");
    _ = @import("backends/zlstack/pending_rx.zig");
    _ = @import("backends/zlstack/transfer.zig");
    _ = @import("backends/zlstack/control_ring.zig");
    // P3-17: IPC record serialization/deserialization tests (mock daemon, no real daemon needed)
    _ = @import("backends/zlstack/ipc.zig");
    _ = @import("backends/zlstack/ipc_client.zig");
    _ = @import("backends/zlstack/context.zig");
    // P1-3 盲区覆盖：连接表/缓存、runtime 状态机、SHM Magazine、UDP socket 生命周期。
    _ = @import("backends/zlstack/conn.zig");
    _ = @import("backends/zlstack/close_queue.zig");
    _ = @import("backends/zlstack/runtime.zig");
    _ = @import("backends/zlstack/shm.zig");
    _ = @import("backends/zlstack/udp.zig");
    _ = @import("backends/zlstack/dns_client.zig");
    _ = @import("backends/zlstack/dns_udp_loopback_test.zig");
    _ = @import("backends/zlstack/abi_layout_test.zig");
    // IPC status → Zig error 映射：未知码（daemon 比本端新）必须降级为
    // IpcUnknownStatus 而非 trap/UB，见 ipc_client_conn.zig 的 mapIpcError。
    _ = @import("backends/zlstack/ipc_client_conn.zig");
    // 已停用的 direct in-process 后端（默认不在编译图）：仅取它的 classify* 纯函数
    // 回归用例，不引用任何 zl_* C 符号，因此不改变默认构建图。
    _ = @import("backends/zlstack/direct_socket.zig");
}
