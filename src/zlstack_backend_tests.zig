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
    // P1-3 盲区覆盖：连接表/缓存、runtime 状态机、SHM Magazine、UDP socket 生命周期。
    _ = @import("backends/zlstack/conn.zig");
    _ = @import("backends/zlstack/runtime.zig");
    _ = @import("backends/zlstack/shm.zig");
    _ = @import("backends/zlstack/udp.zig");
    _ = @import("backends/zlstack/abi_layout_test.zig");
}
