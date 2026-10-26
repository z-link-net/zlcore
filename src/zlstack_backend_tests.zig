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
}
