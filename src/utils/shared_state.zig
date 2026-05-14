const std = @import("std");

pub const GlobalState = struct {
    active_conns: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    // Add other fields as needed from zlwebserver/src/core/shared_state.zig if generic
};

pub var global_state: GlobalState = .{};
