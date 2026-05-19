const std = @import("std");

/// QUIC 流 (Stream)
pub fn QuicStream(comptime T: type) type {
    return struct {
        id: u64,
        ctx: *T,
        is_bidirectional: bool = true,
    };
}

/// 增强后的 QUIC 会话对象
pub fn QuicSession(comptime T: type) type {
    const Stream = QuicStream(T);
    return struct {
        cid: [16]u8,
        last_active: i128,
        
        streams: [128]?Stream = [_]?Stream{null} ** 128,
        active_stream_count: u32 = 0,
    };
}

/// QUIC 会话池
pub fn QuicSessionPool(comptime T: type) type {
    const Session = QuicSession(T);
    return struct {
        const Self = @This();

        sessions: []Session,
        free_stack: []usize,
        free_top: usize,
        
        pub fn init(allocator: std.mem.Allocator, capacity: usize) !Self {
            const sessions = try allocator.alloc(Session, capacity);
            for (sessions) |*s| s.* = .{ .cid = [_]u8{0} ** 16, .last_active = 0 };
            
            const free_stack = try allocator.alloc(usize, capacity);
            for (0..capacity) |i| free_stack[i] = capacity - 1 - i;
            
            return Self{
                .sessions = sessions,
                .free_stack = free_stack,
                .free_top = capacity,
            };
        }

        pub fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.sessions);
            allocator.free(self.free_stack);
            self.sessions = &.{};
            self.free_stack = &.{};
            self.free_top = 0;
        }

        pub fn acquire(self: *Self) ?*Session {
            if (self.free_top == 0) return null;
            self.free_top -= 1;
            return &self.sessions[self.free_stack[self.free_top]];
        }

        pub fn release(self: *Self, session: *Session) void {
            const addr = @intFromPtr(session);
            const base = @intFromPtr(self.sessions.ptr);
            if (addr < base) return;
            const bytes_offset = addr - base;
            if (bytes_offset >= self.sessions.len * @sizeOf(Session)) return;
            if (bytes_offset % @sizeOf(Session) != 0) return;
            
            const idx = bytes_offset / @sizeOf(Session);
            if (self.free_top >= self.free_stack.len) return;
            
            self.free_stack[self.free_top] = idx;
            self.free_top += 1;
        }
    };
}
