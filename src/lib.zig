pub const traits = struct {
    pub const runtime = @import("traits/runtime.zig");
    pub const event_loop = @import("traits/event_loop.zig");
    pub const worker = @import("traits/worker.zig");
    pub const buffer_pool = @import("traits/buffer_pool.zig");
    pub const task_pool = @import("traits/task_pool.zig");
    pub const config = @import("traits/config.zig");
    pub const logger = @import("traits/logger.zig");
    pub const resource_limit = @import("traits/resource_limit.zig");
    pub const crypto = @import("traits/crypto.zig");
    pub const tls = @import("traits/tls.zig");
    pub const metrics = @import("traits/metrics.zig");
    pub const socket = @import("traits/socket.zig");
};

pub const impl = struct {
    pub const default_runtime = @import("impl/default_runtime.zig");
    pub const default_event_loop = @import("impl/default_event_loop.zig");
    pub const default_worker = @import("impl/default_worker.zig");
    pub const default_buffer_pool = @import("impl/default_buffer_pool.zig");
    pub const default_config = @import("impl/default_config.zig");
    pub const default_logger = @import("impl/default_logger.zig");
    pub const default_resource_limit = @import("impl/default_resource_limit.zig");
    pub const default_task_pool = @import("impl/default_task_pool.zig");
    pub const default_metrics = @import("impl/default_metrics.zig");
    pub const default_crypto = @import("impl/default_crypto.zig");
    pub const kernel_event_loop = @import("impl/kernel_event_loop.zig");
    pub const kernel_buffer_pool = @import("impl/kernel_buffer_pool.zig");
    pub const posix_socket = @import("impl/posix_socket.zig");
};

pub const utils = struct {
    pub const cpu_affinity = @import("utils/cpu_affinity.zig");
    pub const shared_state = @import("utils/shared_state.zig");
    pub const cache_align = @import("utils/cache_align.zig");
    pub const ring_buffer = @import("utils/ring_buffer.zig");
    pub const conn_pool = @import("utils/conn_pool.zig");
    pub const session_pool = @import("utils/session_pool.zig");
    pub const file_cache = @import("utils/file_cache.zig");
    pub const logger_thread = @import("utils/logger_thread.zig");
    pub const mutex = @import("utils/mutex.zig");
};

