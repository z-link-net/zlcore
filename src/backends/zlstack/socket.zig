//! zlstack 后端 socket 公共接口与类型再导出。
const std = @import("std");
const zabi = @import("zlstack_abi");
const stats = @import("stats.zig");
const swallowed = @import("../../utils/swallowed.zig");
const socket_traits = @import("../../traits/socket.zig");

pub const ffi = @import("ffi.zig");
pub const runtime = @import("runtime.zig");
pub const conn = @import("conn.zig");
pub const worker_epoll = @import("worker_epoll.zig");
pub const pending_rx = @import("pending_rx.zig");
pub const event_queue = @import("event_queue.zig");
pub const close_queue = @import("close_queue.zig");
pub const ipc_client = @import("ipc_client.zig");
pub const transfer = @import("transfer.zig");
pub const poll = @import("poll.zig");
pub const udp = @import("udp.zig");
pub const dns_query = @import("dns_query.zig");
pub const shm = @import("shm.zig");
pub const context = @import("context.zig");
pub const ZlstackContext = context.ZlstackContext;
pub const ContextMetrics = context.ContextMetrics;
pub const AggregateMetrics = context.AggregateMetrics;
pub const snapshotContextMetrics = context.snapshotMetrics;
pub const aggregateContextMetrics = context.aggregateMetrics;
pub const posix = @import("../../impl/posix/socket.zig");

// 再导出外部使用的 ABI 类型与统计
pub const Error = zabi.Error;
pub const EventType = zabi.EventType;
pub const StageStats = stats.StageStats;
pub const SocketStageSnapshot = stats.SocketStageSnapshot;
pub const globalStageStats = stats.globalStageStats;
pub const getXdpDebugInfo = stats.getXdpDebugInfo;
pub const getSocketStageSnapshot = stats.getSocketStageSnapshot;

// @deprecated direct in-process 传输已停用：历史实现 accept 恒 WouldBlock、UDP 全 stub，
// 且从未被真实执行路径使用。需要兼容时用 zlcore.impl.direct_socket
// （-Denable_deprecated_direct=true 才会编译）。此处不再导出，避免误用面。

// 共享类型
pub const SHARD_SHIFT = zabi.Handle.SHARD_SHIFT;
pub const ConnState = conn.ConnState;
pub const ZcBuffer = conn.ZcBuffer;
pub const UdpHandle = udp.UdpHandle;
pub const UdpRecv = udp.UdpRecv;

// 运行时生命周期与 UDS 控制面（ipc_client）
pub const initRuntime = ipc_client.initRuntime;
pub const getDnsConfig = ipc_client.getDnsConfig;
pub const getDnsConfigWithContext = ipc_client.getDnsConfigIn;
pub const getWorkersCount = runtime.getWorkersCount;
pub const setWorkersCount = runtime.setWorkersCount;
pub const getQueueCount = runtime.getQueueCount;
pub fn registerWorker(config: socket_traits.WorkerConfig) anyerror!u32 {
    const queue_id = try ipc_client.registerWorker(config);
    if (posix.ensureThreadEpoll()) |posix_epfd| {
        worker_epoll.mountPosixEpoll(config.worker_id, posix_epfd) catch {
            swallowed.note(.epoll_register);
        };
    } else |_| {}
    return queue_id;
}
pub const waitForWorkerCount = ipc_client.waitForWorkerCount;
pub const unregisterWorker = ipc_client.unregisterWorker;
pub const mountPosixEpoll = worker_epoll.mountPosixEpoll;
pub const EPOLL_POSIX_TAG = worker_epoll.EPOLL_POSIX_TAG;
pub const epollFdForWorker = worker_epoll.epollFdForWorker;
pub const listen = ipc_client.listen;
pub const listenOnAllShards = ipc_client.listenOnAllShards;
pub const handoffTakeover = ipc_client.handoffTakeover;
pub const accept = ipc_client.accept;
pub const acceptOn = ipc_client.acceptOn;
pub const acceptBatch = ipc_client.acceptBatch;

/// zlstack 后端对端地址：来自 Accept 响应/控制环（协商 NEG_CAP_PEER_PASSTHROUGH_V2
/// 时由 daemon 填充 IPv4 + generation）。旧 daemon 未协商时返回 null → WAF 按“身份未知”
/// 处理；当前 IPv6 连接仍返回 null（二期扩展）。显式 POSIX 句柄直通 posix.peerAddr。
pub fn peerAddr(conn_id: u64) ?socket_traits.PeerAddr {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return posix.peerAddr(conn_id);
    }
    const c = conn.getConnCached(conn_id) orelse return null;
    return c.peer;
}
pub const hasPendingAccepts = ipc_client.hasPendingAccepts;
pub const peekPendingAcceptListenerId = ipc_client.peekPendingAcceptListenerId;
pub const connect = ipc_client.connect;
pub const connectIp = ipc_client.connectIp;
pub const connectWithContext = ipc_client.connectIn;
pub const connectIpWithContext = ipc_client.connectIpIn;

// 代理与异步出站（Plan v2.2）
pub const connectAsync = posix.connectAsync;
pub const connectWithProto = posix.connectWithProto;
pub const serviceConnects = posix.serviceConnects;
pub const adoptOutgoingConn = posix.adoptOutgoingConn;
pub const rearm = posix.rearm;
pub const ensureThreadEpoll = posix.ensureThreadEpoll;
pub const getThreadEpoll = posix.getThreadEpoll;

// 测试钩子
pub const testPrepareIpcPump = ipc_client.testPrepareIpcPump;
pub const testPumpIpc = ipc_client.testPumpIpc;
pub const testTakeResponse = ipc_client.testTakeResponse;
pub const testQueueShmEvent = event_queue.testQueueShmEvent;
pub const testFinishIpcPump = ipc_client.testFinishIpcPump;
pub const testCacheBoundListener = ipc_client.testCacheBoundListener;

// 数据路径（transfer）
pub fn send(conn_id: u64, buf: []const u8) anyerror!usize {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return posix.send(conn_id, buf);
    }
    return transfer.send(conn_id, buf);
}

/// 单条 send 的最大载荷；批量接口调用方可据此切片，保证每条不超过 SHM buffer。
pub inline fn maxSendPayload() usize {
    return shm.default_context.buffer_size;
}
pub const flushPendingTxNotify = transfer.flushPendingTxNotify;
/// 直接 UMEM 借出零拷贝发送（借出池不可用时回退 send）（历史任务 15）
pub const sendLent = transfer.sendLent;
pub const setZeroCopyTx = transfer.setZeroCopyTx;
pub const isZeroCopyTxEnabled = transfer.isZeroCopyTxEnabled;
/// 显式启用直接 UMEM 借出（请求 daemon 共享 UMEM memfd 并 mmap）（历史任务 15）。
/// sendLent 首次调用时会自动触发；此函数用于应用主动预启用（如 bind 之后）。
pub const enableZeroCopyTx = ipc_client.enableZeroCopyTx;
pub fn recv(conn_id: u64, buf: []u8) anyerror!usize {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return posix.recv(conn_id, buf);
    }
    return transfer.recv(conn_id, buf);
}
pub fn recvZcTcp(conn_id: u64) anyerror!conn.ZcBuffer {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return error.NotSupported;
    }
    return transfer.recvZcTcp(conn_id);
}
pub const releaseZcBuffer = transfer.releaseZcBuffer;
pub fn close(conn_id: u64) anyerror!void {
    if (socket_traits.HandleCodec.isExplicitPosixFd(conn_id)) {
        return posix.close(conn_id);
    }
    return transfer.close(conn_id);
}
pub fn sendBatchMulti(reqs: []const socket_traits.SendRequest) anyerror!usize {
    if (reqs.len == 0) return 0;
    if (socket_traits.HandleCodec.isExplicitPosixFd(reqs[0].conn_id)) {
        var sent: usize = 0;
        for (reqs) |req| {
            if (!socket_traits.HandleCodec.isExplicitPosixFd(req.conn_id)) break;
            _ = posix.send(req.conn_id, req.buf) catch |err| {
                if (sent > 0) return sent;
                return err;
            };
            sent += 1;
        }
        return sent;
    }
    return transfer.sendBatchMulti(reqs);
}
pub const getStateById = conn.getStateById;

// 轮询（poll）
pub const waitOn = poll.waitOn;
pub const waitOnReady = poll.waitOnReady;
pub const driveOnce = poll.driveOnce;
pub const driveAndPublish = poll.driveAndPublish;
pub const driveAndPublishOn = poll.driveAndPublishOn;
pub const reapOn = poll.reapOn;
pub const reapOnBatch = poll.reapOnBatch;

// UDP（udp）
pub const udpOpen = udp.udpOpen;
pub const udpOpenAuto = udp.udpOpenAuto;
pub const udpClose = udp.udpClose;
pub const udpSendTo = udp.udpSendTo;
pub const udpSendTo6 = udp.udpSendTo6;
pub const udpRecv = udp.udpRecv;
pub const udpRecv6 = udp.udpRecv6;
pub const udpHasPending = udp.udpHasPending;
pub const dns_client = @import("dns_client.zig");
pub const recvZc = udp.recvZc;
pub const recvUdpZc = udp.recvUdpZc;
pub const recvUdpBatchZc = udp.recvUdpBatchZc;
pub const sendBatch = udp.udpSendBatch;
pub const sendTransmitBatch = udp.udpSendTransmitBatch;
pub const allocTxBuffer = udp.udpAllocTxBuffer;
pub const releaseTxBuffer = udp.udpReleaseTxBuffer;
pub const udpAllocTxBuffer = udp.udpAllocTxBuffer;
pub const udpReleaseTxBuffer = udp.udpReleaseTxBuffer;
pub const setThreadWorkerId = shm.setThreadWorkerId;
pub const setThreadWorkerInfo = shm.setThreadWorkerInfo;
pub const udpWorkerSubRingHasPending = shm.udpWorkerSubRingHasPending;
pub const getUdpSubRing = shm.getUdpSubRing;
pub const configureShmMagazine = shm.configureMagazine;

// 路由 / 所有权（conn）
pub const setConnWorker = conn.setConnWorker;
pub const getConnWorker = conn.getConnWorker;
pub const eventQueueProjection = conn.eventQueueProjection;
pub const wakeWorker = event_queue.wakeWorker;

pub fn pushIncomingEvent(worker_id: usize, event: socket_traits.SocketEvent) void {
    event_queue.enqueueLocalEvent(@intCast(worker_id), event) catch {
        // 入队失败（OOM）意味着该 worker 收不到这条事件，必须留痕。
        swallowed.note(.event_enqueue);
    };
}

comptime {
    if (!socket_traits.isSocketApi(@This())) {
        @compileError("backends/zlstack/socket.zig violates isSocketApi contract");
    }
}

// ============================================================================
// 显式 ZlstackContext 入口（同进程多实例）
// ============================================================================
pub const initRuntimeWithContext = ipc_client.initRuntimeWithContext;
pub const listenWithContext = ipc_client.listenIn;
pub const listenOnAllShardsWithContext = ipc_client.listenOnAllShardsIn;
pub const acceptWithContext = ipc_client.acceptIn;
pub const acceptOnWithContext = ipc_client.acceptOnIn;
pub const acceptBatchWithContext = ipc_client.acceptBatchIn;
pub const acceptBatchLocalWithContext = ipc_client.acceptBatchLocalIn;
pub const waitOnWithContext = poll.waitOnIn;
pub const waitOnReadyWithContext = poll.waitOnReadyIn;
pub const reapOnWithContext = poll.reapOnIn;
pub const reapOnBatchWithContext = poll.reapOnBatchIn;
pub const destroyWithContext = ipc_client.destroyQuiescedRuntimeWithContext;

pub fn sendWithContext(zlctx: *ZlstackContext, conn_id: u64, buf: []const u8) !usize {
    return transfer.sendIn(zlctx.shm_ctx, zlctx.conn_ctx, conn_id, buf);
}

pub fn sendLentWithContext(zlctx: *ZlstackContext, conn_id: u64, buf: []const u8) !usize {
    return transfer.sendLentIn(zlctx.shm_ctx, zlctx.conn_ctx, conn_id, buf);
}

pub fn recvWithContext(zlctx: *ZlstackContext, conn_id: u64, buf: []u8) !usize {
    return transfer.recvIn(zlctx, conn_id, buf);
}

pub fn recvZcTcpWithContext(zlctx: *ZlstackContext, conn_id: u64) !conn.ZcBuffer {
    return transfer.recvZcTcpIn(zlctx, conn_id);
}

pub fn sendBatchMultiWithContext(zlctx: *ZlstackContext, reqs: []const transfer.SendRequest) anyerror!usize {
    return transfer.sendBatchMultiIn(zlctx.shm_ctx, zlctx.conn_ctx, reqs);
}
