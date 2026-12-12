//! POSIX UDP GSO（UDP_SEGMENT）批量发送辅助。
// 仅对「同一目标地址、等长」的连续报文启用；其他情况返回 null，
// 由调用方回退到原有 sendmmsg 路径。
const std = @import("std");
const linux = std.os.linux;

const UDP_SEGMENT: i32 = 103;
const IPPROTO_UDP: i32 = 17;
const MAX_GSO_DGRAMS = 64;

const Address = extern union {
    v4: std.posix.sockaddr.in,
    v6: std.posix.sockaddr.in6,
};

const GsoCmsg = extern struct {
    hdr: linux.cmsghdr,
    seg: u16,
    pad: [6]u8 = [_]u8{0} ** 6,
};

var gso_disabled: bool = false;

fn sameDst(a: anytype, b: anytype) bool {
    if (a.family != b.family or a.port != b.port) return false;
    if (a.family == .ipv4) return a.ip == b.ip;
    if (@hasField(@TypeOf(a), "ip6") and @hasField(@TypeOf(b), "ip6")) {
        return std.mem.eql(u8, &a.ip6, &b.ip6);
    }
    return false;
}

fn fillAddr(address: *Address, dst: anytype) ?std.posix.socklen_t {
    if (dst.family == .ipv4) {
        address.* = .{ .v4 = .{
            .family = std.posix.AF.INET,
            .port = std.mem.nativeToBig(u16, dst.port),
            .addr = std.mem.nativeToBig(u32, dst.ip),
            .zero = @splat(0),
        } };
        return @sizeOf(std.posix.sockaddr.in);
    }
    if (!@hasField(@TypeOf(dst), "ip6") or dst.family != .ipv6) return null;
    address.* = .{ .v6 = .{
        .family = std.posix.AF.INET6,
        .port = std.mem.nativeToBig(u16, dst.port),
        .flowinfo = 0,
        .addr = dst.ip6,
        .scope_id = 0,
    } };
    return @sizeOf(std.posix.sockaddr.in6);
}

/// 尝试用 UDP_SEGMENT 一次发送等长同目的地报文。
/// 成功返回数据报条数；不适用或内核不支持时返回 null。
pub fn trySend(fd: i32, dgrams: anytype) ?usize {
    if (gso_disabled or dgrams.len < 2) return null;
    const seg_len = dgrams[0].len;
    if (seg_len == 0 or seg_len > 65535 or seg_len > dgrams[0].data.len) return null;
    const dst0 = dgrams[0].dst_addr;
    // 只合批「前导连续且同目标、等长」的报文；后续不同报文留给
    // 调用方下一轮 poll/回退路径。返回前缀条数，符合 sendTransmitBatch
    // 的“成功前缀”契约。
    var n: usize = 1;
    while (n < dgrams.len and n < MAX_GSO_DGRAMS) : (n += 1) {
        const d = dgrams[n];
        if (d.len != seg_len or d.len > d.data.len or !sameDst(dst0, d.dst_addr)) break;
    }
    // UDP GSO 总载荷保守限制在 64KB 内，超出则减小前缀。
    const max_segs = @max(@as(usize, 2), @as(usize, 65535) / seg_len);
    if (n > max_segs) n = max_segs;
    if (n < 2) return null;
    var address: Address = undefined;
    const namelen = fillAddr(&address, dst0) orelse return null;

    var iovs: [MAX_GSO_DGRAMS]std.posix.iovec = undefined;
    for (dgrams[0..n], 0..) |d, i| {
        iovs[i] = .{ .base = @constCast(d.data.ptr), .len = d.len };
    }
    var cmsg: GsoCmsg = .{
        .hdr = .{
            .len = @sizeOf(linux.cmsghdr) + @sizeOf(u16),
            .level = IPPROTO_UDP,
            .type = UDP_SEGMENT,
        },
        .seg = @intCast(seg_len),
    };
    var msg = linux.mmsghdr{
        .hdr = .{
            .name = @ptrCast(&address),
            .namelen = namelen,
            .iov = @ptrCast(&iovs),
            .iovlen = n,
            .control = @ptrCast(&cmsg),
            .controllen = @sizeOf(GsoCmsg),
            .flags = 0,
        },
        .len = 0,
    };
    const rc = linux.sendmmsg(fd, @ptrCast(&msg), 1, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL);
    const err = linux.errno(rc);
    if (err != .SUCCESS) {
        if (err == .INVAL or err == .OPNOTSUPP or err == .NOPROTOOPT or err == .AFNOSUPPORT) gso_disabled = true;
        return null;
    }
    if (msg.len == 0) return null;
    const sent = @as(usize, msg.len) / seg_len;
    return if (sent == 0) null else sent;
}
