/// timer_wheel.zig - 分层时间轮定时器（Hierarchical Timing Wheel）
/// 沉降至 zlcore.utils，供全栈协议与应用服务提供 O(1) 超时增删与到期触发。
const std = @import("std");

/// 时间轮每层的位数（256 个槽位）
const WHEEL_BITS = 8;
/// 每层槽位数
const WHEEL_SIZE = 1 << WHEEL_BITS;
/// 槽位掩码
const WHEEL_MASK = WHEEL_SIZE - 1;

/// 定时器节点
pub const TimerNode = struct {
    /// 绝对到期时间（逻辑 tick）
    expires: u64,
    /// 定时器到期回调函数
    action: *const fn (*anyopaque) void,
    /// 回调上下文
    ctx: *anyopaque,
    /// 单向链表 next 指针
    next: ?*TimerNode = null,
    /// 双向链表 prev 指针（指向上一节点的 next 字段地址）
    prev: ?*?*TimerNode = null,

    pub inline fn isRegistered(self: *const TimerNode) bool {
        return self.prev != null;
    }
};

/// 4 层时间轮
pub const TimerWheel = struct {
    /// 当前 tick
    current_tick: u64,
    /// 4 层定时器槽位，每层 256 个链表头
    wheels: [4][WHEEL_SIZE]?*TimerNode,

    /// 初始化时间轮
    pub fn init(start_tick: u64) TimerWheel {
        return .{
            .current_tick = start_tick,
            .wheels = [_][WHEEL_SIZE]?*TimerNode{[_]?*TimerNode{null} ** WHEEL_SIZE} ** 4,
        };
    }

    /// 插入定时器
    pub fn add(self: *TimerWheel, node: *TimerNode) void {
        self.remove(node);
        const expires = node.expires;
        if (expires <= self.current_tick) {
            // 已过期：挂入下一个槽位
            self.insertNode(node, 0, (self.current_tick + 1) & WHEEL_MASK);
            return;
        }

        const diff = expires - self.current_tick;
        if (diff < WHEEL_SIZE) {
            self.insertNode(node, 0, expires & WHEEL_MASK);
        } else if (diff < (1 << (WHEEL_BITS * 2))) {
            self.insertNode(node, 1, (expires >> WHEEL_BITS) & WHEEL_MASK);
        } else if (diff < (1 << (WHEEL_BITS * 3))) {
            self.insertNode(node, 2, (expires >> (WHEEL_BITS * 2)) & WHEEL_MASK);
        } else {
            self.insertNode(node, 3, (expires >> (WHEEL_BITS * 3)) & WHEEL_MASK);
        }
    }

    /// 将定时器节点插入到指定层级和槽位的链表头部
    fn insertNode(self: *TimerWheel, node: *TimerNode, level: usize, index: u64) void {
        node.next = self.wheels[level][index];
        if (node.next) |next| {
            next.prev = &node.next;
        }
        self.wheels[level][index] = node;
        node.prev = &self.wheels[level][index];
    }

    /// 从时间轮中移除定时器节点
    pub fn remove(self: *TimerWheel, node: *TimerNode) void {
        _ = self;
        if (node.prev) |prev| {
            prev.* = node.next;
            if (node.next) |next| {
                next.prev = prev;
            }
            node.next = null;
            node.prev = null;
        }
    }

    /// 推进时间并触发到期定时器
    pub fn advance(self: *TimerWheel, now_tick: u64) void {
        while (self.current_tick <= now_tick) {
            const tick = self.current_tick;
            const index0 = tick & WHEEL_MASK;

            var node = self.wheels[0][index0];
            self.wheels[0][index0] = null;
            while (node) |n| {
                const next = n.next;
                n.next = null;
                n.prev = null;
                n.action(n.ctx);
                node = next;
            }

            if (index0 == WHEEL_MASK) {
                const shift: u6 = @intCast(1 * WHEEL_BITS);
                self.cascade(1, (tick >> shift) & WHEEL_MASK);
            }
            self.current_tick += 1;
        }
    }

    /// 级联降级：将上层槽位的定时器按剩余时间降级到下一层
    fn cascade(self: *TimerWheel, level: usize, index: u64) void {
        var node = self.wheels[level][index];
        self.wheels[level][index] = null;
        var curr = node;
        while (curr) |n| {
            n.prev = null;
            curr = n.next;
        }
        while (node) |n| {
            const next = n.next;
            n.next = null;
            if (level > 0) {
                const shift: u6 = @intCast((level - 1) * WHEEL_BITS);
                const slot = (n.expires >> shift) & WHEEL_MASK;
                self.insertNode(n, level - 1, slot);
            } else {
                n.action(n.ctx);
            }
            node = next;
        }

        if (index == WHEEL_MASK and level < 3) {
            const shift: u6 = @intCast((level + 1) * WHEEL_BITS);
            self.cascade(level + 1, (self.current_tick >> shift) & WHEEL_MASK);
        }
    }
};

test "timer_wheel: zlcore timer wheel basic" {
    var wheel = TimerWheel.init(0);
    var count: usize = 0;

    var node = TimerNode{
        .expires = 5,
        .action = struct {
            fn cb(ctx: *anyopaque) void {
                const p: *usize = @ptrCast(@alignCast(ctx));
                p.* += 1;
            }
        }.cb,
        .ctx = &count,
    };

    wheel.add(&node);
    try std.testing.expect(node.isRegistered());

    wheel.advance(4);
    try std.testing.expectEqual(@as(usize, 0), count);

    wheel.advance(5);
    try std.testing.expectEqual(@as(usize, 1), count);
    try std.testing.expect(!node.isRegistered());
}

test "timer_wheel: zlcore timer wheel remove before fire" {
    var wheel = TimerWheel.init(100);
    var count: usize = 0;

    var node = TimerNode{
        .expires = 120,
        .action = struct {
            fn cb(ctx: *anyopaque) void {
                const p: *usize = @ptrCast(@alignCast(ctx));
                p.* += 1;
            }
        }.cb,
        .ctx = &count,
    };

    wheel.add(&node);
    wheel.remove(&node);
    try std.testing.expect(!node.isRegistered());

    wheel.advance(130);
    try std.testing.expectEqual(@as(usize, 0), count);
}
