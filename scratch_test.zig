const std = @import("std");

test "check mutex" {
    var m = std.Thread.Mutex{};
    m.lock();
    m.unlock();
}
