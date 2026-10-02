const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const backend = b.option(enum { posix, zlstack }, "backend", "Network backend type") orelse .posix;
    var test_filters: []const []const u8 = &.{};
    if (b.args) |args| {
        var index: usize = 0;
        while (index + 1 < args.len) : (index += 1) {
            if (std.mem.eql(u8, args[index], "--test-filter")) {
                test_filters = args[index + 1 .. index + 2];
                break;
            }
        }
    }

    const options = b.addOptions();
    options.addOption(bool, "enable_zlstack", backend == .zlstack);

    // 引用 zlquic（依赖方向反转：zlcore 引用 zlquic）
    // zlquic 只实现 QUIC 协议逻辑，加密和传输由 zlcore 注入
    const zlquic_dep = b.dependency("zlquic", .{
        .target = target,
        .optimize = optimize,
        .engine = "hybrid",
    });

    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    lib_mod.addOptions("build_options", options);
    lib_mod.addImport("zlquic", zlquic_dep.module("zlquic"));

    // 显式导出模块，供其他项目（如 zlwebserver）通过 b.dependency("zlcore", ...).module("zlcore") 使用
    const zlcore_mod = b.addModule("zlcore", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    zlcore_mod.addOptions("build_options", options);
    zlcore_mod.addImport("zlquic", zlquic_dep.module("zlquic"));

    // v1 ABI 共享类型层（统一 handle 编码、事件类型、错误码、配置）
    const zabi_dep = b.dependency("zlstack_abi", .{
        .target = target,
        .optimize = optimize,
    });
    lib_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
    zlcore_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));

    // 后端选择：zlstack 后端通过 extern 函数声明，链接时由 zlstack 提供实现
    // 编译时不依赖 zlstack 模块（保持解耦）
    if (backend == .zlstack) {
        // zlstack 后端实现位于 backends/zlstack/socket.zig
        // 通过 extern 函数声明调用 zlstack 运行时
        // 注意：zlstack 必须预先编译并链接
        const zlstack_backend_mod = b.createModule(.{
            .root_source_file = b.path("src/backends/zlstack/socket.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        zlstack_backend_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
        lib_mod.addImport("backends_zlstack", zlstack_backend_mod);
    }

    const lib = b.addLibrary(.{
        .name = "zlcore",
        .root_module = lib_mod,
    });
    b.installArtifact(lib);

    const main_tests = b.addTest(.{
        .root_module = lib_mod,
        .filters = test_filters,
    });

    const run_main_tests = b.addRunArtifact(main_tests);
    const test_step = b.step("test", "Run library tests");
    test_step.dependOn(&run_main_tests.step);

    if (backend == .zlstack) {
        const backend_test_lib_mod = b.createModule(.{
            .root_source_file = b.path("src/lib.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        backend_test_lib_mod.addOptions("build_options", options);
        backend_test_lib_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
        const backend_test_mod = b.createModule(.{
            .root_source_file = b.path("src/backends/zlstack/socket_test.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        backend_test_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
        backend_test_mod.addImport("zlcore_backend_test", backend_test_lib_mod);
        const backend_tests = b.addTest(.{ .root_module = backend_test_mod });
        backend_tests.filters = test_filters;
        const run_backend_tests = b.addRunArtifact(backend_tests);
        test_step.dependOn(&run_backend_tests.step);
    }
}
