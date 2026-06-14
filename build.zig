const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const backend = b.option(enum { posix, zlstack }, "backend", "Network backend type") orelse .posix;

    const options = b.addOptions();
    options.addOption(bool, "enable_zlstack", backend == .zlstack);

    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    lib_mod.addOptions("build_options", options);

    // 显式导出模块，供其他项目（如 zlquic）通过 b.dependency("zlcore", ...).module("zlcore") 使用
    const zlcore_mod = b.addModule("zlcore", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    zlcore_mod.addOptions("build_options", options);

    const zlstack_backend = b.option([]const u8, "zlstack-backend", "Low-level backend for zlstack") orelse "tap";

    // v1 ABI 共享类型层（统一 handle 编码、事件类型、错误码、配置）
    const zabi_dep = b.dependency("zlstack_abi", .{
        .target = target,
        .optimize = optimize,
    });
    lib_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
    zlcore_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));

    if (backend == .zlstack) {
        const zlstack_dep = b.dependency("zlstack", .{
            .target = target,
            .optimize = optimize,
            .backend = zlstack_backend,
        });
        lib_mod.addImport("zlstack", zlstack_dep.module("zlstack"));
        zlcore_mod.addImport("zlstack", zlstack_dep.module("zlstack"));
    }

    const lib = b.addLibrary(.{
        .name = "zlcore",
        .root_module = lib_mod,
    });
    b.installArtifact(lib);

    const main_tests = b.addTest(.{
        .root_module = lib_mod,
    });

    const run_main_tests = b.addRunArtifact(main_tests);
    const test_step = b.step("test", "Run library tests");
    test_step.dependOn(&run_main_tests.step);
}
