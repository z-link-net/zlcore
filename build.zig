const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

    // 显式导出模块，供其他项目（如 zlquic）通过 b.dependency("zlcore", ...).module("zlcore") 使用
    _ = b.addModule("zlcore", .{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });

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
