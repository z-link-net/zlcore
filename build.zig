const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const backend = b.option([]const u8, "backend", "Backend to use for zlstack") orelse "tap";
    const batch_size = b.option(u32, "batch_size", "Batch size for packet processing") orelse 1024;
    const max_workers = b.option(u32, "max_workers", "Maximum number of worker threads") orelse 256;

    const zlstack_dep = b.dependency("zlstack", .{
        .target = target,
        .optimize = optimize,
        .backend = backend,
    });

    const options = b.addOptions();
    options.addOption(u32, "batch_size", batch_size);
    options.addOption(u32, "max_workers", max_workers);
    options.addOption([]const u8, "backend", backend);

    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    });
    lib_mod.addImport("zlstack", zlstack_dep.module("zlstack"));
    lib_mod.addOptions("build_options", options);

    // 显式导出模块，供其他项目（如 zlquic）通过 b.dependency("zlcore", ...).module("zlcore") 使用
    _ = b.addModule("zlcore", .{
        .root_source_file = b.path("src/lib.zig"),
        .imports = &.{
            .{ .name = "zlstack", .module = zlstack_dep.module("zlstack") },
            .{ .name = "build_options", .module = options.createModule() },
        },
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
