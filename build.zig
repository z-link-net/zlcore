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

    // 已废弃面（direct in-process 适配层 + kernel 虚表实验实现）默认不编入编译图。
    // 需要兼容历史用法时显式 -Denable_deprecated_direct=true 打开。
    const enable_deprecated_direct = b.option(
        bool,
        "enable_deprecated_direct",
        "Compile deprecated direct in-process adapter and kernel vtable experiments",
    ) orelse false;

    // TLS 简化握手/无 AAD 记录测试桩的显式开关：与构建优化模式（Debug/Release*）完全解耦。
    // 默认 false（fail-closed）：任何模式的发布产物都编入桩路径，除非显式打开。
    // 仅供单元测试使用，生产环境严禁开启；zig build test 内部自行置 true 以保留覆盖率。
    const enable_tls_test_stub = b.option(
        bool,
        "enable_tls_test_stub",
        "Compile simplified TLS handshake / no-AAD record test stubs (unit tests only; NEVER enable in production)",
    ) orelse false;

    const options = b.addOptions();
    options.addOption(bool, "enable_zlstack", backend == .zlstack);
    options.addOption(bool, "enable_deprecated_direct", enable_deprecated_direct);
    options.addOption(bool, "enable_tls_test_stub", enable_tls_test_stub);

    // 引用 zlquic（依赖方向反转：zlcore 引用 zlquic）
    // zlquic 只实现 QUIC 协议逻辑，加密和传输由 zlcore 注入
    // 引擎默认 native（自研纯 Zig）；下游（如 zlwebserver -Dengine=hybrid）必须传入
    // 相同取值，避免同一编译图内 zlquic 出现两个不同根模块。
    const engine_type = b.option([]const u8, "engine", "zlquic engine implementation (native or hybrid), default native") orelse "native";
    const native_tracked_packets = b.option(usize, "native-tracked-packets", "Native QUIC per-packet-space tracking capacity") orelse 64;
    const zlquic_dep = b.dependency("zlquic", .{
        .target = target,
        .optimize = optimize,
        .engine = engine_type,
        .@"native-tracked-packets" = native_tracked_packets,
    });

    const lib_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    // P3-20: lib_mod 和 zlcore_mod 共享相同的 root_source_file 和依赖配置。
    // Zig 构建系统要求 lib（静态库）和 module（依赖模块）分别创建，
    // 两者的 addOptions/addImport 调用是必需的——不能复用同一个 *Module。
    // 已消除的重复：历史遗留的 "backends_zlstack" 命名模块已删除（见下方注释）。
    lib_mod.addOptions("build_options", options);
    lib_mod.addImport("zlquic", zlquic_dep.module("zlquic"));

    // 测试专用编译单元：显式开启 TLS 测试桩（不再依赖构建优化模式），
    // 其余配置与 lib_mod 完全同构，保证测试覆盖率不回退。
    const test_options = b.addOptions();
    test_options.addOption(bool, "enable_zlstack", backend == .zlstack);
    test_options.addOption(bool, "enable_deprecated_direct", enable_deprecated_direct);
    test_options.addOption(bool, "enable_tls_test_stub", true);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    test_mod.addOptions("build_options", test_options);
    test_mod.addImport("zlquic", zlquic_dep.module("zlquic"));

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
    test_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));

    // 后端选择：-Dbackend 只驱动 build_options.enable_zlstack，具体实现在
    // protocols/udp.zig 等模块内以相对路径 @import 选择。
    // 历史遗留的 "backends_zlstack" 命名模块从未被任何源码 import，已删除，
    // 避免同一条后端源码在编译图里被重复实例化为两个独立模块。

    const lib = b.addLibrary(.{
        .name = "zlcore",
        .root_module = lib_mod,
    });
    b.installArtifact(lib);

    const main_tests = b.addTest(.{
        .root_module = test_mod,
        .filters = test_filters,
    });

    const run_main_tests = b.addRunArtifact(main_tests);
    const test_step = b.step("test", "Run library tests");

    const style_check = b.addSystemCommand(&.{ "python3", "zlstack-abi/tools/workspace/check_style.py", "--workspace-root", ".", "--project", "zlcore" });
    style_check.setCwd(b.path(".."));
    test_step.dependOn(&style_check.step);
    test_step.dependOn(&run_main_tests.step);

    // These transport contract tests use a local fake provider and SHM fixture;
    // run them for both backends so the default workspace gate discovers them.
    {
        const backend_test_mod = b.createModule(.{
            .root_source_file = b.path("src/zlstack_backend_tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        backend_test_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
        const backend_tests = b.addTest(.{ .root_module = backend_test_mod });
        backend_tests.filters = test_filters;
        const run_backend_tests = b.addRunArtifact(backend_tests);
        test_step.dependOn(&run_backend_tests.step);
    }

    // 双 daemon 端到端探针：需要特权网络环境，默认不参与 zig build test。
    {
        const e2e_mod = b.createModule(.{
            .root_source_file = b.path("src/multi_instance_e2e.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        e2e_mod.addImport("zlstack_abi", zabi_dep.module("zlstack_abi"));
        const e2e_tests = b.addTest(.{ .root_module = e2e_mod });
        const run_e2e = b.addRunArtifact(e2e_tests);
        const e2e_step = b.step("test-multi-instance-e2e", "Run two-daemon multi-instance E2E probe");
        e2e_step.dependOn(&run_e2e.step);

        const e2e_probe = b.addExecutable(.{
            .name = "multi_instance_probe",
            .root_module = e2e_mod,
        });
        b.installArtifact(e2e_probe);
        const install_probe = b.addInstallArtifact(e2e_probe, .{});
        const probe_step = b.step("multi-instance-probe", "Build two-daemon multi-instance E2E probe");
        probe_step.dependOn(&install_probe.step);
    }
}
