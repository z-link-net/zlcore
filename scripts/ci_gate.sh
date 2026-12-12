#!/usr/bin/env bash
set -euo pipefail

# scripts/ci_gate.sh — zlcore 专属本地门禁验证脚本 (fail-closed)
# 职责：
#   1. 代码格式检查（zig fmt --check，fail-closed）
#   2. 静态依赖边界审计（禁止 @import("zlink")，保持架构解耦）
#   3. 运行全量单元与集成测试（POSIX 与 zlstack 双后端）
#   4. 验证 ReleaseFast 构建完整性

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${ROOT_DIR}"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log_info() {
    printf "${BLUE}[zlcore-gate]${NC} %s\n" "$1"
}

log_pass() {
    printf "${GREEN}[zlcore-gate:PASS]${NC} %s\n" "$1"
}

log_fail() {
    printf "${RED}[zlcore-gate:FAIL]${NC} %s\n" "$1" >&2
}

# 1. 代码格式检查（全仓已 zig fmt 收口；新增/改动文件必须保持格式合规）
log_info "Step 1/5: 检查代码格式 (zig fmt --check src build.zig)..."
if ! fmt_out=$(zig fmt --check src build.zig 2>&1); then
    log_fail "以下文件格式不合规，请先执行 zig fmt src build.zig:"
    echo "${fmt_out}" >&2
    exit 1
fi
log_pass "代码格式检查通过"

# 2. 静态依赖边界审计
log_info "Step 2/5: 正在进行静态依赖边界审计 (严禁跨层 @import(\"zlink\"))..."
# 忽略说明性注释行（如「禁止 @import("zlink")」边界文档），只裁决真实 import。
zlink_violations=$(grep -rnF '@import("zlink")' src/ 2>/dev/null | grep -vE ':[0-9]+:[[:space:]]*(//|/\*)' || true)
if [[ -n "${zlink_violations}" ]]; then
    log_fail "检测到违规跨层依赖 @import(\"zlink\"):"
    echo "${zlink_violations}" >&2
    exit 1
fi
log_pass "静态架构边界整洁，无越界依赖"

# 3. 默认 POSIX 后端全量测试 (含 TLS, QUIC, Utils, Traits, POSIX socket)
log_info "Step 3/5: 运行 POSIX 后端全量测试 (zig build test)..."
zig build test --summary all
log_pass "POSIX 后端测试 100% 通过"

# 4. zlstack 后端全量测试 (UDS + SHM + SPSC 数据面)
log_info "Step 4/5: 运行 zlstack 用户态后端测试 (zig build test -Dbackend=zlstack)..."
zig build test -Dbackend=zlstack --summary all
log_pass "zlstack 后端测试 100% 通过"

# 5. ReleaseFast 生产编译验证
log_info "Step 5/5: 验证 ReleaseFast 生产优化构建..."
zig build -Doptimize=ReleaseFast --summary all
log_pass "ReleaseFast 生产构建成功"

printf "\n${GREEN}======================================================${NC}\n"
printf "${GREEN}  ✓ zlcore 本地门禁全量通过 (Fail-Closed Gate Passed)  ${NC}\n"
printf "${GREEN}======================================================${NC}\n"
