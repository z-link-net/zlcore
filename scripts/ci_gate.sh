#!/usr/bin/env bash
set -euo pipefail

# scripts/ci_gate.sh — zlcore 专属本地门禁验证脚本 (fail-closed)
# 职责：
#   1. 运行全量单元与集成测试（POSIX 与 zlstack 双后端）
#   2. 验证 ReleaseFast 构建完整性
#   3. 静态依赖边界审计（禁止 @import("zlink")，保持架构解耦）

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

# 1. 静态依赖边界审计
log_info "Step 1/4: 正在进行静态依赖边界审计 (严禁跨层 @import(\"zlink\"))..."
zlink_violations=$(grep -rnF '@import("zlink")' src/ 2>/dev/null || true)
if [[ -n "${zlink_violations}" ]]; then
    log_fail "检测到违规跨层依赖 @import(\"zlink\"):"
    echo "${zlink_violations}" >&2
    exit 1
fi
log_pass "静态架构边界整洁，无越界依赖"

# 2. 默认 POSIX 后端全量测试 (含 TLS, QUIC, Utils, Traits, POSIX socket)
log_info "Step 2/4: 运行 POSIX 后端全量测试 (zig build test)..."
zig build test --summary all
log_pass "POSIX 后端测试 100% 通过"

# 3. zlstack 后端全量测试 (UDS + SHM + SPSC 数据面)
log_info "Step 3/4: 运行 zlstack 用户态后端测试 (zig build test -Dbackend=zlstack)..."
zig build test -Dbackend=zlstack --summary all
log_pass "zlstack 后端测试 100% 通过"

# 4. ReleaseFast 生产编译验证
log_info "Step 4/4: 验证 ReleaseFast 生产优化构建..."
zig build -Doptimize=ReleaseFast --summary all
log_pass "ReleaseFast 生产构建成功"

printf "\n${GREEN}======================================================${NC}\n"
printf "${GREEN}  ✓ zlcore 本地门禁全量通过 (Fail-Closed Gate Passed)  ${NC}\n"
printf "${GREEN}======================================================${NC}\n"
