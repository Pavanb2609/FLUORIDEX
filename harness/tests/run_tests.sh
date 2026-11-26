#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
HARNESS_DIR="$(dirname "$SCRIPT_DIR")"
cd "$HARNESS_DIR"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}╔══════════════════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║  FLUORIDEX — C/C++ Vulnerability Reproduction Harness ║${NC}"
echo -e "${CYAN}║  Test Runner                                          ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════════════════╝${NC}"
echo ""

# --- Build ---
echo -e "${YELLOW}[1/4] Building normal (safe) binaries...${NC}"
if make all 2>&1; then
    echo -e "${GREEN}  Build succeeded.${NC}"
else
    echo -e "${RED}  Build FAILED. Aborting.${NC}"
    exit 1
fi
echo ""

echo -e "${YELLOW}[2/4] Building ASan binaries...${NC}"
if make asan 2>&1; then
    echo -e "${GREEN}  ASan build succeeded.${NC}"
else
    echo -e "${RED}  ASan build FAILED. Continuing with safe tests only.${NC}"
    SKIP_ASAN=1
fi
echo ""

# --- Run safe tests ---
echo -e "${YELLOW}[3/4] Running safe-mode tests...${NC}"
SAFE_PASS=0
SAFE_FAIL=0

for test_bin in build/test_cve_2023_40129 build/test_cve_2023_35673 build/test_regression; do
    if [ ! -f "$test_bin" ]; then
        echo -e "${RED}  Missing: $test_bin${NC}"
        SAFE_FAIL=$((SAFE_FAIL + 1))
        continue
    fi
    echo -e "\n${CYAN}>> $test_bin${NC}"
    if "$test_bin"; then
        SAFE_PASS=$((SAFE_PASS + 1))
    else
        SAFE_FAIL=$((SAFE_FAIL + 1))
    fi
done

echo ""
echo -e "${CYAN}Safe-mode results: ${GREEN}${SAFE_PASS} passed${NC}, ${RED}${SAFE_FAIL} failed${NC}"

# --- Run ASan tests ---
if [ "${SKIP_ASAN:-0}" = "1" ]; then
    echo -e "\n${YELLOW}[4/4] Skipping ASan tests (build failed).${NC}"
else
    echo -e "\n${YELLOW}[4/4] Running ASan tests...${NC}"
    echo -e "${YELLOW}  (ASan may report heap-buffer-overflow for vulnerable code — that's expected.)${NC}"

    for test_bin in build/test_cve_2023_40129_asan build/test_cve_2023_35673_asan build/test_regression_asan; do
        if [ ! -f "$test_bin" ]; then
            echo -e "${RED}  Missing: $test_bin${NC}"
            continue
        fi
        echo -e "\n${CYAN}>> $test_bin${NC}"
        "$test_bin" || echo -e "${YELLOW}  (exited non-zero — expected for ASan-detected overflow)${NC}"
    done
fi

# --- Summary ---
echo ""
echo -e "${CYAN}╔══════════════════════════════════════════════════════╗${NC}"
if [ "$SAFE_FAIL" -eq 0 ]; then
    echo -e "${CYAN}║${NC}  ${GREEN}All safe-mode test suites passed.${NC}                     ${CYAN}║${NC}"
else
    echo -e "${CYAN}║${NC}  ${RED}${SAFE_FAIL} safe-mode test suite(s) had failures.${NC}            ${CYAN}║${NC}"
fi
echo -e "${CYAN}╚══════════════════════════════════════════════════════╝${NC}"

exit "$SAFE_FAIL"
