#!/usr/bin/env bash

set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

source "$ROOT_DIR/config/settings.conf"
source "$ROOT_DIR/modules/logger.sh"
source "$ROOT_DIR/modules/core.sh"

PASS=0
FAIL=0

test_result() {

    local name="$1"
    local result="$2"

    if [[ "$result" == "0" ]]; then
        echo "[PASS] $name"
        ((PASS+=1))
    else
        echo "[FAIL] $name"
        ((FAIL+=1))
    fi

}

echo "========== NETHUNT CORE TESTS =========="

nh_validate_target "192.168.1.10"
test_result "Valid IPv4" "$?"

nh_validate_target "192.168.1.0/24"
test_result "Valid CIDR" "$?"

nh_validate_target "scanme.nmap.org"
test_result "Valid hostname" "$?"

if nh_validate_target "999.999.999.999"; then
    test_result "Reject invalid IPv4" 1
else
    test_result "Reject invalid IPv4" 0
fi

if nh_validate_target "192.168.1.10;id"; then
    test_result "Reject shell injection characters" 1
else
    test_result "Reject shell injection characters" 0
fi

if nh_validate_target ""; then
    test_result "Reject empty target" 1
else
    test_result "Reject empty target" 0
fi

TEMP_DIR="$(mktemp -d)"

if nh_log_init "$TEMP_DIR" "test_session"; then
    test_result "Logger initialization" 0
else
    test_result "Logger initialization" 1
fi

if [[ -f "$TEMP_DIR/test_session.log" ]]; then
    test_result "Log file creation" 0
else
    test_result "Log file creation" 1
fi

rm -rf "$TEMP_DIR"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]

