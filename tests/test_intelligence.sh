#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

ENGINE="${ROOT}/intelligence/engine.py"

PASS=0
FAIL=0

check() {

    local name="$1"

    shift

    if "$@" >/dev/null 2>&1; then

        echo "[PASS] $name"

        ((PASS+=1))

    else

        echo "[FAIL] $name"

        ((FAIL+=1))

    fi
}

check_exit() {

    local name="$1"
    local expected="$2"
    local actual=0

    shift 2

    "$@" >/dev/null 2>&1 || actual=$?

    check "$name" test "$actual" -eq "$expected"
}

echo "========== INTELLIGENCE INTEGRATION TESTS =========="

check "Python syntax" \
    python3 -m py_compile "$ENGINE"

check "Help menu" \
    python3 "$ENGINE" --help

STATS="$(python3 "$ENGINE" stats --json)"

HEALTH="$(python3 "$ENGINE" health --json)" || true

COVERAGE="$(python3 "$ENGINE" coverage --json)"

SOURCES="$(python3 "$ENGINE" sources --json)"

LOOKUP="$(python3 "$ENGINE" lookup \
    CVE-2025-0001 --json)"

check "Unified statistics available" \
    jq -e '.cve_records > 0' <<< "$STATS"

check "CVSS intelligence available" \
    jq -e '.cvss_metrics > 0' <<< "$STATS"

check "Configuration intelligence available" \
    jq -e '.configuration_records > 0' <<< "$STATS"

check "Vendor intelligence available" \
    jq -e '.vendor_package_records > 0' <<< "$STATS"

check "KEV intelligence available" \
    jq -e '.kev_records > 0' <<< "$STATS"

check "Unified database health" \
    jq -e '.database_status == "healthy"' \
    <<< "$HEALTH"

check "No stale configurations" \
    jq -e '.stale_configurations == 0' \
    <<< "$HEALTH"

check "No missing configuration records" \
    jq -e '.missing_configurations == 0' \
    <<< "$HEALTH"

check "Historical coverage limitation preserved" \
    jq -e '.historical_coverage_complete == false' \
    <<< "$COVERAGE"

check "NVD source history available" \
    jq -e '.nvd | length > 0' <<< "$SOURCES"

check "Vendor source history available" \
    jq -e '.vendor | length > 0' <<< "$SOURCES"

check "Configuration source history available" \
    jq -e '.configurations | length > 0' \
    <<< "$SOURCES"

check "Unified CVE lookup" \
    jq -e '.cve_id == "CVE-2025-0001"' \
    <<< "$LOOKUP"

check "Unverified applicability preserved" \
    jq -e '.assessment_status == "not_assessed"' \
    <<< "$LOOKUP"

check_exit "Invalid CVE rejection" 1 \
    python3 "$ENGINE" lookup INVALID

check_exit "Missing CVE handling" 2 \
    python3 "$ENGINE" lookup CVE-1900-999999

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]
