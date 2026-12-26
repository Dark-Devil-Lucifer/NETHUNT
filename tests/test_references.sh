#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODULE="${ROOT}/intelligence/references.py"

DB="${ROOT}/database/nethunt.db"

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

echo "========== REFERENCE INTELLIGENCE TESTS =========="

check "Python syntax" \
    python3 -m py_compile "$MODULE"

check "Help menu" \
    python3 "$MODULE" --help

STATS="$(python3 "$MODULE" stats --json)"

LOOKUP="$(python3 "$MODULE" lookup \
    CVE-2025-0001 --json)"

REMEDIATION="$(python3 "$MODULE" lookup \
    CVE-2025-0001 --remediation-only --json)"

check "Reference statistics available" \
    jq -e '.total_references > 0' \
    <<< "$STATS"

check "Unique URLs available" \
    jq -e '.unique_urls > 0' \
    <<< "$STATS"

check "Tagged references available" \
    jq -e '.tagged_references > 0' \
    <<< "$STATS"

check "Untagged references preserved" \
    jq -e '.untagged_references > 0' \
    <<< "$STATS"

check "Reference count consistency" \
    jq -e '
        .total_references ==
        (.tagged_references + .untagged_references)
    ' <<< "$STATS"

check "Vendor advisory classification" \
    jq -e '.category_counts.vendor_advisory > 0' \
    <<< "$STATS"

check "Security patch classification" \
    jq -e '.category_counts.security_patch > 0' \
    <<< "$STATS"

check "Mitigation classification" \
    jq -e '.category_counts.mitigation > 0' \
    <<< "$STATS"

check "Correct CVE lookup" \
    jq -e '.cve_id == "CVE-2025-0001"' \
    <<< "$LOOKUP"

check "Reference lookup consistency" \
    jq -e '
        .reference_count ==
        (.references | length)
    ' <<< "$LOOKUP"

check "Remediation filter" \
    jq -e '
        .remediation_only == true and
        all(.references[];
            .remediation_candidate == true)
    ' <<< "$REMEDIATION"

check "Offline operation" \
    jq -e '.network_access_performed == false' \
    <<< "$LOOKUP"

check "URL verification limitation preserved" \
    jq -e '
        all(.references[];
            .network_verified == false)
    ' <<< "$LOOKUP"

check_exit "Invalid CVE rejection" 1 \
    python3 "$MODULE" lookup INVALID

check_exit "Missing CVE handling" 2 \
    python3 "$MODULE" lookup CVE-1900-999999

check "Database integrity preserved" \
    test "$(sqlite3 "$DB" \
        'PRAGMA integrity_check;')" = "ok"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]

