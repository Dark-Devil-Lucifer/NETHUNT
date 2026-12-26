#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODULE="${ROOT}/intelligence/applicability.py"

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

echo "========== APPLICABILITY TESTS =========="

check "Python syntax" \
    python3 -m py_compile "$MODULE"

check "Help menu" \
    python3 "$MODULE" --help

check_exit "Invalid CVE rejection" 1 \
    python3 "$MODULE" --cve INVALID

check_exit "Missing CVE handling" 2 \
    python3 "$MODULE" --cve CVE-1900-999999

check "Existing CVE lookup" \
    python3 "$MODULE" --cve CVE-2025-0001

RESULT="$(python3 "$MODULE" \
    --cve CVE-2025-0001 --json)"

check "Valid JSON response" \
    jq -e '.' <<< "$RESULT"

check "Correct CVE identifier" \
    jq -e '.cve_id == "CVE-2025-0001"' \
    <<< "$RESULT"

check "Assessment remains unverified" \
    jq -e '.assessment_status == "not_assessed"' \
    <<< "$RESULT"

check "CVSS evidence available" \
    jq -e '.cvss_metrics | length > 0' \
    <<< "$RESULT"

check "Verification requirements available" \
    jq -e '.verification_requirements | length > 0' \
    <<< "$RESULT"

check "Assessment limitations available" \
    jq -e '.warnings | length > 0' \
    <<< "$RESULT"

check "Database integrity preserved" \
    test "$(sqlite3 "$DB" \
        'PRAGMA integrity_check;')" = "ok"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]

