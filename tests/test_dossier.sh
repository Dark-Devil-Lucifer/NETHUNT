#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MODULE="${ROOT}/intelligence/dossier.py"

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

echo "========== DOSSIER INTEGRATION TESTS =========="

check "Python syntax" \
    python3 -m py_compile "$MODULE"

check "Help menu" \
    python3 "$MODULE" --help

RESULT="$(python3 "$MODULE" \
    --cve CVE-2025-0001 --json)"

check "Valid JSON dossier" \
    jq -e '.' <<< "$RESULT"

check "Correct CVE identifier" \
    jq -e '.cve_id == "CVE-2025-0001"' \
    <<< "$RESULT"

check "Schema version available" \
    jq -e '.schema_version == "1.0"' \
    <<< "$RESULT"

check "Description available" \
    jq -e '.description | length > 0' \
    <<< "$RESULT"

check "CVSS metrics available" \
    jq -e '.severity_summary.available == true' \
    <<< "$RESULT"

check "Severity score within range" \
    jq -e '
        .severity_summary.maximum_published_score
        | . >= 0 and . <= 10
    ' <<< "$RESULT"

check "Reference summary available" \
    jq -e '.reference_summary.reference_count > 0' \
    <<< "$RESULT"

check "Vendor summary available" \
    jq -e '.vendor_summary | type == "object"' \
    <<< "$RESULT"

check "Remediation guidance available" \
    jq -e '.remediation_guidance | length > 0' \
    <<< "$RESULT"

check "Evidence indicator consistency" \
    jq -e '
        .evidence_quality.available_indicators ==
        (
            .evidence_quality.indicators
            | [.[] | select(. == true)]
            | length
        )
    ' <<< "$RESULT"

check "Unverified applicability preserved" \
    jq -e '.assessment_status == "not_assessed"' \
    <<< "$RESULT"

check "Host applicability not falsely confirmed" \
    jq -e '
        .evidence_quality.host_applicability_verified
        == false
    ' <<< "$RESULT"

check "Offline operation" \
    jq -e '.network_access_performed == false' \
    <<< "$RESULT"

check "Assessment limitations available" \
    jq -e '.limitations | length > 0' \
    <<< "$RESULT"

check_exit "Invalid CVE rejection" 1 \
    python3 "$MODULE" --cve INVALID

check_exit "Missing CVE handling" 2 \
    python3 "$MODULE" --cve CVE-1900-999999

check "Database integrity preserved" \
    test "$(sqlite3 "$DB" \
        'PRAGMA integrity_check;')" = "ok"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]
