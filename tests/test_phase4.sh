#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DB="${ROOT}/database/nethunt.db"

PASS=0
FAIL=0

check() {

    local name="$1"
    local query="$2"
    local expected="$3"

    local result

    if result="$(sqlite3 "$DB" "$query")" &&
        [[ "$result" == "$expected" ]]; then

        echo "[PASS] $name"

        ((PASS+=1))

    else

        echo "[FAIL] $name"

        ((FAIL+=1))

    fi

}

echo "========== NETHUNT PHASE 4 TESTS =========="

check "Database integrity" \
    "PRAGMA integrity_check;" \
    "ok"

check "Required tables" \
    "SELECT COUNT(*) FROM sqlite_master
     WHERE type='table'
     AND name IN (
        'vulnerabilities',
        'cvss_metrics',
        'vulnerability_references',
        'advisory_records',
        'feed_metadata'
     );" \
    "5"

check "CVE records imported" \
    "SELECT COUNT(*) > 0 FROM vulnerabilities;" \
    "1"

check "CVSS metrics imported" \
    "SELECT COUNT(*) > 0 FROM cvss_metrics;" \
    "1"

check "References imported" \
    "SELECT COUNT(*) > 0
     FROM vulnerability_references;" \
    "1"

check "No duplicate CVE identifiers" \
    "SELECT COUNT(*) - COUNT(DISTINCT cve_id)
     FROM vulnerabilities;" \
    "0"

check "Valid CVSS score range" \
    "SELECT COUNT(*) FROM cvss_metrics
     WHERE score < 0 OR score > 10;" \
    "0"

check "No orphan CVSS records" \
    "SELECT COUNT(*) FROM cvss_metrics m
     LEFT JOIN vulnerabilities v
     ON m.cve_id = v.cve_id
     WHERE v.cve_id IS NULL;" \
    "0"

check "No orphan references" \
    "SELECT COUNT(*)
     FROM vulnerability_references r
     LEFT JOIN vulnerabilities v
     ON r.cve_id = v.cve_id
     WHERE v.cve_id IS NULL;" \
    "0"

check "Feed import history" \
    "SELECT COUNT(*) > 0 FROM feed_metadata
     WHERE status = 'success';" \
    "1"

check "Foreign key consistency" \
    "PRAGMA foreign_key_check;" \
    ""

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]

