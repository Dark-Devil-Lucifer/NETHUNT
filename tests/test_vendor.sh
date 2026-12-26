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
    local actual

    if actual="$(sqlite3 "$DB" "$query")" &&
        [[ "$actual" == "$expected" ]]; then

        echo "[PASS] $name"

        ((PASS+=1))

    else

        echo "[FAIL] $name"

        ((FAIL+=1))

    fi
}

echo "========== VENDOR INTELLIGENCE TESTS =========="

check "Required vendor tables" \
    "SELECT COUNT(*) FROM sqlite_master
     WHERE type='table'
     AND name IN (
        'vendor_package_status',
        'known_exploited',
        'vendor_feed_history'
     );" \
    "3"

check "Database integrity" \
    "PRAGMA integrity_check;" \
    "ok"

check "Foreign key consistency" \
    "PRAGMA foreign_key_check;" \
    ""

check "Debian records imported" \
    "SELECT COUNT(*) > 0
     FROM vendor_package_status
     WHERE vendor='Debian';" \
    "1"

check "Package release information" \
    "SELECT COUNT(*) > 0
     FROM vendor_package_status
     WHERE release_name IS NOT NULL;" \
    "1"

check "Fixed version information" \
    "SELECT COUNT(*) > 0
     FROM vendor_package_status
     WHERE fixed_version IS NOT NULL
     AND fixed_version != ''
     AND fixed_version != '0';" \
    "1"

check "Valid vendor source JSON" \
    "SELECT COUNT(*)
     FROM vendor_package_status
     WHERE json_valid(source_json)=0;" \
    "0"

check "No duplicate vendor records" \
    "SELECT COUNT(*) FROM (
        SELECT cve_id, vendor,
               package_name, release_name
        FROM vendor_package_status
        GROUP BY cve_id, vendor,
                 package_name, release_name
        HAVING COUNT(*) > 1
     );" \
    "0"

check "KEV records imported" \
    "SELECT COUNT(*) > 0
     FROM known_exploited;" \
    "1"

check "No duplicate KEV records" \
    "SELECT COUNT(*) -
     COUNT(DISTINCT cve_id)
     FROM known_exploited;" \
    "0"

check "Remediation information available" \
    "SELECT COUNT(*) > 0
     FROM known_exploited
     WHERE required_action IS NOT NULL
     AND required_action != '';" \
    "1"

check "Debian feed history" \
    "SELECT COUNT(*) > 0
     FROM vendor_feed_history
     WHERE feed_name='debian';" \
    "1"

check "KEV feed history" \
    "SELECT COUNT(*) > 0
     FROM vendor_feed_history
     WHERE feed_name='kev';" \
    "1"

check "Feed checksum consistency" \
    "SELECT COUNT(*)
     FROM vendor_feed_history
     WHERE length(sha256) != 64;" \
    "0"

check "Original CVE records preserved" \
    "SELECT COUNT(*) > 0
     FROM vulnerabilities;" \
    "1"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]

