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

echo "========== CONFIGURATION TESTS =========="

check "Required configuration tables" \
    "SELECT COUNT(*) FROM sqlite_master
     WHERE type='table'
     AND name IN (
        'cve_configurations',
        'configuration_imports'
     );" \
    "2"

check "Database integrity" \
    "PRAGMA integrity_check;" \
    "ok"

check "Foreign key consistency" \
    "PRAGMA foreign_key_check;" \
    ""

check "Configuration records imported" \
    "SELECT COUNT(*) > 0
     FROM cve_configurations;" \
    "1"

check "Configured CVEs available" \
    "SELECT COUNT(*) > 0
     FROM cve_configurations
     WHERE configuration_count > 0;" \
    "1"

check "Unconfigured CVEs preserved" \
    "SELECT COUNT(*) > 0
     FROM cve_configurations
     WHERE configuration_count = 0;" \
    "1"

check "Valid configuration JSON" \
    "SELECT COUNT(*)
     FROM cve_configurations
     WHERE json_valid(configurations_json) = 0;" \
    "0"

check "Configuration count consistency" \
    "SELECT COUNT(*)
     FROM cve_configurations
     WHERE configuration_count !=
           json_array_length(configurations_json);" \
    "0"

check "Configuration nodes available" \
    "SELECT COALESCE(SUM(node_count), 0) > 0
     FROM cve_configurations;" \
    "1"

check "CPE evidence available" \
    "SELECT COALESCE(SUM(cpe_match_count), 0) > 0
     FROM cve_configurations;" \
    "1"

check "No orphan configuration records" \
    "SELECT COUNT(*)
     FROM cve_configurations c
     LEFT JOIN vulnerabilities v
     ON c.cve_id = v.cve_id
     WHERE v.cve_id IS NULL;" \
    "0"

check "Source revision consistency" \
    "SELECT COUNT(*)
     FROM cve_configurations c
     JOIN vulnerabilities v
     ON c.cve_id = v.cve_id
     WHERE c.source_modified_at
     IS NOT v.modified_at;" \
    "0"

check "Complete local configuration import" \
    "SELECT
        (SELECT COUNT(*) FROM cve_configurations)
        =
        (SELECT COUNT(*) FROM vulnerabilities);" \
    "1"

check "Configuration import history" \
    "SELECT COUNT(*) > 0
     FROM configuration_imports;" \
    "1"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]
