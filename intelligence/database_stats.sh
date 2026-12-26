#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DB="${ROOT}/database/nethunt.db"

if [[ ! -f "$DB" ]]; then

    echo "[-] Database not found."

    exit 1

fi

echo
echo "========== NETHUNT INTELLIGENCE =========="

sqlite3 -header -column "$DB" <<'SQL'

SELECT
    'CVE records' AS Component,
    COUNT(*) AS Total
FROM vulnerabilities

UNION ALL

SELECT
    'CVSS metrics',
    COUNT(*)
FROM cvss_metrics

UNION ALL

SELECT
    'References',
    COUNT(*)
FROM vulnerability_references

UNION ALL

SELECT
    'Vendor advisories',
    COUNT(*)
FROM advisory_records

UNION ALL

SELECT
    'Imported feeds',
    COUNT(*)
FROM feed_metadata;

SQL

echo
echo "========== CVSS DISTRIBUTION =========="

sqlite3 -header -column "$DB" <<'SQL'

SELECT
    cvss_version AS Version,
    COUNT(*) AS Records
FROM cvss_metrics
GROUP BY cvss_version
ORDER BY cvss_version DESC;

SQL

echo
echo "========== SEVERITY DISTRIBUTION =========="

sqlite3 -header -column "$DB" <<'SQL'

SELECT
    COALESCE(severity, 'UNKNOWN') AS Severity,
    COUNT(*) AS Metrics
FROM cvss_metrics
GROUP BY severity
ORDER BY Metrics DESC;

SQL

echo
echo "========== IMPORT HISTORY =========="

sqlite3 -header -column "$DB" <<'SQL'

SELECT
    feed_name,
    record_count,
    imported_at,
    status
FROM feed_metadata
ORDER BY id DESC
LIMIT 10;

SQL

echo
echo "========== DATABASE INTEGRITY =========="

sqlite3 "$DB" "PRAGMA integrity_check;"

echo
echo "========== DATABASE SIZE =========="

du -h "$DB"
