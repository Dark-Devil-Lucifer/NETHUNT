#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

MANAGER="${ROOT}/intelligence/feed_manager.py"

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

check_failure() {

    local name="$1"

    shift

    if "$@" >/dev/null 2>&1; then

        echo "[FAIL] $name"

        ((FAIL+=1))

    else

        echo "[PASS] $name"

        ((PASS+=1))

    fi
}

echo "========== FEED MANAGER TESTS =========="

check "Python syntax" \
    python3 -m py_compile "$MANAGER"

check "Help menu" \
    python3 "$MANAGER" --help

check "Feed inventory" \
    python3 "$MANAGER" list

check_failure "Missing feed rejection" \
    python3 "$MANAGER" import \
    "${ROOT}/missing_feed.json"

check_failure "Invalid command rejection" \
    python3 "$MANAGER" invalid-command

BEFORE="$(sqlite3 "$DB" \
    'SELECT COUNT(*) FROM vulnerabilities;')"

check "Native ZIP import" \
    python3 "$MANAGER" import \
    "${ROOT}/database/feeds/nvd/nvdcve-2.0-2025.json.zip"

AFTER="$(sqlite3 "$DB" \
    'SELECT COUNT(*) FROM vulnerabilities;')"

check "Duplicate CVE prevention" \
    test "$BEFORE" -eq "$AFTER"

check "Database backup creation" \
    python3 "$MANAGER" backup

BACKUP="$(find "${ROOT}/database/backups" \
    -maxdepth 1 -name '*.db' | sort | tail -1)"

check "Backup file exists" \
    test -f "$BACKUP"

check "Backup checksum exists" \
    test -f "${BACKUP}.sha256"

check "Backup verification" \
    python3 "$MANAGER" verify-backup "$BACKUP"

check "Database integrity" \
    test "$(sqlite3 "$DB" \
    'PRAGMA integrity_check;')" = "ok"

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]

