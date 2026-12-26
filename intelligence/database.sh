#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

DB="${ROOT}/database/nethunt.db"

SCHEMA="${ROOT}/database/schema.sql"

if ! command -v sqlite3 >/dev/null 2>&1; then
    echo "[-] SQLite3 is not installed."
    exit 1
fi

if [[ ! -f "$SCHEMA" ]]; then
    echo "[-] Database schema not found."
    exit 1
fi

mkdir -p "${ROOT}/database"

echo "[*] Initializing Nethunt intelligence database"

sqlite3 -bail "$DB" < "$SCHEMA"

echo "[+] Database initialized: $DB"

echo
echo "========== DATABASE TABLES =========="

sqlite3 "$DB" ".tables"

echo
echo "========== INTEGRITY CHECK =========="

sqlite3 "$DB" "PRAGMA integrity_check;"
