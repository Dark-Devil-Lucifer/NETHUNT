#!/usr/bin/env python3

"""
NETHUNT - Intelligence Health Monitor
Author: Ajay Chouhan
"""

import json
import sqlite3
import sys

from pathlib import Path
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "database" / "nethunt.db"


def main():

    if not DB.is_file():

        print("[-] Database not found")

        return 1

    connection = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True
    )

    try:

        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        foreign_keys = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        total = connection.execute(
            "SELECT COUNT(*) FROM vulnerabilities"
        ).fetchone()[0]

        years = [
            row[0]
            for row in connection.execute(
                """
                SELECT DISTINCT SUBSTR(cve_id, 5, 4)
                FROM vulnerabilities
                ORDER BY 1
                """
            )
        ]

        last_import = connection.execute(
            """
            SELECT MAX(imported_at)
            FROM feed_metadata
            WHERE status = 'success'
            """
        ).fetchone()[0]

        age_days = None

        if last_import:

            timestamp = datetime.fromisoformat(
                last_import.replace("Z", "+00:00")
            )

            age_days = round(
                (
                    datetime.now(timezone.utc)
                    - timestamp
                ).total_seconds() / 86400,
                2
            )

        healthy = (
            integrity == [("ok",)]
            and not foreign_keys
            and total > 0
        )

        result = {
            "database_status": (
                "healthy" if healthy else "unhealthy"
            ),
            "integrity": integrity == [("ok",)],
            "foreign_key_errors": len(foreign_keys),
            "total_cves": total,
            "covered_cve_years": years,
            "database_size_mb": round(
                DB.stat().st_size / 1048576,
                2
            ),
            "last_import": last_import,
            "days_since_import": age_days,
            "coverage_complete": False,
            "applicability_assessment": "not_implemented"
        }

        print(json.dumps(result, indent=4))

        return 0 if healthy else 1

    finally:

        connection.close()


if __name__ == "__main__":
    sys.exit(main())
