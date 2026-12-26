#!/usr/bin/env python3

"""
NETHUNT - Unified Offline Intelligence Engine
Author: Ajay Chouhan
"""

import argparse
import json
import re
import sqlite3
import sys

from pathlib import Path
from datetime import datetime, timezone

from applicability import review


ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "database" / "nethunt.db"

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


def connect_database():

    if not DB.is_file():
        raise FileNotFoundError(DB)

    connection = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row

    return connection


def scalar(connection, query):

    return connection.execute(query).fetchone()[0]


def records(connection, query):

    return [
        dict(row)
        for row in connection.execute(query)
    ]


def statistics(connection):

    queries = {
        "cve_records":
            "SELECT COUNT(*) FROM vulnerabilities",

        "cvss_metrics":
            "SELECT COUNT(*) FROM cvss_metrics",

        "vulnerability_references":
            "SELECT COUNT(*) FROM vulnerability_references",

        "configuration_records":
            "SELECT COUNT(*) FROM cve_configurations",

        "configured_cves":
            """SELECT COUNT(*) FROM cve_configurations
               WHERE configuration_count > 0""",

        "unconfigured_cves":
            """SELECT COUNT(*) FROM cve_configurations
               WHERE configuration_count = 0""",

        "configuration_nodes":
            """SELECT COALESCE(SUM(node_count), 0)
               FROM cve_configurations""",

        "cpe_match_entries":
            """SELECT COALESCE(SUM(cpe_match_count), 0)
               FROM cve_configurations""",

        "vendor_package_records":
            "SELECT COUNT(*) FROM vendor_package_status",

        "unique_vendor_cves":
            """SELECT COUNT(DISTINCT cve_id)
               FROM vendor_package_status""",

        "kev_records":
            "SELECT COUNT(*) FROM known_exploited",

        "nvd_feed_imports":
            "SELECT COUNT(*) FROM feed_metadata",

        "configuration_imports":
            "SELECT COUNT(*) FROM configuration_imports",

        "vendor_feed_imports":
            "SELECT COUNT(*) FROM vendor_feed_history"
    }

    result = {
        name: scalar(connection, query)
        for name, query in queries.items()
    }

    result["database_size_mb"] = round(
        DB.stat().st_size / 1048576, 2
    )

    return result


def coverage(connection):

    years = records(
        connection,
        """
        SELECT
            SUBSTR(cve_id, 5, 4) AS year,
            COUNT(*) AS records
        FROM vulnerabilities
        GROUP BY year
        ORDER BY year DESC
        """
    )

    vendor_total = scalar(
        connection,
        """
        SELECT COUNT(DISTINCT cve_id)
        FROM vendor_package_status
        """
    )

    vendor_covered = scalar(
        connection,
        """
        SELECT COUNT(DISTINCT p.cve_id)
        FROM vendor_package_status p
        JOIN vulnerabilities v
        ON p.cve_id = v.cve_id
        """
    )

    kev_total = scalar(
        connection,
        "SELECT COUNT(*) FROM known_exploited"
    )

    kev_covered = scalar(
        connection,
        """
        SELECT COUNT(*)
        FROM known_exploited k
        JOIN vulnerabilities v
        ON k.cve_id = v.cve_id
        """
    )

    return {
        "nvd_years": years,
        "historical_coverage_complete": False,
        "vendor_cves": {
            "total": vendor_total,
            "covered": vendor_covered,
            "missing": vendor_total - vendor_covered
        },
        "kev_cves": {
            "total": kev_total,
            "covered": kev_covered,
            "missing": kev_total - kev_covered
        },
        "notice": (
            "Missing local records do not establish "
            "the absence of vulnerabilities."
        )
    }


def source_history(connection):

    return {
        "nvd": records(
            connection,
            """
            SELECT
                feed_name,
                source_file,
                sha256,
                imported_at,
                record_count,
                status
            FROM feed_metadata
            ORDER BY id DESC
            """
        ),

        "configurations": records(
            connection,
            """
            SELECT *
            FROM configuration_imports
            ORDER BY id DESC
            """
        ),

        "vendor": records(
            connection,
            """
            SELECT *
            FROM vendor_feed_history
            ORDER BY id DESC
            """
        )
    }


def health(connection):

    integrity = [
        row[0]
        for row in connection.execute(
            "PRAGMA integrity_check"
        )
    ]

    foreign_keys = connection.execute(
        "PRAGMA foreign_key_check"
    ).fetchall()

    stale_configurations = scalar(
        connection,
        """
        SELECT COUNT(*)
        FROM cve_configurations c
        JOIN vulnerabilities v
        ON c.cve_id = v.cve_id
        WHERE c.source_modified_at
        IS NOT v.modified_at
        """
    )

    missing_configurations = scalar(
        connection,
        """
        SELECT COUNT(*)
        FROM vulnerabilities v
        LEFT JOIN cve_configurations c
        ON v.cve_id = c.cve_id
        WHERE c.cve_id IS NULL
        """
    )

    total_cves = scalar(
        connection,
        "SELECT COUNT(*) FROM vulnerabilities"
    )

    vendor_count = scalar(
        connection,
        "SELECT COUNT(*) FROM vendor_package_status"
    )

    kev_count = scalar(
        connection,
        "SELECT COUNT(*) FROM known_exploited"
    )

    healthy = (
        integrity == ["ok"]
        and not foreign_keys
        and stale_configurations == 0
        and missing_configurations == 0
        and total_cves > 0
        and vendor_count > 0
        and kev_count > 0
    )

    return {
        "database_status":
            "healthy" if healthy else "degraded",

        "integrity": integrity == ["ok"],

        "foreign_key_errors": len(foreign_keys),

        "stale_configurations": stale_configurations,

        "missing_configurations": missing_configurations,

        "total_cves": total_cves,

        "vendor_records": vendor_count,

        "kev_records": kev_count,

        "database_size_mb": round(
            DB.stat().st_size / 1048576, 2
        ),

        "historical_coverage_complete": False,

        "applicability_evidence_review": "available",

        "automated_host_applicability": "not_implemented",

        "checked_at": datetime.now(
            timezone.utc
        ).isoformat()
    }


def display(title, result):

    print("=" * 72)
    print(f"NETHUNT - {title.upper()}")
    print("=" * 72)

    for key, value in result.items():

        label = key.replace("_", " ").title()

        if isinstance(value, (dict, list)):

            print(f"\n{label}:")

            print(json.dumps(
                value,
                indent=4,
                ensure_ascii=False
            ))

        else:

            print(f"{label:38}: {value}")


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Unified Intelligence Engine"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    for name in (
        "stats",
        "health",
        "coverage",
        "sources"
    ):

        command = commands.add_parser(name)

        command.add_argument(
            "--json",
            action="store_true"
        )

    lookup = commands.add_parser("lookup")

    lookup.add_argument("cve")

    lookup.add_argument(
        "--json",
        action="store_true"
    )

    args = parser.parse_args()

    connection = None

    try:

        connection = connect_database()

        if args.command == "stats":

            result = statistics(connection)

        elif args.command == "health":

            result = health(connection)

        elif args.command == "coverage":

            result = coverage(connection)

        elif args.command == "sources":

            result = source_history(connection)

        elif args.command == "lookup":

            cve_id = args.cve.upper()

            if not CVE_PATTERN.fullmatch(cve_id):

                raise ValueError(
                    "Invalid CVE identifier"
                )

            result = review(connection, cve_id)

            if result is None:

                print(
                    "[-] No local evidence available",
                    file=sys.stderr
                )

                return 2

        else:

            return 1

        if args.json:

            print(json.dumps(
                result,
                indent=4,
                ensure_ascii=False
            ))

        else:

            display(args.command, result)

        if (
            args.command == "health"
            and result["database_status"] != "healthy"
        ):

            return 1

        return 0

    except (
        OSError,
        ValueError,
        sqlite3.Error
    ) as error:

        print(f"[-] {error}", file=sys.stderr)

        return 1

    finally:

        if connection is not None:
            connection.close()


if __name__ == "__main__":

    sys.exit(main())
