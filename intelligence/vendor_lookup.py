#!/usr/bin/env python3

"""
NETHUNT - Offline Vendor Advisory Lookup
Author: Ajay Chouhan
"""

import argparse
import json
import re
import sqlite3
import sys

from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "database" / "nethunt.db"


def lookup(connection, cve_id):

    records = connection.execute(
        """
        SELECT
            vendor,
            package_name,
            release_name,
            security_status,
            fixed_version,
            urgency,
            advisory_url,
            imported_at
        FROM vendor_package_status
        WHERE cve_id = ?
        ORDER BY package_name, release_name
        """,
        (cve_id,)
    ).fetchall()

    kev = connection.execute(
        """
        SELECT
            cve_id,
            vendor,
            product,
            date_added,
            due_date,
            required_action,
            ransomware_use,
            notes
        FROM known_exploited
        WHERE cve_id = ?
        """,
        (cve_id,)
    ).fetchone()

    return {
        "cve_id": cve_id,
        "vendor_records": [
            dict(row) for row in records
        ],
        "kev_record": dict(kev) if kev else None,
        "host_applicability": "not_assessed",
        "notice": (
            "Vendor records describe published package "
            "status. Verify the installed distribution, "
            "package version and security updates."
        )
    }


def display(result):

    print("=" * 72)
    print("NETHUNT - VENDOR SECURITY INTELLIGENCE")
    print("=" * 72)

    print(f"CVE ID: {result['cve_id']}")

    print("\nVENDOR SECURITY RECORDS")
    print("-" * 72)

    if not result["vendor_records"]:

        print("No local vendor records available")

    for record in result["vendor_records"]:

        print(f"Vendor        : {record['vendor']}")
        print(f"Package       : {record['package_name']}")
        print(f"Release       : {record['release_name']}")
        print(f"Status        : {record['security_status']}")
        print(f"Fixed version : {record['fixed_version']}")
        print(f"Urgency       : {record['urgency']}")
        print(f"Advisory      : {record['advisory_url']}")
        print()

    print("\nCISA KEV INFORMATION")
    print("-" * 72)

    kev = result["kev_record"]

    if kev:

        print("Catalog status: Listed")

        print(
            f"Required action: "
            f"{kev['required_action']}"
        )

        print(f"Date added: {kev['date_added']}")

        print(
            f"CISA remediation due date: "
            f"{kev['due_date']}"
        )

    else:

        print("Not found in the local KEV catalog")

    print("\nASSESSMENT NOTICE")
    print("-" * 72)
    print(result["notice"])


def main():

    parser = argparse.ArgumentParser(
        description="Nethunt Vendor Advisory Lookup"
    )

    parser.add_argument(
        "--cve",
        required=True
    )

    parser.add_argument(
        "--json",
        action="store_true"
    )

    args = parser.parse_args()

    cve_id = args.cve.upper()

    if not re.fullmatch(
        r"CVE-\d{4}-\d{4,}",
        cve_id
    ):

        print("[-] Invalid CVE identifier")

        return 1

    if not DB.is_file():

        print("[-] Database not found")

        return 1

    connection = None

    try:

        connection = sqlite3.connect(
            DB.as_uri() + "?mode=ro",
            uri=True
        )

        connection.row_factory = sqlite3.Row

        result = lookup(connection, cve_id)

        if (
            not result["vendor_records"]
            and result["kev_record"] is None
        ):

            print(
                "[-] No local vendor intelligence found",
                file=sys.stderr
            )

            return 2

        if args.json:

            print(json.dumps(result, indent=4))

        else:

            display(result)

        return 0

    except (OSError, sqlite3.Error) as error:

        print(f"[-] {error}", file=sys.stderr)

        return 1

    finally:

        if connection is not None:
            connection.close()


if __name__ == "__main__":
    sys.exit(main())
