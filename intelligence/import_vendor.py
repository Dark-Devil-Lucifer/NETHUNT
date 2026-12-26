#!/usr/bin/env python3

"""
NETHUNT - Offline Vendor Security Intelligence
Author: Ajay Chouhan
"""

import argparse
import hashlib
import json
import re
import sqlite3
import sys

from pathlib import Path
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "database" / "nethunt.db"

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def valid_cve(value):

    return (
        isinstance(value, str)
        and CVE_PATTERN.fullmatch(value) is not None
    )


def load_source(path):

    raw = path.read_bytes()

    digest = hashlib.sha256(raw).hexdigest()

    data = json.loads(raw)

    if not isinstance(data, dict):
        raise ValueError("Invalid feed structure")

    return data, digest


def import_debian(connection, data, imported_at):

    rows = []

    for package, vulnerabilities in data.items():

        if not isinstance(vulnerabilities, dict):
            continue

        for cve_id, details in vulnerabilities.items():

            if not valid_cve(cve_id):
                continue

            releases = details.get("releases", {})

            for release, status in releases.items():

                rows.append((
                    cve_id,
                    "Debian",
                    package,
                    release,
                    status.get("status"),
                    status.get("fixed_version"),
                    status.get("urgency"),
                    (
                        "https://security-tracker.debian.org"
                        f"/tracker/{cve_id}"
                    ),
                    json.dumps(
                        status,
                        ensure_ascii=False
                    ),
                    imported_at
                ))

    if not rows:
        raise ValueError("No valid Debian records found")

    connection.execute(
        """
        DELETE FROM vendor_package_status
        WHERE vendor = 'Debian'
        """
    )

    connection.executemany(
        """
        INSERT INTO vendor_package_status (
            cve_id,
            vendor,
            package_name,
            release_name,
            security_status,
            fixed_version,
            urgency,
            advisory_url,
            source_json,
            imported_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows
    )

    return len(rows)


def import_kev(connection, data, imported_at):

    vulnerabilities = data.get("vulnerabilities")

    if not isinstance(vulnerabilities, list):
        raise ValueError("Invalid KEV catalog")

    if not vulnerabilities:
        raise ValueError("Empty KEV catalog")

    declared_count = data.get("count")

    if (
        declared_count is not None
        and declared_count != len(vulnerabilities)
    ):
        raise ValueError("KEV catalog count mismatch")

    rows = []

    for record in vulnerabilities:

        cve_id = record.get("cveID")

        if not valid_cve(cve_id):
            raise ValueError(
                f"Invalid KEV identifier: {cve_id}"
            )

        rows.append((
            cve_id,
            record.get("vendorProject"),
            record.get("product"),
            record.get("vulnerabilityName"),
            record.get("dateAdded"),
            record.get("dueDate"),
            record.get("requiredAction"),
            record.get("shortDescription"),
            record.get("knownRansomwareCampaignUse"),
            record.get("notes"),
            imported_at
        ))

    connection.execute(
        "DELETE FROM known_exploited"
    )

    connection.executemany(
        """
        INSERT INTO known_exploited (
            cve_id,
            vendor,
            product,
            vulnerability_name,
            date_added,
            due_date,
            required_action,
            description,
            ransomware_use,
            notes,
            imported_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        rows
    )

    return len(rows)


def import_feed(connection, feed_type, path):

    data, digest = load_source(path)

    previous = connection.execute(
        """
        SELECT sha256
        FROM vendor_feed_history
        WHERE feed_name = ?
        ORDER BY id DESC
        LIMIT 1
        """,
        (feed_type,)
    ).fetchone()

    if previous and previous[0] == digest:

        print("[+] Feed already imported")

        return

    imported_at = utc_now()

    print(f"[*] Importing {feed_type}")
    print(f"[*] Source: {path.name}")

    with connection:

        if feed_type == "debian":

            count = import_debian(
                connection,
                data,
                imported_at
            )

            version = None
            source_timestamp = None

        elif feed_type == "kev":

            count = import_kev(
                connection,
                data,
                imported_at
            )

            version = data.get("catalogVersion")
            source_timestamp = data.get("dateReleased")

        else:

            raise ValueError("Unsupported feed")

        connection.execute(
            """
            INSERT INTO vendor_feed_history (
                feed_name,
                source_file,
                sha256,
                source_version,
                source_timestamp,
                imported_at,
                record_count
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                feed_type,
                str(path.resolve()),
                digest,
                version,
                source_timestamp,
                imported_at,
                count
            )
        )

    print("[+] Import successful")
    print(f"[+] Records: {count}")
    print(f"[+] SHA256: {digest}")


def statistics(connection):

    queries = {
        "Vendor package records":
            "SELECT COUNT(*) FROM vendor_package_status",

        "Unique vendor CVEs":
            """SELECT COUNT(DISTINCT cve_id)
               FROM vendor_package_status""",

        "Known exploited records":
            "SELECT COUNT(*) FROM known_exploited",

        "Vendor feed imports":
            "SELECT COUNT(*) FROM vendor_feed_history",

        "Vendor CVEs with local NVD records":
            """SELECT COUNT(DISTINCT p.cve_id)
               FROM vendor_package_status p
               JOIN vulnerabilities v
               ON p.cve_id = v.cve_id""",

        "KEV entries with local NVD records":
            """SELECT COUNT(*)
               FROM known_exploited k
               JOIN vulnerabilities v
               ON k.cve_id = v.cve_id"""
    }

    print("\n========== VENDOR INTELLIGENCE ==========")

    for label, query in queries.items():

        result = connection.execute(
            query
        ).fetchone()[0]

        print(f"{label:38}: {result}")

    print("\n========== FEED HISTORY ==========")

    for row in connection.execute(
        """
        SELECT
            feed_name,
            record_count,
            imported_at
        FROM vendor_feed_history
        ORDER BY id DESC
        LIMIT 10
        """
    ):

        print(" | ".join(map(str, row)))


def main():

    parser = argparse.ArgumentParser(
        description="Nethunt Vendor Intelligence Importer"
    )

    parser.add_argument(
        "--debian",
        type=Path
    )

    parser.add_argument(
        "--kev",
        type=Path
    )

    parser.add_argument(
        "--stats",
        action="store_true"
    )

    args = parser.parse_args()

    if not any((
        args.debian,
        args.kev,
        args.stats
    )):

        parser.error("Provide a feed or --stats")

    if not DB.is_file():

        print("[-] Database not found")

        return 1

    connection = None

    try:

        connection = sqlite3.connect(DB)

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        if args.debian:

            import_feed(
                connection,
                "debian",
                args.debian
            )

        if args.kev:

            import_feed(
                connection,
                "kev",
                args.kev
            )

        statistics(connection)

        return 0

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        sqlite3.Error
    ) as error:

        print(
            f"[-] Import failed: {error}",
            file=sys.stderr
        )

        return 1

    finally:

        if connection is not None:
            connection.close()


if __name__ == "__main__":
    sys.exit(main())
