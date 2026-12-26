#!/usr/bin/env python3

"""
NETHUNT - Offline NVD Data Importer
Author: Ajay Chouhan
"""

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
import sys

from pathlib import Path
from datetime import datetime, timezone


ROOT = Path(__file__).resolve().parent.parent

DATABASE = ROOT / "database" / "nethunt.db"

SCHEMA = ROOT / "database" / "schema.sql"


def utc_now():

    return datetime.now(timezone.utc).isoformat()


def calculate_sha256(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(lambda: file.read(1048576), b""):

            digest.update(chunk)

    return digest.hexdigest()


def load_feed(path):

    if path.suffix == ".gz":

        with gzip.open(path, "rt", encoding="utf-8") as file:

            return json.load(file)

    with path.open("r", encoding="utf-8") as file:

        return json.load(file)


def connect_database():

    connection = sqlite3.connect(DATABASE)

    connection.execute("PRAGMA foreign_keys = ON")

    connection.executescript(
        SCHEMA.read_text(encoding="utf-8")
    )

    return connection


def get_description(cve):

    descriptions = cve.get("descriptions", [])

    for description in descriptions:

        if description.get("lang") == "en":

            return description.get("value")

    return None


def import_metrics(connection, cve_id, metrics):

    connection.execute(
        "DELETE FROM cvss_metrics WHERE cve_id = ?",
        (cve_id,)
    )

    count = 0

    supported_metrics = {
        "cvssMetricV40": "4.0",
        "cvssMetricV31": "3.1",
        "cvssMetricV30": "3.0",
        "cvssMetricV2": "2.0"
    }

    for metric_name, version in supported_metrics.items():

        for metric in metrics.get(metric_name, []):

            data = metric.get("cvssData", {})

            score = data.get("baseScore")

            if not isinstance(score, (int, float)):

                continue

            if not 0 <= score <= 10:

                continue

            severity = (
                data.get("baseSeverity")
                or metric.get("baseSeverity")
            )

            connection.execute(
                """
                INSERT INTO cvss_metrics (
                    cve_id,
                    cvss_version,
                    score,
                    severity,
                    vector,
                    source,
                    metric_type
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cve_id,
                    version,
                    score,
                    severity,
                    data.get("vectorString"),
                    metric.get("source"),
                    metric.get("type")
                )
            )

            count += 1

    return count


def import_references(connection, cve_id, references):

    connection.execute(
        """
        DELETE FROM vulnerability_references
        WHERE cve_id = ?
        """,
        (cve_id,)
    )

    count = 0

    for reference in references:

        url = reference.get("url")

        if not url:

            continue

        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO vulnerability_references (
                cve_id,
                url,
                tags
            )
            VALUES (?, ?, ?)
            """,
            (
                cve_id,
                url,
                json.dumps(reference.get("tags", []))
            )
        )

        count += cursor.rowcount

    return count


def import_cve(connection, cve):

    cve_id = cve.get("id", "")

    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):

        raise ValueError("Invalid CVE identifier")

    existing = connection.execute(
        """
        SELECT modified_at
        FROM vulnerabilities
        WHERE cve_id = ?
        """,
        (cve_id,)
    ).fetchone()

    modified = cve.get("lastModified")

    if existing and existing[0] and modified:

        if existing[0] > modified:

            return None

    connection.execute(
        """
        INSERT INTO vulnerabilities (
            cve_id,
            description,
            published_at,
            modified_at,
            vulnerability_status,
            source
        )
        VALUES (?, ?, ?, ?, ?, ?)

        ON CONFLICT(cve_id) DO UPDATE SET
            description = excluded.description,
            published_at = excluded.published_at,
            modified_at = excluded.modified_at,
            vulnerability_status =
                excluded.vulnerability_status,
            source = excluded.source
        """,
        (
            cve_id,
            get_description(cve),
            cve.get("published"),
            modified,
            cve.get("vulnStatus"),
            "NVD"
        )
    )

    metrics = import_metrics(
        connection,
        cve_id,
        cve.get("metrics", {})
    )

    references = import_references(
        connection,
        cve_id,
        cve.get("references", [])
    )

    return metrics, references


def import_feed(path):

    checksum = calculate_sha256(path)

    data = load_feed(path)

    if not isinstance(data, dict):

        raise ValueError("Invalid NVD feed structure")

    if data.get("version") != "2.0":

        raise ValueError("Expected NVD JSON version 2.0")

    records = data.get("vulnerabilities")

    if not isinstance(records, list):

        raise ValueError("Missing vulnerabilities array")

    connection = connect_database()

    imported = 0
    skipped = 0
    metric_count = 0
    reference_count = 0

    try:

        previous = connection.execute(
            """
            SELECT id FROM feed_metadata
            WHERE sha256 = ?
            AND status = 'success'
            """,
            (checksum,)
        ).fetchone()

        if previous:

            print("[+] Identical feed already imported")

            return

        print(f"[*] Importing: {path.name}")
        print(f"[*] Records available: {len(records)}")

        with connection:

            for index, record in enumerate(records, 1):

                result = import_cve(
                    connection,
                    record.get("cve", {})
                )

                if result is None:

                    skipped += 1

                    continue

                metrics, references = result

                imported += 1

                metric_count += metrics

                reference_count += references

                if index % 1000 == 0:

                    print(
                        f"[*] Processed {index}/{len(records)}"
                    )

            connection.execute(
                """
                INSERT INTO feed_metadata (
                    feed_name,
                    source_file,
                    sha256,
                    imported_at,
                    record_count,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "NVD JSON 2.0",
                    str(path.resolve()),
                    checksum,
                    utc_now(),
                    imported,
                    "success"
                )
            )

        print()
        print("========== IMPORT SUMMARY ==========")
        print(f"Records imported : {imported}")
        print(f"Records skipped  : {skipped}")
        print(f"CVSS metrics     : {metric_count}")
        print(f"References       : {reference_count}")
        print(f"SHA256           : {checksum}")
        print("====================================")

    finally:

        connection.close()


def main():

    parser = argparse.ArgumentParser(
        description="Nethunt Offline NVD Importer"
    )

    parser.add_argument(
        "feed",
        help="Path to NVD JSON or JSON.GZ feed"
    )

    args = parser.parse_args()

    path = Path(args.feed)

    if not path.is_file():

        print("[-] Feed file not found", file=sys.stderr)

        return 1

    try:

        import_feed(path)

        return 0

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        sqlite3.Error
    ) as error:

        print(f"[-] Import failed: {error}", file=sys.stderr)

        return 1


if __name__ == "__main__":

    sys.exit(main())
