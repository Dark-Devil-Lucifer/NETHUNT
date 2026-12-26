#!/usr/bin/env python3

"""
NETHUNT - Configuration Evidence Importer
Author: Ajay Chouhan

Preserves published NVD configuration evidence.
Does not establish host vulnerability applicability.
"""

import argparse
import gzip
import hashlib
import json
import sqlite3
import sys
import zipfile

from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent

DB = ROOT / "database" / "nethunt.db"

FEEDS = ROOT / "database" / "feeds" / "nvd"


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def checksum(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1048576), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def load_feed(path):

    name = path.name.lower()

    if name.endswith(".json.zip"):

        with zipfile.ZipFile(path) as archive:

            members = [
                item for item in archive.infolist()
                if not item.is_dir()
                and item.filename.lower().endswith(".json")
            ]

            if len(members) != 1:
                raise ValueError(
                    "Expected exactly one JSON member"
                )

            if members[0].file_size > 4 * 1024 ** 3:
                raise ValueError("Feed exceeds size limit")

            with archive.open(members[0]) as file:
                return json.load(file)

    if name.endswith(".json.gz"):

        with gzip.open(
            path, "rt", encoding="utf-8"
        ) as file:
            return json.load(file)

    if name.endswith(".json"):

        with path.open(encoding="utf-8") as file:
            return json.load(file)

    raise ValueError("Unsupported feed format")


def count_nodes(nodes):

    node_count = 0
    match_count = 0

    for node in nodes:

        node_count += 1

        match_count += len(
            node.get("cpeMatch", [])
        )

        children = (
            node.get("children", [])
            + node.get("nodes", [])
        )

        child_nodes, child_matches = count_nodes(
            children
        )

        node_count += child_nodes
        match_count += child_matches

    return node_count, match_count


def configuration_stats(configurations):

    nodes = 0
    matches = 0

    for configuration in configurations:

        node_count, match_count = count_nodes(
            configuration.get("nodes", [])
        )

        nodes += node_count
        matches += match_count

    return nodes, matches


def import_feed(connection, path):

    digest = checksum(path)

    existing = connection.execute(
        """
        SELECT id
        FROM configuration_imports
        WHERE sha256 = ?
        """,
        (digest,)
    ).fetchone()

    if existing:

        print(f"[+] Already imported: {path.name}")

        return

    print(f"\n[*] Loading: {path.name}")

    data = load_feed(path)

    if data.get("version") != "2.0":
        raise ValueError("Expected NVD JSON 2.0")

    records = data.get("vulnerabilities")

    if not isinstance(records, list):
        raise ValueError("Invalid vulnerability records")

    configured = 0
    unconfigured = 0
    skipped = 0

    imported_at = utc_now()

    with connection:

        for index, record in enumerate(records, 1):

            cve = record.get("cve", {})

            cve_id = cve.get("id")

            modified = cve.get("lastModified")

            parent = connection.execute(
                """
                SELECT modified_at
                FROM vulnerabilities
                WHERE cve_id = ?
                """,
                (cve_id,)
            ).fetchone()

            # Preserve consistency with the imported
            # vulnerability record.
            if parent is None or parent[0] != modified:

                skipped += 1

                continue

            configurations = cve.get(
                "configurations", []
            )

            if not isinstance(configurations, list):

                raise ValueError(
                    f"Invalid configurations: {cve_id}"
                )

            nodes, matches = configuration_stats(
                configurations
            )

            payload = json.dumps(
                configurations,
                ensure_ascii=False,
                separators=(",", ":")
            )

            connection.execute(
                """
                INSERT INTO cve_configurations (
                    cve_id,
                    configurations_json,
                    configuration_count,
                    node_count,
                    cpe_match_count,
                    source_modified_at,
                    source_file,
                    imported_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(cve_id) DO UPDATE SET
                    configurations_json =
                        excluded.configurations_json,
                    configuration_count =
                        excluded.configuration_count,
                    node_count =
                        excluded.node_count,
                    cpe_match_count =
                        excluded.cpe_match_count,
                    source_modified_at =
                        excluded.source_modified_at,
                    source_file =
                        excluded.source_file,
                    imported_at =
                        excluded.imported_at
                """,
                (
                    cve_id,
                    payload,
                    len(configurations),
                    nodes,
                    matches,
                    modified,
                    str(path.resolve()),
                    imported_at
                )
            )

            if configurations:
                configured += 1
            else:
                unconfigured += 1

            if index % 5000 == 0:

                print(
                    f"[*] Processed "
                    f"{index}/{len(records)}"
                )

        connection.execute(
            """
            INSERT INTO configuration_imports (
                source_file,
                sha256,
                imported_at,
                records_processed,
                records_configured,
                records_unconfigured,
                records_skipped
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(path.resolve()),
                digest,
                imported_at,
                configured + unconfigured,
                configured,
                unconfigured,
                skipped
            )
        )

    print("\n========== IMPORT SUMMARY ==========")
    print(f"Feed          : {path.name}")
    print(f"Configured    : {configured}")
    print(f"Unconfigured  : {unconfigured}")
    print(f"Skipped       : {skipped}")
    print("====================================")


def statistics(connection):

    result = connection.execute(
        """
        SELECT
            COUNT(*) AS total,
            COALESCE(SUM(
                configuration_count > 0
            ), 0),
            COALESCE(SUM(
                configuration_count = 0
            ), 0),
            COALESCE(SUM(node_count), 0),
            COALESCE(SUM(cpe_match_count), 0)
        FROM cve_configurations
        """
    ).fetchone()

    print("\n========== CONFIGURATION INTELLIGENCE ==========")
    print(f"Total records         : {result[0]}")
    print(f"With configurations   : {result[1]}")
    print(f"Without configurations: {result[2]}")
    print(f"Configuration nodes   : {result[3]}")
    print(f"CPE match entries     : {result[4]}")
    print("================================================")


def main():

    parser = argparse.ArgumentParser(
        description="Nethunt Configuration Evidence Importer"
    )

    parser.add_argument(
        "feeds",
        nargs="*",
        type=Path
    )

    parser.add_argument(
        "--stats",
        action="store_true"
    )

    args = parser.parse_args()

    if not args.feeds and not args.stats:
        parser.error("Provide feeds or --stats")

    if not DB.is_file():

        print("[-] Database not found")

        return 1

    connection = None

    try:

        connection = sqlite3.connect(DB)

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        for path in args.feeds:

            if not path.is_file():
                raise FileNotFoundError(path)

            import_feed(connection, path)

        statistics(connection)

        return 0

    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        RuntimeError,
        sqlite3.Error,
        zipfile.BadZipFile
    ) as error:

        print(f"[-] {error}", file=sys.stderr)

        return 1

    finally:

        if connection is not None:
            connection.close()


if __name__ == "__main__":
    sys.exit(main())
