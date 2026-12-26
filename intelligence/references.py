#!/usr/bin/env python3

"""
NETHUNT - Security Reference Intelligence
Author: Ajay Chouhan
"""

import argparse
import json
import re
import sqlite3
import sys

from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent.parent
DB = ROOT / "database" / "nethunt.db"

CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")

CATEGORY_MAP = {
    "Vendor Advisory": "vendor_advisory",
    "Patch": "security_patch",
    "Third Party Advisory": "third_party_advisory",
    "VDB Entry": "vulnerability_database",
    "Release Notes": "release_notes",
    "Mitigation": "mitigation",
    "US Government Resource": "government_resource",
    "Technical Description": "technical_documentation",
    "Issue Tracking": "issue_tracking",
    "Mailing List": "mailing_list",
    "Product": "product_information",
    "Press/Media Coverage": "media"
}

REMEDIATION_CATEGORIES = {
    "vendor_advisory",
    "security_patch",
    "release_notes",
    "mitigation",
    "government_resource"
}


def connect_database():

    if not DB.is_file():

        raise FileNotFoundError(DB)

    connection = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row

    return connection


def parse_tags(raw):

    if not raw:

        return []

    try:

        tags = json.loads(raw)

        if not isinstance(tags, list):

            return []

        return sorted({
            tag for tag in tags
            if isinstance(tag, str)
        })

    except (ValueError, TypeError):

        return []


def inspect_url(url):

    try:

        parsed = urlsplit(url)

        valid = (
            parsed.scheme.lower() in ("http", "https")
            and bool(parsed.hostname)
            and parsed.username is None
            and parsed.password is None
            and not any(c.isspace() for c in url)
        )

        return {
            "valid": valid,
            "domain": parsed.hostname if valid else None,
            "scheme": parsed.scheme.lower(),
            "network_verified": False
        }

    except (ValueError, TypeError):

        return {
            "valid": False,
            "domain": None,
            "scheme": None,
            "network_verified": False
        }


def classify_reference(url, raw_tags):

    tags = parse_tags(raw_tags)

    url_info = inspect_url(url)

    categories = sorted({
        CATEGORY_MAP[tag]
        for tag in tags
        if tag in CATEGORY_MAP
    })

    flags = []

    if "Broken Link" in tags:

        flags.append("reported_broken")

    if "URL Repurposed" in tags:

        flags.append("reported_repurposed")

    if "Permissions Required" in tags:

        flags.append("restricted_access")

    if "Not Applicable" in tags:

        flags.append("reported_not_applicable")

    if not url_info["valid"]:

        flags.append("invalid_url")

    if not categories:

        categories = ["unclassified"]

    excluded = {
        "reported_broken",
        "reported_repurposed",
        "reported_not_applicable",
        "invalid_url"
    }

    remediation_candidate = (
        bool(
            set(categories)
            & REMEDIATION_CATEGORIES
        )
        and not bool(set(flags) & excluded)
        and "Exploit" not in tags
    )

    return {
        "url": url,
        "domain": url_info["domain"],
        "url_valid": url_info["valid"],
        "network_verified": False,
        "categories": categories,
        "flags": flags,
        "remediation_candidate": remediation_candidate,
        "classification_source": "NVD reference metadata"
    }


def lookup(connection, cve_id, remediation_only=False):

    exists = connection.execute(
        """
        SELECT 1
        FROM vulnerabilities
        WHERE cve_id = ?
        """,
        (cve_id,)
    ).fetchone()

    if exists is None:

        return None

    rows = connection.execute(
        """
        SELECT url, tags
        FROM vulnerability_references
        WHERE cve_id = ?
        ORDER BY url
        """,
        (cve_id,)
    )

    references = []

    seen = set()

    for row in rows:

        tags = parse_tags(row["tags"])

        # Keep this interface focused on defensive
        # documentation and remediation sources.
        if "Exploit" in tags:

            continue

        reference = classify_reference(
            row["url"],
            row["tags"]
        )

        if not reference["url_valid"]:

            continue

        if reference["url"] in seen:

            continue

        seen.add(reference["url"])

        if remediation_only:

            if not reference["remediation_candidate"]:

                continue

        references.append(reference)

    references.sort(
        key=lambda item: (
            not item["remediation_candidate"],
            item["domain"] or "",
            item["url"]
        )
    )

    return {
        "cve_id": cve_id,
        "reference_count": len(references),
        "remediation_only": remediation_only,
        "references": references,
        "network_access_performed": False,
        "notice": (
            "Classification uses stored metadata. "
            "URL availability, content authenticity "
            "and host applicability are not verified."
        )
    }


def statistics(connection):

    summary = connection.execute(
        """
        SELECT
            COUNT(*) AS total_references,

            COUNT(DISTINCT url) AS unique_urls,

            COALESCE(SUM(
                CASE
                    WHEN tags IS NULL OR tags = '[]'
                    THEN 1
                    ELSE 0
                END
            ), 0) AS untagged_references

        FROM vulnerability_references
        """
    ).fetchone()

    result = dict(summary)

    result["tagged_references"] = (
        result["total_references"]
        - result["untagged_references"]
    )

    result["category_counts"] = {}

    for tag, category in CATEGORY_MAP.items():

        count = connection.execute(
            """
            SELECT COUNT(*)
            FROM vulnerability_references r
            WHERE EXISTS (
                SELECT 1
                FROM json_each(
                    CASE
                        WHEN json_valid(r.tags)
                        THEN r.tags
                        ELSE '[]'
                    END
                ) j
                WHERE j.value = ?
            )
            """,
            (tag,)
        ).fetchone()[0]

        result["category_counts"][category] = count

    result["network_access_performed"] = False

    result["notice"] = (
        "Category counts overlap because a reference "
        "may contain multiple tags."
    )

    return result


def display(result):

    print("=" * 72)
    print("NETHUNT - SECURITY REFERENCE INTELLIGENCE")
    print("=" * 72)

    for key, value in result.items():

        label = key.replace("_", " ").title()

        if key == "references":

            print("\n========== REFERENCES ==========")

            for reference in value:

                print(
                    "Categories : "
                    + ", ".join(reference["categories"])
                )

                print(
                    f"Domain     : {reference['domain']}"
                )

                print(
                    f"URL        : {reference['url']}"
                )

                print(
                    "Remediation: "
                    f"{reference['remediation_candidate']}"
                )

                if reference["flags"]:

                    print(
                        "Flags      : "
                        + ", ".join(reference["flags"])
                    )

                print("-" * 72)

        elif isinstance(value, (dict, list)):

            print(f"\n{label}:")

            print(json.dumps(value, indent=4))

        else:

            print(f"{label:25}: {value}")


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Security Reference Intelligence"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    stats = commands.add_parser("stats")

    stats.add_argument(
        "--json",
        action="store_true"
    )

    query = commands.add_parser("lookup")

    query.add_argument("cve")

    query.add_argument(
        "--remediation-only",
        action="store_true"
    )

    query.add_argument(
        "--json",
        action="store_true"
    )

    args = parser.parse_args()

    connection = None

    try:

        connection = connect_database()

        if args.command == "stats":

            result = statistics(connection)

        else:

            cve_id = args.cve.upper()

            if not CVE_PATTERN.fullmatch(cve_id):

                raise ValueError(
                    "Invalid CVE identifier"
                )

            result = lookup(
                connection,
                cve_id,
                args.remediation_only
            )

            if result is None:

                print(
                    "[-] CVE not found locally",
                    file=sys.stderr
                )

                return 2

        if args.json:

            print(json.dumps(
                result,
                indent=4,
                ensure_ascii=False
            ))

        else:

            display(result)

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
