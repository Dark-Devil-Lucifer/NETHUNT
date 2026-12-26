#!/usr/bin/env python3

"""
NETHUNT - Vulnerability Applicability Evidence Review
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


def connect_database():

    connection = sqlite3.connect(
        DB.as_uri() + "?mode=ro",
        uri=True
    )

    connection.row_factory = sqlite3.Row

    return connection


def fetch_one(connection, query, parameters):

    row = connection.execute(
        query,
        parameters
    ).fetchone()

    return dict(row) if row else None


def fetch_all(connection, query, parameters):

    return [
        dict(row)
        for row in connection.execute(
            query,
            parameters
        ).fetchall()
    ]


def review(connection, cve_id):

    vulnerability = fetch_one(
        connection,
        """
        SELECT *
        FROM vulnerabilities
        WHERE cve_id = ?
        """,
        (cve_id,)
    )

    configuration = fetch_one(
        connection,
        """
        SELECT *
        FROM cve_configurations
        WHERE cve_id = ?
        """,
        (cve_id,)
    )

    metrics = fetch_all(
        connection,
        """
        SELECT
            cvss_version,
            score,
            severity,
            vector,
            source,
            metric_type
        FROM cvss_metrics
        WHERE cve_id = ?
        ORDER BY cvss_version DESC, score DESC
        """,
        (cve_id,)
    )

    references = fetch_all(
        connection,
        """
        SELECT url, tags
        FROM vulnerability_references
        WHERE cve_id = ?
        """,
        (cve_id,)
    )

    vendor_records = fetch_all(
        connection,
        """
        SELECT
            vendor,
            package_name,
            release_name,
            security_status,
            fixed_version,
            urgency,
            advisory_url
        FROM vendor_package_status
        WHERE cve_id = ?
        """,
        (cve_id,)
    )

    kev = fetch_one(
        connection,
        """
        SELECT
            cve_id,
            required_action,
            date_added,
            due_date
        FROM known_exploited
        WHERE cve_id = ?
        """,
        (cve_id,)
    )

    if not any((
        vulnerability,
        configuration,
        vendor_records,
        kev
    )):

        return None

    warnings = []

    configuration_status = "unavailable"

    if configuration:

        configuration["configurations"] = json.loads(
            configuration.pop("configurations_json")
        )

        if (
            vulnerability
            and configuration["source_modified_at"]
            != vulnerability["modified_at"]
        ):

            configuration_status = "stale"

            warnings.append(
                "Configuration revision differs "
                "from the vulnerability record."
            )

        elif configuration["configuration_count"] > 0:

            configuration_status = "available"

        else:

            configuration_status = "not_published"

    if vulnerability is None:

        warnings.append(
            "CVE is absent from the local NVD database."
        )

    if configuration_status != "available":

        warnings.append(
            "Current structured applicability "
            "evidence is unavailable."
        )

    if not vendor_records:

        warnings.append(
            "No local vendor package records found."
        )

    warnings.extend([
        "Local NVD coverage is limited.",
        "Debian package status does not establish "
        "Kali Linux package status.",
        "Published CVSS metrics do not establish "
        "host applicability.",
        "KEV catalog status does not establish "
        "host vulnerability."
    ])

    return {
        "cve_id": cve_id,
        "assessment_status": "not_assessed",
        "configuration_status": configuration_status,
        "vulnerability": vulnerability,
        "configuration": configuration,
        "cvss_metrics": metrics,
        "references": references,
        "vendor_records": vendor_records,
        "kev_record": kev,
        "warnings": warnings,
        "verification_requirements": [
            "Verify the installed product identity.",
            "Verify the installed software version.",
            "Verify the operating system and release.",
            "Review vendor security patch information.",
            "Review all published configuration conditions.",
            "Document independent applicability evidence."
        ]
    }


def display(result):

    print("=" * 72)
    print("NETHUNT - APPLICABILITY EVIDENCE REVIEW")
    print("=" * 72)

    print(f"CVE ID        : {result['cve_id']}")

    print(
        "Assessment    : "
        f"{result['assessment_status']}"
    )

    print(
        "Configuration : "
        f"{result['configuration_status']}"
    )

    vulnerability = result["vulnerability"]

    if vulnerability:

        print("\n========== DESCRIPTION ==========")

        print(vulnerability.get("description"))

    print("\n========== CVSS METRICS ==========")

    for metric in result["cvss_metrics"]:

        print(
            f"CVSS {metric['cvss_version']} | "
            f"{metric['score']} | "
            f"{metric['severity']} | "
            f"{metric['source']}"
        )

    print("\n========== VENDOR RECORDS ==========")

    for record in result["vendor_records"]:

        print(
            f"{record['vendor']} | "
            f"{record['package_name']} | "
            f"{record['release_name']} | "
            f"{record['security_status']} | "
            f"Fixed: {record['fixed_version']}"
        )

    print("\n========== REMEDIATION ==========")

    if result["kev_record"]:

        print(
            result["kev_record"]["required_action"]
        )

    else:

        print(
            "Review official vendor security advisories."
        )

    print("\n========== VERIFICATION REQUIRED ==========")

    for item in result["verification_requirements"]:

        print(f" - {item}")

    print("\n========== ASSESSMENT LIMITATIONS ==========")

    for warning in result["warnings"]:

        print(f"[!] {warning}")


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Applicability Evidence Review"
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

        print(
            "[-] Invalid CVE identifier",
            file=sys.stderr
        )

        return 1

    connection = None

    try:

        connection = connect_database()

        result = review(connection, cve_id)

        if result is None:

            print(
                "[-] No local evidence available",
                file=sys.stderr
            )

            return 2

        if args.json:

            print(
                json.dumps(
                    result,
                    indent=4,
                    ensure_ascii=False
                )
            )

        else:

            display(result)

        return 0

    except (
        OSError,
        ValueError,
        sqlite3.Error
    ) as error:

        print(
            f"[-] {error}",
            file=sys.stderr
        )

        return 1

    finally:

        if connection is not None:
            connection.close()


if __name__ == "__main__":

    sys.exit(main())

