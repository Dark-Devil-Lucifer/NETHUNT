#!/usr/bin/env python3

"""
NETHUNT - Consolidated Vulnerability Dossier
Author: Ajay Chouhan
"""

import argparse
import json
import re
import sqlite3
import sys

from datetime import datetime, timezone

from applicability import review
from references import lookup
from engine import connect_database


CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}")


def summarize_metrics(metrics):

    valid = [
        metric for metric in metrics
        if isinstance(
            metric.get("score"), (int, float)
        )
        and 0 <= metric["score"] <= 10
    ]

    if not valid:

        return {
            "available": False,
            "metric_count": 0,
            "maximum_published_score": None,
            "minimum_published_score": None
        }

    scores = [
        metric["score"]
        for metric in valid
    ]

    return {
        "available": True,
        "metric_count": len(valid),
        "maximum_published_score": max(scores),
        "minimum_published_score": min(scores),
        "scoring_versions": sorted({
            metric["cvss_version"]
            for metric in valid
        }),
        "notice": (
            "Published CVSS scores describe "
            "vulnerability severity, not verified "
            "host-specific risk."
        )
    }


def summarize_references(reference_data):

    references = (
        reference_data.get("references", [])
        if reference_data else []
    )

    remediation = [
        item for item in references
        if item["remediation_candidate"]
    ]

    categories = {}

    for reference in references:

        for category in reference["categories"]:

            categories[category] = (
                categories.get(category, 0) + 1
            )

    return {
        "reference_count": len(references),
        "remediation_reference_count": len(remediation),
        "category_counts": categories,
        "network_verified": False,
        "remediation_references": remediation
    }


def summarize_vendor(records):

    vendors = sorted({
        item["vendor"]
        for item in records
    })

    packages = sorted({
        item["package_name"]
        for item in records
    })

    return {
        "available": bool(records),
        "record_count": len(records),
        "vendors": vendors,
        "packages": packages,
        "host_package_status": "not_assessed"
    }


def evidence_quality(
    evidence,
    metrics,
    references,
    vendor
):

    indicators = {
        "nvd_record_available":
            evidence["vulnerability"] is not None,

        "cvss_metrics_available":
            metrics["available"],

        "structured_configuration_available":
            evidence["configuration_status"]
            == "available",

        "vendor_records_available":
            vendor["available"],

        "remediation_references_available":
            references["remediation_reference_count"] > 0,

        "kev_record_available":
            evidence["kev_record"] is not None
    }

    return {
        "indicators": indicators,
        "available_indicators": sum(
            indicators.values()
        ),
        "total_indicators": len(indicators),
        "host_applicability_verified": False,
        "notice": (
            "Evidence availability is not a "
            "confidence score or vulnerability "
            "confirmation."
        )
    }


def build_dossier(connection, cve_id):

    evidence = review(connection, cve_id)

    if evidence is None:

        return None

    reference_data = lookup(
        connection,
        cve_id,
        remediation_only=False
    )

    metrics = summarize_metrics(
        evidence["cvss_metrics"]
    )

    references = summarize_references(
        reference_data
    )

    vendor = summarize_vendor(
        evidence["vendor_records"]
    )

    quality = evidence_quality(
        evidence,
        metrics,
        references,
        vendor
    )

    vulnerability = (
        evidence["vulnerability"] or {}
    )

    kev = evidence["kev_record"]

    remediation = []

    if kev and kev.get("required_action"):

        remediation.append({
            "source": "CISA KEV",
            "action": kev["required_action"]
        })

    remediation.append({
        "source": "NETHUNT verification guidance",
        "action": (
            "Review official vendor advisories "
            "and verify installed package versions "
            "and security updates."
        )
    })

    return {
        "schema_version": "1.0",

        "cve_id": cve_id,

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "description": vulnerability.get(
            "description"
        ),

        "published_at": vulnerability.get(
            "published_at"
        ),

        "modified_at": vulnerability.get(
            "modified_at"
        ),

        "assessment_status": "not_assessed",

        "configuration_status":
            evidence["configuration_status"],

        "severity_summary": metrics,

        "cvss_metrics": evidence["cvss_metrics"],

        "reference_summary": references,

        "vendor_summary": vendor,

        "vendor_records": evidence["vendor_records"],

        "remediation_guidance": remediation,

        "evidence_quality": quality,

        "verification_requirements":
            evidence["verification_requirements"],

        "limitations": evidence["warnings"],

        "network_access_performed": False
    }


def display(dossier):

    print("=" * 72)
    print("NETHUNT - VULNERABILITY DOSSIER")
    print("=" * 72)

    print(f"CVE ID      : {dossier['cve_id']}")

    print(
        f"Assessment  : "
        f"{dossier['assessment_status']}"
    )

    print(
        f"Configuration: "
        f"{dossier['configuration_status']}"
    )

    print("\n========== DESCRIPTION ==========")

    print(
        dossier["description"]
        or "No local NVD description available"
    )

    print("\n========== SEVERITY ==========")

    for key, value in (
        dossier["severity_summary"].items()
    ):

        print(f"{key}: {value}")

    print("\n========== EVIDENCE AVAILABILITY ==========")

    for key, value in (
        dossier["evidence_quality"]["indicators"].items()
    ):

        print(f"{key}: {value}")

    print("\n========== REMEDIATION ==========")

    for item in dossier["remediation_guidance"]:

        print(f"[{item['source']}]")

        print(item["action"])

    print("\n========== LIMITATIONS ==========")

    for item in dossier["limitations"]:

        print(f"[!] {item}")


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Vulnerability Dossier"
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

    if not CVE_PATTERN.fullmatch(cve_id):

        print(
            "[-] Invalid CVE identifier",
            file=sys.stderr
        )

        return 1

    connection = None

    try:

        connection = connect_database()

        dossier = build_dossier(
            connection,
            cve_id
        )

        if dossier is None:

            print(
                "[-] No local evidence available",
                file=sys.stderr
            )

            return 2

        if args.json:

            print(json.dumps(
                dossier,
                indent=4,
                ensure_ascii=False
            ))

        else:

            display(dossier)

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
