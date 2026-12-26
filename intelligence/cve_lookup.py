
#!/usr/bin/env python3

"""
NETHUNT - Online CVE Lookup Engine
Author: Ajay Chouhan
Version: 2.0.0
"""

import argparse
import json
import os
import re
import sys
import time

from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


NVD_API = (
    "https://services.nvd.nist.gov"
    "/rest/json/cves/2.0"
)

API_TIMEOUT = 30
MAX_RETRIES = 2
MAX_PAGES = 10

API_KEY = os.environ.get("NVD_API_KEY", "")

REQUEST_INTERVAL = 0.7 if API_KEY else 6.1

LAST_REQUEST = 0.0

CACHE = {}

CVE_PATTERN = re.compile(
    r"CVE-\d{4}-\d{4,}"
)

SAFE_CPE_FIELD = re.compile(
    r"[A-Za-z0-9._+-]+"
)


class LookupError(Exception):

    pass


def timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()


def log(message):

    print(message, flush=True)


def build_cpe(identity):

    vendor = identity.get("vendor")
    product = identity.get("product")
    version = identity.get("version")

    if not all(
        isinstance(value, str)
        and SAFE_CPE_FIELD.fullmatch(value)
        for value in (vendor, product, version)
    ):

        return None

    return (
        f"cpe:2.3:a:{vendor}:{product}:"
        f"{version}:*:*:*:*:*:*:*"
    )


def rate_limit():

    global LAST_REQUEST

    elapsed = time.monotonic() - LAST_REQUEST

    if elapsed < REQUEST_INTERVAL:

        time.sleep(
            REQUEST_INTERVAL - elapsed
        )

    LAST_REQUEST = time.monotonic()


def request_nvd(parameters):

    url = NVD_API + "?" + urlencode(parameters)

    headers = {
        "User-Agent": "NETHUNT/2.0",
        "Accept": "application/json"
    }

    if API_KEY:

        headers["apiKey"] = API_KEY

    for attempt in range(MAX_RETRIES + 1):

        rate_limit()

        request = Request(
            url,
            headers=headers
        )

        try:

            with urlopen(
                request,
                timeout=API_TIMEOUT
            ) as response:

                raw = response.read(
                    32 * 1024 * 1024 + 1
                )

                if len(raw) > 32 * 1024 * 1024:

                    raise LookupError(
                        "API response exceeds size limit"
                    )

                data = json.loads(raw)

                if not isinstance(data, dict):

                    raise LookupError(
                        "Invalid API response"
                    )

                if not isinstance(
                    data.get("vulnerabilities"),
                    list
                ):

                    raise LookupError(
                        "Missing vulnerability records"
                    )

                return data

        except HTTPError as error:

            retryable = error.code in (
                429, 500, 502, 503, 504
            )

            if not retryable:

                raise LookupError(
                    f"NVD HTTP error {error.code}"
                ) from error

            if attempt == MAX_RETRIES:

                raise LookupError(
                    f"NVD HTTP error {error.code}"
                ) from error

            delay = min(
                60,
                10 * (2 ** attempt)
            )

            retry_after = error.headers.get(
                "Retry-After"
            )

            if retry_after and retry_after.isdigit():

                delay = min(
                    120,
                    max(delay, int(retry_after))
                )

            log(
                f"[!] NVD temporarily unavailable. "
                f"Retrying in {delay}s"
            )

            time.sleep(delay)

        except (
            URLError,
            TimeoutError,
            OSError
        ) as error:

            if attempt == MAX_RETRIES:

                raise LookupError(
                    f"Network request failed: {error}"
                ) from error

            time.sleep(
                5 * (2 ** attempt)
            )

        except (
            json.JSONDecodeError,
            UnicodeError
        ) as error:

            raise LookupError(
                "Invalid JSON response"
            ) from error

    raise LookupError("Request failed")


def normalize_cve(record):

    cve = record.get("cve", {})

    cve_id = cve.get("id", "")

    if not CVE_PATTERN.fullmatch(cve_id):

        return None

    status = cve.get("vulnStatus")

    if status == "Rejected":

        return None

    return {
        "cve_id": cve_id,
        "source": "NVD",
        "record_status": status,
        "published_at": cve.get("published"),
        "modified_at": cve.get("lastModified"),
        "reference": (
            "https://nvd.nist.gov/vuln/detail/"
            + cve_id
        ),
        "applicability": "potentially_affected",
        "host_verified": False
    }


def lookup_cpe(cpe):

    if cpe in CACHE:

        return CACHE[cpe]

    records = {}

    start_index = 0
    pages = 0

    while pages < MAX_PAGES:

        data = request_nvd({
            "cpeName": cpe,
            "isVulnerable": "",
            "startIndex": start_index,
            "resultsPerPage": 200
        })

        total = data.get("totalResults")

        if not isinstance(total, int) or total < 0:

            raise LookupError(
                "Invalid API result count"
            )

        vulnerabilities = data["vulnerabilities"]

        for record in vulnerabilities:

            normalized = normalize_cve(record)

            if normalized:

                records[
                    normalized["cve_id"]
                ] = normalized

        pages += 1

        start_index += len(vulnerabilities)

        if start_index >= total:

            result = {
                "status": (
                    "matched"
                    if records
                    else "no_matches"
                ),
                "cpe": cpe,
                "records": sorted(
                    records.values(),
                    key=lambda item: item["cve_id"]
                ),
                "complete": True,
                "pages": pages,
                "checked_at": timestamp()
            }

            CACHE[cpe] = result

            return result

        if not vulnerabilities:

            raise LookupError(
                "Incomplete paginated response"
            )

    return {
        "status": "partial",
        "cpe": cpe,
        "records": sorted(
            records.values(),
            key=lambda item: item["cve_id"]
        ),
        "complete": False,
        "pages": pages,
        "checked_at": timestamp()
    }


def lookup_service(service):

    lookup = service.get(
        "lookup_identity", {}
    )

    result = {
        "status": "pending",
        "source": "NVD",
        "queries": [],
        "records": [],
        "errors": [],
        "checked_at": timestamp(),
        "host_verified": False
    }

    if not lookup.get("eligible"):

        result["status"] = "not_eligible"

        result["errors"] = lookup.get(
            "reasons", []
        )

        return result

    cpes = set()

    for identity in lookup.get("identities", []):

        cpe = build_cpe(identity)

        if cpe:

            cpes.add(cpe)

    if not cpes:

        result["status"] = "identity_unavailable"

        return result

    records = {}
    successful_queries = 0
    incomplete = False

    for cpe in sorted(cpes):

        try:

            response = lookup_cpe(cpe)

            successful_queries += 1

            result["queries"].append({
                "cpe": cpe,
                "status": response["status"],
                "complete": response["complete"]
            })

            if not response["complete"]:

                incomplete = True

            for record in response["records"]:

                records[
                    record["cve_id"]
                ] = record

        except LookupError as error:

            result["errors"].append(
                str(error)
            )

            result["queries"].append({
                "cpe": cpe,
                "status": "failed"
            })

    result["records"] = sorted(
        records.values(),
        key=lambda item: item["cve_id"]
    )

    if successful_queries == 0:

        result["status"] = "lookup_failed"

    elif result["errors"] or incomplete:

        result["status"] = "partial"

    elif records:

        result["status"] = "matched"

    else:

        result["status"] = "no_matches"

    return result


def display_result(service, result):

    port = service.get("port")
    protocol = service.get("protocol")

    product = service.get("product") or "Unknown"

    version = (
        service.get("version", {}).get("raw")
        or "Unknown"
    )

    log(
        f"\n[*] {port}/{protocol} "
        f"- {product} {version}"
    )

    status = result["status"]

    if result["records"]:

        for record in result["records"]:

            log(
                f"    [CVE] {record['cve_id']}"
            )

        log(
            f"    [+] {len(result['records'])} "
            "potential version matches"
        )

    elif status == "no_matches":

        log(
            "    [-] No matching NVD records"
        )

    elif status == "not_eligible":

        log(
            "    [SKIP] Insufficient fingerprint evidence"
        )

    elif status == "identity_unavailable":

        log(
            "    [SKIP] Application CPE unavailable"
        )

    if status in ("lookup_failed", "partial"):

        log(
            f"    [!] Lookup status: {status}"
        )

        for error in result["errors"]:

            log(f"    [!] {error}")


def process_inventory(inventory_path):

    inventory = json.loads(
        inventory_path.read_text(
            encoding="utf-8"
        )
    )

    services = inventory.get("services")

    if not isinstance(services, list):

        raise ValueError(
            "Invalid service inventory"
        )

    unique_cves = set()

    summary = {
        "services": len(services),
        "matched_services": 0,
        "no_matches": 0,
        "skipped": 0,
        "failed": 0,
        "partial": 0,
        "unique_cves": 0
    }

    for service in services:

        result = lookup_service(service)

        service["cve_lookup"] = result

        service["cve_ids"] = [
            record["cve_id"]
            for record in result["records"]
        ]

        service.setdefault(
            "lookup_identity", {}
        )["lookup_status"] = result["status"]

        service["vulnerability_status"] = (
            "potential_matches"
            if service["cve_ids"]
            else "not_confirmed"
        )

        unique_cves.update(
            service["cve_ids"]
        )

        status = result["status"]

        if status == "matched":

            summary["matched_services"] += 1

        elif status == "no_matches":

            summary["no_matches"] += 1

        elif status == "lookup_failed":

            summary["failed"] += 1

        elif status == "partial":

            summary["partial"] += 1

        else:

            summary["skipped"] += 1

        display_result(service, result)

    summary["unique_cves"] = len(unique_cves)

    inventory["cve_summary"] = summary

    inventory["cve_lookup_metadata"] = {
        "provider": "NVD",
        "checked_at": timestamp(),
        "host_applicability_verified": False,
        "offline_database_used": False
    }

    temporary = inventory_path.with_name(
        inventory_path.name + ".tmp"
    )

    temporary.write_text(
        json.dumps(
            inventory,
            indent=4,
            ensure_ascii=True
        ),
        encoding="utf-8"
    )

    temporary.replace(inventory_path)

    log("\n========== CVE LOOKUP SUMMARY ==========")

    for key, value in summary.items():

        log(
            f"{key.replace('_', ' ').title():25}: "
            f"{value}"
        )

    log("========================================")

    if summary["failed"] or summary["partial"]:

        return 2

    return 0


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Online CVE Lookup"
    )

    parser.add_argument(
        "--inventory",
        required=True,
        help="Path to services.json"
    )

    args = parser.parse_args()

    try:

        return process_inventory(
            Path(args.inventory)
        )

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError
    ) as error:

        print(
            f"[-] CVE lookup failed: {error}",
            file=sys.stderr
        )

        return 1


if __name__ == "__main__":

    sys.exit(main())
