
#!/usr/bin/env python3

"""
NETHUNT - Fingerprinting and Reporting Engine
Author: Ajay Chouhan
Version: 2.0.0
"""

import argparse
import html
import json
import re
import sys

from pathlib import Path
from datetime import datetime, timezone


# ==================================================
# COMMON UTILITIES
# ==================================================

def timestamp():
    return datetime.now(timezone.utc).isoformat()


def read_json(path, default=None):

    path = Path(path)

    if not path.is_file():
        return default

    return json.loads(
        path.read_text(encoding="utf-8")
    )


def write_text(path, content):

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary = path.with_name(
        path.name + ".tmp"
    )

    temporary.write_text(
        content,
        encoding="utf-8"
    )

    temporary.replace(path)


def write_json(path, data):

    write_text(
        path,
        json.dumps(
            data,
            indent=4,
            ensure_ascii=True
        ) + "\n"
    )


def clean_text(value):

    text = str(value if value is not None else "")

    text = re.sub(
        r"\x1b\[[0-?]*[ -/]*[@-~]",
        "",
        text
    )

    return "".join(
        character
        for character in text
        if character.isprintable()
        or character in "\n\t"
    )


def escape(value):

    return html.escape(
        clean_text(value),
        quote=True
    )


def read_evidence(path, limit=262144):

    with Path(path).open("rb") as handle:

        data = handle.read(limit + 1)

    truncated = len(data) > limit

    return {
        "output": clean_text(
            data[:limit].decode(
                "utf-8",
                errors="replace"
            )
        ),
        "truncated": truncated
    }


# ==================================================
# SERVICE FINGERPRINTING
# ==================================================

def normalize_version(version):

    result = {
        "raw": None,
        "upstream": None,
        "distribution_revision": None
    }

    if not version:
        return result

    version = version.strip()

    result["raw"] = version

    match = re.match(
        r"^(\d[0-9A-Za-z._+-]*)(?:\s+(.*))?$",
        version
    )

    if match:

        result["upstream"] = match.group(1)

        result["distribution_revision"] = match.group(2)

    return result


def classify_confidence(service):

    try:

        confidence = int(
            service.get("confidence") or 0
        )

    except (ValueError, TypeError):

        confidence = 0

    if service.get("method") != "probed":
        return "unverified"

    if confidence >= 9:
        return "high"

    if confidence >= 6:
        return "medium"

    return "low"


def extract_cpe_identity(value):

    if value.startswith("cpe:/a:"):

        fields = value.split(":")

        if len(fields) < 4:
            return None

        vendor = fields[2]
        product = fields[3]

        version = (
            fields[4]
            if len(fields) > 4
            else None
        )

    elif value.startswith("cpe:2.3:a:"):

        if "\\" in value:
            return None

        fields = value.split(":")

        if len(fields) != 13:
            return None

        vendor = fields[3]
        product = fields[4]
        version = fields[5]

    else:

        return None

    if not vendor or not product:
        return None

    return {
        "vendor": vendor,
        "product": product,
        "version": (
            version
            if version not in ("*", "-", "")
            else None
        ),
        "cpe": value
    }


def build_lookup_identity(
    product,
    version,
    application_cpe,
    confidence,
    state
):

    identities = []

    for value in application_cpe:

        identity = extract_cpe_identity(value)

        if identity:
            identities.append(identity)

    reasons = []

    if state != "open":
        reasons.append("Port is not confirmed open")

    if not product:
        reasons.append("Product is unknown")

    if not version["upstream"]:
        reasons.append("Version is unknown")

    if confidence not in ("high", "medium"):

        reasons.append(
            "Insufficient fingerprint confidence"
        )

    return {
        "eligible": not reasons,
        "product": product,
        "version": version["upstream"],
        "identities": identities,
        "reasons": reasons,
        "lookup_status": "pending"
    }


def normalize_service(
    port,
    addresses,
    hostnames,
    source
):

    service = port.get("service") or {}

    product = service.get("product")

    version = normalize_version(
        service.get("version")
    )

    state = port.get("state", "unknown")

    confidence = classify_confidence(service)

    if state != "open":
        status = "uncertain"

    elif not product:
        status = "unknown_product"

    elif not version["upstream"]:
        status = "unknown_version"

    elif confidence == "unverified":
        status = "unverified"

    else:
        status = "fingerprinted"

    cpes = service.get("cpe") or []

    application_cpe = sorted({
        value for value in cpes
        if value.startswith(
            ("cpe:/a:", "cpe:2.3:a:")
        )
    })

    platform_cpe = sorted({
        value for value in cpes
        if value.startswith(
            ("cpe:/o:", "cpe:2.3:o:")
        )
    })

    runtime = None

    if product == "SimpleHTTPServer":

        match = re.search(
            r"Python\s+([0-9A-Za-z.]+)",
            service.get("extra_info") or ""
        )

        if match:

            runtime = {
                "product": "Python",
                "version": match.group(1)
            }

    return {
        "addresses": addresses,
        "hostnames": hostnames,
        "port": port.get("port"),
        "protocol": port.get("protocol"),
        "state": state,
        "reason": port.get("reason"),
        "service": service.get("name"),
        "product": product,
        "version": version,
        "extra_info": service.get("extra_info"),
        "tunnel": service.get("tunnel"),
        "operating_system": service.get(
            "operating_system"
        ),
        "device_type": service.get("device_type"),
        "runtime": runtime,
        "fingerprint": {
            "method": service.get("method"),
            "score": service.get("confidence"),
            "confidence": confidence,
            "status": status
        },
        "identifiers": {
            "application_cpe": application_cpe,
            "platform_cpe": platform_cpe
        },
        "lookup_identity": build_lookup_identity(
            product,
            version,
            application_cpe,
            confidence,
            state
        ),
        "vulnerability_status": "not_assessed",
        "cve_ids": [],
        "scripts": port.get("scripts", []),
        "evidence": source
    }


def build_inventory(session_dir):

    reports = session_dir / "reports"

    inventory = {
        "schema_version": "2.0",
        "generated_at": timestamp(),
        "session_id": session_dir.name,
        "sources": [],
        "hosts": [],
        "services": [],
        "summary": {}
    }

    seen = set()

    for protocol in ("tcp", "udp"):

        report = reports / f"{protocol}.json"

        data = read_json(report)

        if data is None:

            inventory["sources"].append({
                "protocol": protocol,
                "status": "missing"
            })

            continue

        status = data.get(
            "scan_status",
            "unknown"
        )

        inventory["sources"].append({
            "protocol": protocol,
            "status": status,
            "report": str(report)
        })

        if status != "success":
            continue

        for host in data.get("hosts", []):

            if host.get("status") != "up":
                continue

            addresses = sorted({
                item["addr"]
                for item in host.get("addresses", [])
                if item.get("addrtype") in (
                    "ipv4", "ipv6"
                )
                and item.get("addr")
            })

            hostnames = [
                name
                for name in host.get("hostnames", [])
                if name
            ]

            source = data.get(
                "source",
                str(report)
            )

            inventory["hosts"].append({
                "addresses": addresses,
                "hostnames": hostnames,
                "source_protocol": protocol,
                "os_matches": host.get(
                    "os_matches", []
                ),
                "host_scripts": host.get(
                    "host_scripts", []
                ),
                "evidence": source
            })

            for port in host.get("ports", []):

                if port.get("state") not in (
                    "open",
                    "open|filtered"
                ):
                    continue

                key = (
                    tuple(addresses),
                    port.get("protocol"),
                    port.get("port")
                )

                if key in seen:
                    continue

                seen.add(key)

                inventory["services"].append(
                    normalize_service(
                        port,
                        addresses,
                        hostnames,
                        source
                    )
                )

    services = inventory["services"]

    services.sort(
        key=lambda item: (
            item["addresses"],
            item["protocol"] or "",
            item["port"] or 0
        )
    )

    inventory["summary"] = {
        "total_candidates": len(services),

        "open_services": sum(
            item["state"] == "open"
            for item in services
        ),

        "uncertain_ports": sum(
            item["state"] != "open"
            for item in services
        ),

        "fingerprinted": sum(
            item["fingerprint"]["status"]
            == "fingerprinted"
            for item in services
        ),

        "unknown_products": sum(
            item["fingerprint"]["status"]
            == "unknown_product"
            for item in services
        ),

        "unknown_versions": sum(
            item["fingerprint"]["status"]
            == "unknown_version"
            for item in services
        ),

        "high_confidence": sum(
            item["fingerprint"]["confidence"]
            == "high"
            and item["state"] == "open"
            for item in services
        ),

        "with_application_cpe": sum(
            bool(
                item["identifiers"]["application_cpe"]
            )
            for item in services
        ),

        "eligible_for_cve_lookup": sum(
            item["lookup_identity"]["eligible"]
            for item in services
        ),

        "script_results": sum(
            len(item["scripts"])
            for item in services
        )
    }

    return inventory


# ==================================================
# INTERNAL INVENTORY REPORTS
# ==================================================

def write_reports(inventory, session_dir):

    reports = session_dir / "reports"

    json_path = reports / "services.json"

    text_path = reports / "services.txt"

    write_json(json_path, inventory)

    lines = [
        "=" * 76,
        "NETHUNT - SERVICE INTELLIGENCE REPORT",
        "=" * 76,
        f"Session: {inventory['session_id']}",
        f"Generated: {inventory['generated_at']}",
        "",
        "SUMMARY",
        "-" * 76
    ]

    for key, value in inventory["summary"].items():

        lines.append(
            f"{key.replace('_', ' ').title():30}: {value}"
        )

    lines.extend([
        "",
        "SERVICE DETAILS",
        "-" * 76
    ])

    for item in inventory["services"]:

        lookup = item["lookup_identity"]

        lines.extend([
            "",
            f"Host       : {', '.join(item['addresses'])}",
            f"Port       : {item['port']}/{item['protocol']}",
            f"State      : {item['state']}",
            f"Service    : {item['service'] or 'Unknown'}",
            f"Product    : {item['product'] or 'Unknown'}",
            f"Version    : {item['version']['raw'] or 'Unknown'}",
            f"Upstream   : {item['version']['upstream'] or 'Unknown'}",
            f"Revision   : {item['version']['distribution_revision'] or 'N/A'}",
            f"Confidence : {item['fingerprint']['confidence']}",
            f"Fingerprint: {item['fingerprint']['status']}",
            f"CPE        : {', '.join(item['identifiers']['application_cpe']) or 'N/A'}",
            f"Assessment : {item['vulnerability_status']}",
            f"CVE Lookup : {lookup['lookup_status']}",
            f"Eligible   : {lookup['eligible']}",
            f"Evidence   : {item['evidence']}",
            "-" * 76
        ])

    write_text(
        text_path,
        clean_text("\n".join(lines)) + "\n"
    )

    print(f"[+] JSON inventory: {json_path}")

    print(f"[+] Text inventory: {text_path}")


# ==================================================
# FINAL REPORT CONSOLIDATION
# ==================================================

def collect_service_checks(session_dir):

    directory = (
        session_dir
        / "evidence"
        / "service_checks"
    )

    results = []

    if not directory.is_dir():
        return results

    for folder in sorted(directory.iterdir()):

        if not folder.is_dir():
            continue

        status = read_json(
            folder / "status.json"
        )

        if status is None:
            continue

        result = {
            "status": status,
            "nse_results": [],
            "tools": [],
            "evidence_directory": str(folder)
        }

        nse = read_json(
            folder / "nse.json",
            {}
        )

        for host in nse.get("hosts", []):

            addresses = {
                address.get("addr")
                for address in host.get(
                    "addresses", []
                )
            }

            if status.get("target") not in addresses:
                continue

            for port in host.get("ports", []):

                if (
                    port.get("port") != status.get("port")
                    or port.get("protocol")
                    != status.get("protocol")
                ):
                    continue

                result["nse_results"].extend(
                    port.get("scripts", [])
                )

            result["nse_results"].extend(
                host.get("host_scripts", [])
            )

        for path in sorted(folder.glob("*.txt")):

            if path.name == "nse.txt":
                continue

            result["tools"].append({
                "tool": path.stem,
                "evidence": str(path),
                **read_evidence(path)
            })

        results.append(result)

    return results


def build_final_report(session_dir):

    reports = session_dir / "reports"

    inventory = read_json(
        reports / "services.json"
    )

    if inventory is None:

        raise ValueError(
            "Service inventory is unavailable"
        )

    metadata = read_json(
        reports / "session.json",
        {}
    )

    checks_summary = read_json(
        reports / "service_checks.json"
    )

    checks = collect_service_checks(
        session_dir
    )

    services = inventory.get("services", [])

    all_cves = set()

    for service in services:

        all_cves.update(
            service.get("cve_ids", [])
        )

        service["deep_enumeration"] = [
            item
            for item in checks
            if (
                item["status"].get("target")
                in service.get("addresses", [])
                and item["status"].get("port")
                == service.get("port")
                and item["status"].get("protocol")
                == service.get("protocol")
            )
        ]

    addresses = sorted({
        address
        for host in inventory.get("hosts", [])
        for address in host.get("addresses", [])
    })

    target = metadata.get("target")

    if not target:

        target = ", ".join(addresses) or "Unknown"

    discovery_path = (
        session_dir / "evidence" / "discovery.txt"
    )

    discovery = (
        read_evidence(discovery_path)
        if discovery_path.is_file()
        else None
    )

    return {
        "schema_version": "2.0",
        "framework": "NETHUNT",
        "author": "Ajay Chouhan",
        "generated_at": timestamp(),
        "target": target,
        "session_id": inventory.get("session_id"),
        "scan_metadata": metadata,
        "scan_sources": inventory.get("sources", []),
        "discovery": discovery,
        "hosts": inventory.get("hosts", []),
        "summary": {
            **inventory.get("summary", {}),
            "unique_cves": len(all_cves),
            "confirmed_vulnerabilities": 0,
            "services_checked": (
                checks_summary.get("completed", 0)
                if checks_summary is not None
                else None
            ),
            "nse_results": sum(
                len(item["nse_results"])
                for item in checks
            )
        },
        "cve_summary": inventory.get("cve_summary"),
        "cve_lookup_metadata": inventory.get(
            "cve_lookup_metadata"
        ),
        "service_checks_summary": checks_summary,
        "services": services,
        "limitations": [
            "CVE matches are potential associations, "
            "not confirmed host vulnerabilities.",

            "No matching CVE records does not prove "
            "that a service is secure.",

            "Vendor patches and configuration conditions "
            "require independent verification.",

            "Missing or skipped checks are not evidence "
            "of security.",

            "Report coverage is limited to the "
            "successfully collected scan evidence."
        ]
    }


# ==================================================
# FINAL TEXT REPORT
# ==================================================

def render_text(report):

    lines = [
        "=" * 80,
        "NETHUNT - NETWORK SECURITY ASSESSMENT",
        "=" * 80,
        "Author: Ajay Chouhan",
        f"Target: {report['target']}",
        f"Session: {report['session_id']}",
        f"Generated: {report['generated_at']}",
        "",
        "ASSESSMENT SUMMARY",
        "-" * 80
    ]

    for key, value in report["summary"].items():

        lines.append(
            f"{key.replace('_', ' ').title():30}: {value}"
        )

    lines.extend([
        "",
        "SCAN METADATA",
        "-" * 80,
        json.dumps(
            report["scan_metadata"],
            indent=2
        ),
        "",
        "HOST DISCOVERY",
        "-" * 80,
        (
            report["discovery"]["output"]
            if report["discovery"]
            else "Evidence unavailable"
        ),
        "",
        "CVE LOOKUP SUMMARY",
        "-" * 80,
        json.dumps(
            report["cve_summary"],
            indent=2
        ),
        "",
        "SERVICE CHECK SUMMARY",
        "-" * 80,
        json.dumps(
            report["service_checks_summary"],
            indent=2
        )
    ])

    for service in report["services"]:

        version = service.get("version", {})

        lookup = service.get("cve_lookup", {})

        lines.extend([
            "",
            "=" * 80,
            f"SERVICE: {service['port']}/{service['protocol']}",
            "=" * 80,
            f"Host: {', '.join(service['addresses'])}",
            f"State: {service['state']}",
            f"Service: {service.get('service')}",
            f"Product: {service.get('product')}",
            f"Version: {version.get('raw')}",
            f"Confidence: {service['fingerprint']['confidence']}",
            f"CVE status: {lookup.get('status', 'not_run')}",
            "",
            "CVE RECORDS"
        ])

        if service.get("cve_ids"):

            for cve_id in service["cve_ids"]:

                lines.append(
                    f"  {cve_id} - Potential match"
                )

        else:

            lines.append(
                "  No CVE identifiers recorded"
            )

        for error in lookup.get("errors", []):

            lines.append(
                f"  Lookup error: {error}"
            )

        lines.extend([
            "",
            "DEEP SERVICE ENUMERATION"
        ])

        for check in service["deep_enumeration"]:

            lines.append(
                json.dumps(
                    check["status"],
                    indent=2
                )
            )

            for script in check["nse_results"]:

                lines.extend([
                    "",
                    f"NSE: {script.get('id')}",
                    script.get("output") or ""
                ])

            for tool in check["tools"]:

                lines.extend([
                    "",
                    f"Tool: {tool['tool']}",
                    tool["output"]
                ])

                if tool["truncated"]:

                    lines.append(
                        "[Output truncated; see raw evidence]"
                    )

        lines.append(
            f"\nEvidence: {service.get('evidence')}"
        )

    lines.extend([
        "",
        "=" * 80,
        "ASSESSMENT LIMITATIONS",
        "=" * 80
    ])

    for limitation in report["limitations"]:

        lines.append(f"- {limitation}")

    return clean_text(
        "\n".join(lines)
    ) + "\n"


# ==================================================
# FINAL HTML REPORT
# ==================================================

HTML_STYLE = """
:root {
    color-scheme: dark;
    --background: #0f172a;
    --panel: #172033;
    --border: #334155;
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --warning: #fbbf24;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    background: var(--background);
    color: var(--text);
    font: 15px/1.6 system-ui, sans-serif;
}
main {
    max-width: 1240px;
    margin: auto;
    padding: 32px 24px;
}
header {
    border-bottom: 1px solid var(--border);
    padding-bottom: 24px;
    margin-bottom: 28px;
}
h1 {
    color: var(--accent);
    letter-spacing: 3px;
    margin: 0;
    font-size: 32px;
}
h2 { font-size: 21px; margin-top: 32px; }
h3 { font-size: 16px; }
p { margin: 8px 0; }
.muted { color: var(--muted); }
.grid {
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(180px, 1fr));
    gap: 14px;
}
.metric, .panel, details {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px;
}
.metric strong {
    display: block;
    font-size: 28px;
    margin-top: 6px;
}
.table-wrap { overflow-x: auto; }
table {
    width: 100%;
    border-collapse: collapse;
}
th, td {
    padding: 12px;
    border-bottom: 1px solid var(--border);
    text-align: left;
}
th { color: var(--muted); }
details { margin: 12px 0; }
summary {
    cursor: pointer;
    font-weight: 600;
}
pre {
    background: #0b1220;
    border: 1px solid var(--border);
    padding: 14px;
    border-radius: 6px;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    font-size: 13px;
}
a { color: var(--accent); }
.warning { color: var(--warning); }
footer {
    margin-top: 36px;
    border-top: 1px solid var(--border);
    padding-top: 20px;
    color: var(--muted);
}
@media print {
    :root {
        color-scheme: light;
        --background: white;
        --panel: white;
        --text: #111827;
        --muted: #475569;
        --border: #cbd5e1;
        --accent: #075985;
        --warning: #92400e;
    }
    pre { background: #f1f5f9; }
    main { padding: 0; }
}
"""


def render_html(report):

    summary = report["summary"]

    metrics = [
        ("Open services", summary.get("open_services", 0)),
        ("Potential CVEs", summary.get("unique_cves", 0)),
        ("Services checked", summary.get("services_checked")),
        ("NSE results", summary.get("nse_results", 0))
    ]

    metric_html = "".join(
        '<div class="metric">'
        f'<span class="muted">{escape(label)}</span>'
        f'<strong>{escape(value if value is not None else "Not run")}</strong>'
        '</div>'
        for label, value in metrics
    )

    rows = []
    service_sections = []

    for service in report["services"]:

        endpoint = (
            f"{service['port']}/{service['protocol']}"
        )

        product = service.get("product") or "Unknown"

        version = (
            service.get("version", {}).get("raw")
            or "Unknown"
        )

        lookup = service.get("cve_lookup", {})

        lookup_status = lookup.get(
            "status",
            "not_run"
        )

        cves = service.get("cve_ids", [])

        rows.append(
            "<tr>"
            f"<td>{escape(endpoint)}</td>"
            f"<td>{escape(service['state'])}</td>"
            f"<td>{escape(product)}</td>"
            f"<td>{escape(version)}</td>"
            f"<td>{escape(service['fingerprint']['confidence'])}</td>"
            f"<td>{escape(len(cves))}</td>"
            f"<td>{escape(lookup_status)}</td>"
            "</tr>"
        )

        cve_items = []

        for cve_id in cves:

            if re.fullmatch(
                r"CVE-\d{4}-\d{4,}",
                cve_id
            ):

                cve_items.append(
                    "<li>"
                    '<a href="https://nvd.nist.gov/vuln/detail/'
                    f'{escape(cve_id)}">'
                    f'{escape(cve_id)}</a>'
                    " — Potential match"
                    "</li>"
                )

            else:

                cve_items.append(
                    f"<li>{escape(cve_id)}</li>"
                )

        cve_html = (
            "<ul>" + "".join(cve_items) + "</ul>"
            if cve_items
            else "<p>No CVE identifiers recorded.</p>"
        )

        evidence_sections = []

        for check in service["deep_enumeration"]:

            status = check["status"]

            evidence_sections.append(
                "<p>"
                f"NSE: {escape(status.get('nse_status'))}"
                " | "
                f"External tool: {escape(status.get('tool_status'))}"
                "</p>"
            )

            for script in check["nse_results"]:

                evidence_sections.append(
                    f"<h3>{escape(script.get('id'))}</h3>"
                    f"<pre>{escape(script.get('output'))}</pre>"
                )

            for tool in check["tools"]:

                evidence_sections.append(
                    f"<h3>{escape(tool['tool'])}</h3>"
                    f"<pre>{escape(tool['output'])}</pre>"
                )

                if tool["truncated"]:

                    evidence_sections.append(
                        "<p>Output truncated. "
                        "See raw evidence.</p>"
                    )

        evidence_html = (
            "".join(evidence_sections)
            or "<p>No deep enumeration evidence recorded.</p>"
        )

        errors = "".join(
            f"<li>{escape(error)}</li>"
            for error in lookup.get("errors", [])
        )

        service_sections.append(
            "<details>"
            "<summary>"
            f"{escape(endpoint)} — "
            f"{escape(product)} {escape(version)}"
            "</summary>"
            f"<p>Host: {escape(', '.join(service['addresses']))}</p>"
            f"<p>State: {escape(service['state'])}</p>"
            f"<p>CVE lookup: {escape(lookup_status)}</p>"
            '<h3 class="warning">Potential CVE records</h3>'
            f"{cve_html}"
            f"<ul>{errors}</ul>"
            "<h3>Deep service enumeration</h3>"
            f"{evidence_html}"
            '<p class="muted">'
            f"Evidence: {escape(service.get('evidence'))}"
            "</p>"
            "</details>"
        )

    limitations = "".join(
        f"<li>{escape(item)}</li>"
        for item in report["limitations"]
    )

    discovery = (
        report["discovery"]["output"]
        if report["discovery"]
        else "Discovery evidence unavailable"
    )

    metadata = json.dumps(
        report["scan_metadata"],
        indent=2
    )

    cve_summary = json.dumps(
        report["cve_summary"],
        indent=2
    )

    checks_summary = json.dumps(
        report["service_checks_summary"],
        indent=2
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport"
      content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy"
      content="default-src 'none'; style-src 'unsafe-inline';
      base-uri 'none'; form-action 'none'">
<title>NETHUNT - {escape(report['target'])}</title>
<style>{HTML_STYLE}</style>
</head>
<body>
<main>
<header>
    <h1>NETHUNT</h1>
    <p class="muted">NETWORK SECURITY ASSESSMENT</p>
    <p>Target: {escape(report['target'])}</p>
    <p class="muted">
        Generated: {escape(report['generated_at'])}
    </p>
</header>

<section class="grid">
    {metric_html}
</section>

<h2>Discovered Services</h2>
<div class="panel table-wrap">
<table>
<thead>
<tr>
    <th>Port</th>
    <th>State</th>
    <th>Product</th>
    <th>Version</th>
    <th>Confidence</th>
    <th>CVEs</th>
    <th>Lookup status</th>
</tr>
</thead>
<tbody>
    {''.join(rows)}
</tbody>
</table>
</div>

<h2>Service Details</h2>
{''.join(service_sections)}

<h2>Scan Evidence</h2>

<details>
<summary>Host Discovery</summary>
<pre>{escape(discovery)}</pre>
</details>

<details>
<summary>Scan Metadata</summary>
<pre>{escape(metadata)}</pre>
</details>

<details>
<summary>Online CVE Lookup Summary</summary>
<pre>{escape(cve_summary)}</pre>
</details>

<details>
<summary>Service Enumeration Summary</summary>
<pre>{escape(checks_summary)}</pre>
</details>

<h2>Assessment Limitations</h2>
<div class="panel">
<ul>{limitations}</ul>
</div>

<footer>
Generated by NETHUNT 2.0<br>
Developed by Ajay Chouhan
</footer>
</main>
</body>
</html>
"""


# ==================================================
# FINAL OUTPUT SELECTION
# ==================================================

def generate_final_reports(
    session_dir,
    formats
):

    report = build_final_report(
        session_dir
    )

    directory = session_dir / "reports"

    generated = []

    if "json" in formats:

        path = directory / "nethunt_report.json"

        write_json(path, report)

        generated.append(path)

    if "txt" in formats:

        path = directory / "nethunt_report.txt"

        write_text(
            path,
            render_text(report)
        )

        generated.append(path)

    if "html" in formats:

        path = directory / "nethunt_report.html"

        write_text(
            path,
            render_html(report)
        )

        generated.append(path)

    for path in generated:

        print(f"[+] Report saved: {path}")

    return generated


# ==================================================
# MAIN ENTRY POINT
# ==================================================

def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Fingerprint and Report Engine"
    )

    parser.add_argument("session_dir")

    parser.add_argument(
        "--final",
        action="store_true"
    )

    parser.add_argument(
        "--html",
        action="store_true"
    )

    parser.add_argument(
        "--json",
        action="store_true"
    )

    parser.add_argument(
        "--txt",
        action="store_true"
    )

    parser.add_argument(
        "--all",
        action="store_true"
    )

    args = parser.parse_args()

    session_dir = Path(
        args.session_dir
    ).resolve()

    if not (session_dir / "reports").is_dir():

        print(
            "[-] Invalid session directory",
            file=sys.stderr
        )

        return 1

    try:

        if args.final:

            formats = set()

            if args.all:
                formats.update(
                    ("html", "json", "txt")
                )

            if args.html:
                formats.add("html")

            if args.json:
                formats.add("json")

            if args.txt:
                formats.add("txt")

            if not formats:
                formats.add("txt")

            generate_final_reports(
                session_dir,
                formats
            )

            return 0

        inventory = build_inventory(
            session_dir
        )

        if not any(
            source["status"] == "success"
            for source in inventory["sources"]
        ):

            raise ValueError(
                "No successful scan reports found"
            )

        write_reports(
            inventory,
            session_dir
        )

        print("\n========== SERVICE SUMMARY ==========")

        for key, value in inventory["summary"].items():

            print(
                f"{key.replace('_', ' ').title():30}: {value}"
            )

        print("=====================================")

        return 0

    except (
        OSError,
        ValueError,
        TypeError,
        KeyError
    ) as error:

        print(
            f"[-] Processing failed: {error}",
            file=sys.stderr
        )

        return 1


if __name__ == "__main__":

    sys.exit(main())
