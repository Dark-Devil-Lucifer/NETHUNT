
#!/usr/bin/env python3

"""
NETHUNT - Network Evidence Parser
Author: Ajay Chouhan
Version: 2.0.0
"""

import argparse
import json
import sys
import xml.etree.ElementTree as ET

from pathlib import Path


def parse_script(script):

    return {
        "id": script.get("id"),
        "output": script.get("output"),
        "structured_data": [
            parse_script_element(child)
            for child in script
        ]
    }


def parse_script_element(element):

    return {
        "type": element.tag,
        "key": element.get("key"),
        "value": element.text,
        "children": [
            parse_script_element(child)
            for child in element
        ]
    }


def parse_service(service):

    result = {
        "name": None,
        "product": None,
        "version": None,
        "extra_info": None,
        "method": None,
        "confidence": None,
        "tunnel": None,
        "hostname": None,
        "operating_system": None,
        "device_type": None,
        "service_fingerprint": None,
        "cpe": []
    }

    if service is None:

        return result

    result.update({
        "name": service.get("name"),
        "product": service.get("product"),
        "version": service.get("version"),
        "extra_info": service.get("extrainfo"),
        "method": service.get("method"),
        "confidence": service.get("conf"),
        "tunnel": service.get("tunnel"),
        "hostname": service.get("hostname"),
        "operating_system": service.get("ostype"),
        "device_type": service.get("devicetype"),
        "service_fingerprint": service.get("servicefp"),
        "cpe": [
            item.text
            for item in service.findall("cpe")
            if item.text
        ]
    })

    return result


def parse_os(host):

    result = []

    for match in host.findall("./os/osmatch"):

        classes = []

        for item in match.findall("osclass"):

            classes.append({
                "vendor": item.get("vendor"),
                "family": item.get("osfamily"),
                "generation": item.get("osgen"),
                "type": item.get("type"),
                "accuracy": item.get("accuracy"),
                "cpe": [
                    cpe.text
                    for cpe in item.findall("cpe")
                    if cpe.text
                ]
            })

        result.append({
            "name": match.get("name"),
            "accuracy": match.get("accuracy"),
            "classes": classes
        })

    return result


def parse_port(port):

    state = port.find("state")

    return {
        "port": int(port.get("portid")),
        "protocol": port.get("protocol"),
        "state": (
            state.get("state", "unknown")
            if state is not None
            else "unknown"
        ),
        "reason": (
            state.get("reason")
            if state is not None
            else None
        ),
        "reason_ttl": (
            state.get("reason_ttl")
            if state is not None
            else None
        ),
        "service": parse_service(
            port.find("service")
        ),
        "scripts": [
            parse_script(script)
            for script in port.findall("script")
        ]
    }


def parse_host(host):

    status = host.find("status")

    uptime = host.find("uptime")

    distance = host.find("distance")

    return {
        "addresses": [
            dict(address.attrib)
            for address in host.findall("address")
        ],
        "status": (
            status.get("state", "unknown")
            if status is not None
            else "unknown"
        ),
        "status_reason": (
            status.get("reason")
            if status is not None
            else None
        ),
        "hostnames": [
            hostname.get("name")
            for hostname in host.findall(
                "./hostnames/hostname"
            )
            if hostname.get("name")
        ],
        "os_matches": parse_os(host),
        "uptime": (
            dict(uptime.attrib)
            if uptime is not None
            else None
        ),
        "network_distance": (
            distance.get("value")
            if distance is not None
            else None
        ),
        "host_scripts": [
            parse_script(script)
            for script in host.findall(
                "./hostscript/script"
            )
        ],
        "ports": [
            parse_port(port)
            for port in host.findall("./ports/port")
        ],
        "port_state_summary": [
            dict(item.attrib)
            for item in host.findall(
                "./ports/extraports"
            )
        ]
    }


def parse_scan(xml_path):

    root = ET.parse(xml_path).getroot()

    if root.tag != "nmaprun":

        raise ValueError(
            "Input is not an Nmap XML document"
        )

    finished = root.find("./runstats/finished")

    host_summary = root.find("./runstats/hosts")

    return {
        "schema_version": "2.0",
        "source": str(xml_path),
        "scanner": root.get("scanner"),
        "scanner_version": root.get("version"),
        "arguments": root.get("args"),
        "started_at": root.get("startstr"),
        "scan_status": (
            finished.get("exit", "unknown")
            if finished is not None
            else "unknown"
        ),
        "scan_information": [
            dict(item.attrib)
            for item in root.findall("scaninfo")
        ],
        "execution": (
            dict(finished.attrib)
            if finished is not None
            else {}
        ),
        "host_summary": (
            dict(host_summary.attrib)
            if host_summary is not None
            else {}
        ),
        "hosts": [
            parse_host(host)
            for host in root.findall("host")
        ]
    }


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT XML Evidence Parser"
    )

    parser.add_argument("xml_file")
    parser.add_argument("output_file")

    args = parser.parse_args()

    try:

        data = parse_scan(
            Path(args.xml_file)
        )

        output = Path(args.output_file)

        output.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        temporary = output.with_name(
            output.name + ".tmp"
        )

        temporary.write_text(
            json.dumps(
                data,
                indent=4,
                ensure_ascii=True
            ),
            encoding="utf-8"
        )

        temporary.replace(output)

        print(f"[+] JSON generated: {output}")

        return 0

    except (
        OSError,
        ET.ParseError,
        ValueError,
        TypeError
    ) as error:

        print(
            f"[-] Parsing failed: {error}",
            file=sys.stderr
        )

        return 1


if __name__ == "__main__":

    sys.exit(main())
