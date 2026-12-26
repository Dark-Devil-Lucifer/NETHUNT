#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TEMP="$(mktemp -d)"

trap 'rm -rf "$TEMP"' EXIT

mkdir -p "$TEMP/reports"

PASS=0
FAIL=0

check() {

    local name="$1"
    local expression="$2"

    if jq -e "$expression" \
        "$TEMP/reports/services.json" >/dev/null; then

        echo "[PASS] $name"

        ((PASS+=1))

    else

        echo "[FAIL] $name"

        ((FAIL+=1))

    fi

}

cat > "$TEMP/reports/tcp.json" <<'JSON'
{
    "scan_status": "success",
    "source": "test-tcp.xml",
    "hosts": [
        {
            "status": "up",
            "addresses": [
                {
                    "addr": "127.0.0.1",
                    "addrtype": "ipv4"
                }
            ],
            "hostnames": ["localhost"],
            "ports": [
                {
                    "port": 22,
                    "protocol": "tcp",
                    "state": "open",
                    "service": {
                        "name": "ssh",
                        "product": "OpenSSH",
                        "version": "10.6p2 Debian 1",
                        "method": "probed",
                        "confidence": "10",
                        "cpe": [
                            "cpe:/a:openbsd:openssh:10.6p2",
                            "cpe:/o:linux:linux_kernel"
                        ]
                    }
                },
                {
                    "port": 808,
                    "protocol": "tcp",
                    "state": "open",
                    "service": {
                        "name": "http",
                        "product": "SimpleHTTPServer",
                        "version": "0.6",
                        "extra_info": "Python 3.14.10",
                        "method": "probed",
                        "confidence": "10"
                    }
                },
                {
                    "port": 999,
                    "protocol": "tcp",
                    "state": "open",
                    "service": {
                        "name": "unknown",
                        "method": "table",
                        "confidence": "3"
                    }
                }
            ]
        }
    ]
}
JSON

cat > "$TEMP/reports/udp.json" <<'JSON'
{
    "scan_status": "success",
    "source": "test-udp.xml",
    "hosts": [
        {
            "status": "up",
            "addresses": [
                {
                    "addr": "127.0.0.1",
                    "addrtype": "ipv4"
                }
            ],
            "ports": [
                {
                    "port": 53,
                    "protocol": "udp",
                    "state": "closed",
                    "service": {
                        "name": "domain",
                        "method": "table",
                        "confidence": "3"
                    }
                },
                {
                    "port": 123,
                    "protocol": "udp",
                    "state": "open|filtered",
                    "service": {
                        "name": "ntp",
                        "method": "table",
                        "confidence": "3"
                    }
                }
            ]
        }
    ]
}
JSON

echo "========== NETHUNT PHASE 3 TESTS =========="

python3 "$ROOT/modules/fingerprint.py" "$TEMP"

check "TCP and UDP consolidation" \
    '.summary.total_candidates == 4'

check "Closed port exclusion" \
    'all(.services[]; .port != 53)'

check "Open service count" \
    '.summary.open_services == 3'

check "Uncertain UDP classification" \
    '.summary.uncertain_ports == 1'

check "Upstream version extraction" \
    'any(.services[]; .version.upstream == "10.6p2")'

check "Distribution revision extraction" \
    'any(.services[]; .version.distribution_revision == "Debian 1")'

check "High confidence classification" \
    '.summary.high_confidence == 2'

check "Unknown product handling" \
    '.summary.unknown_products == 1'

check "Application CPE separation" \
    'any(.services[]; .identifiers.application_cpe | length == 1)'

check "Platform CPE separation" \
    'any(.services[]; .identifiers.platform_cpe | length == 1)'

check "Python runtime extraction" \
    'any(.services[]; .runtime.version == "3.14.10")'

check "Evidence preservation" \
    'any(.services[]; .evidence == "test-tcp.xml")'

check "No unverified vulnerability claims" \
    'all(.services[]; .vulnerability_status == "not_assessed")'

if [[ -s "$TEMP/reports/services.txt" ]]; then

    echo "[PASS] Text report generation"

    ((PASS+=1))

else

    echo "[FAIL] Text report generation"

    ((FAIL+=1))

fi

echo
echo "========== TEST SUMMARY =========="
echo "Passed: $PASS"
echo "Failed: $FAIL"
echo "=================================="

[[ "$FAIL" -eq 0 ]]
