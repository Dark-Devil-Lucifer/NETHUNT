#!/usr/bin/env bash

set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

TEMP="$(mktemp -d)"

trap 'rm -rf "$TEMP"' EXIT

cat > "$TEMP/sample.xml" <<'XML'
<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.95">
  <host>
    <status state="up"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http"
                 product="Apache httpd"
                 version="2.4.58"
                 method="probed"
                 conf="10">
          <cpe>cpe:/a:apache:http_server:2.4.58</cpe>
        </service>
      </port>
    </ports>
  </host>
  <runstats>
    <finished exit="success"/>
  </runstats>
</nmaprun>
XML

python3 "$ROOT/modules/parser.py" \
    "$TEMP/sample.xml" \
    "$TEMP/sample.json"

jq -e '.hosts[0].status == "up"' \
    "$TEMP/sample.json" >/dev/null

echo "[PASS] Host status extraction"

jq -e '.hosts[0].ports[0].port == 80' \
    "$TEMP/sample.json" >/dev/null

echo "[PASS] Port extraction"

jq -e '.hosts[0].ports[0].service.name == "http"' \
    "$TEMP/sample.json" >/dev/null

echo "[PASS] Service identification"

jq -e '.hosts[0].ports[0].service.version == "2.4.58"' \
    "$TEMP/sample.json" >/dev/null

echo "[PASS] Version extraction"

jq -e '.hosts[0].ports[0].service.cpe | length == 1' \
    "$TEMP/sample.json" >/dev/null

echo "[PASS] CPE extraction"

jq -e '.scan_status == "success"' \
    "$TEMP/sample.json" >/dev/null

echo "[PASS] Scan status extraction"

printf '<invalid' > "$TEMP/invalid.xml"

if python3 "$ROOT/modules/parser.py" \
    "$TEMP/invalid.xml" \
    "$TEMP/invalid.json" 2>/dev/null; then

    echo "[FAIL] Invalid XML rejection"
    exit 1

else

    echo "[PASS] Invalid XML rejection"

fi

echo
echo "[+] All Phase 2 parser tests passed"

