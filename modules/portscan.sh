
#!/usr/bin/env bash

# ==================================================
# NETHUNT - PORT ENUMERATION ENGINE
# Author: Ajay Chouhan
# ==================================================

nh_validate_ports() {

    python3 - "${1:-}" <<'PY'
import re
import sys

ports = sys.argv[1]

if not re.fullmatch(
    r"\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*",
    ports
):
    sys.exit(1)

for item in ports.split(","):

    values = list(map(int, item.split("-")))

    if not all(1 <= value <= 65535 for value in values):
        sys.exit(1)

    if len(values) == 2 and values[0] > values[1]:
        sys.exit(1)

sys.exit(0)
PY

}

nh_validate_scan_xml() {

    python3 - "$1" <<'PY'
import sys
import xml.etree.ElementTree as ET

try:

    root = ET.parse(sys.argv[1]).getroot()

    finished = root.find("./runstats/finished")

    if root.tag != "nmaprun":
        sys.exit(1)

    if finished is None:
        sys.exit(1)

    if finished.get("exit") != "success":
        sys.exit(1)

except (OSError, ET.ParseError):

    sys.exit(1)

sys.exit(0)
PY

}

nh_show_port_summary() {

    python3 - "$1" <<'PY'
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()

opened = 0
uncertain = 0

for port in root.findall("./host/ports/port"):

    state = port.find("state")

    if state is None:
        continue

    status = state.get("state")

    if status == "open":
        opened += 1

    elif status == "open|filtered":
        uncertain += 1

print(f"  Open ports        : {opened}")
print(f"  Uncertain ports   : {uncertain}")
PY

}

nh_execute_portscan() {

    local protocol="$1"
    local target="$2"
    local ports="$3"

    local evidence="${NH_SESSION_DIR}/evidence"
    local result=0

    mkdir -p "$evidence" || return 1

    if ! nh_validate_ports "$ports"; then

        nh_error "Invalid port specification: $ports"

        return 1

    fi

    local -a arguments=(
        -n
        --reason
        --stats-every 10s
        -T3
        --max-retries "${MAX_RETRIES:-2}"
        -p "$ports"
    )

    if [[ "$target" == *:* ]]; then

        arguments+=(-6)

    fi

    case "$protocol" in

        tcp)

            arguments+=(-sT)

            ;;

        udp)

            if [[ "$EUID" -ne 0 ]]; then

                nh_skip "UDP scanning requires root"

                return 2

            fi

            arguments+=(-sU)

            ;;

        *)

            nh_error "Unsupported protocol"

            return 1

            ;;

    esac

    if [[ "${SERVICE_DETECTION:-true}" == true ]]; then

        arguments+=(-sV)

    fi

    nh_info "Starting ${protocol^^} enumeration"

    nh_result "Target" "$target"
    nh_result "Port scope" "$ports"
    nh_result "Timeout" "${SCAN_TIMEOUT}s"

    timeout --kill-after=10s \
        "$SCAN_TIMEOUT" \
        nmap "${arguments[@]}" \
        -oX "${evidence}/${protocol}.xml" \
        -oN "${evidence}/${protocol}.txt" \
        -- "$target" || result=$?

    case "$result" in

        0)

            ;;

        124|137)

            nh_warn "${protocol^^} enumeration timed out"

            return 1

            ;;

        *)

            nh_error "${protocol^^} scan failed: exit $result"

            return 1

            ;;

    esac

    if ! nh_validate_scan_xml \
        "${evidence}/${protocol}.xml"; then

        nh_error "Incomplete or invalid scan evidence"

        return 1

    fi

    nh_show_port_summary \
        "${evidence}/${protocol}.xml" || return 1

    nh_success "${protocol^^} enumeration completed"

    return 0

}

nh_scan_tcp() {

    local target="$1"
    local ports="${2:-1-1024}"

    nh_execute_portscan \
        "tcp" \
        "$target" \
        "$ports"

}

nh_scan_udp() {

    local target="$1"
    local ports="${2:-53,67,68,123,161}"

    nh_execute_portscan \
        "udp" \
        "$target" \
        "$ports"

}
