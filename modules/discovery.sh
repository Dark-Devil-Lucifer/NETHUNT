
#!/usr/bin/env bash

# ==================================================
# NETHUNT - HOST DISCOVERY
# Author: Ajay Chouhan
# ==================================================

nh_discover_host() {

    local target="$1"
    local evidence="${NH_SESSION_DIR}/evidence"
    local result=0
    local reachable

    mkdir -p "$evidence" || return 1

    nh_info "Checking host availability: $target"

    local -a arguments=(
        -sn
        -n
        --reason
        --stats-every 10s
    )

    if [[ "$target" == *:* ]]; then

        arguments+=(-6)

    fi

    timeout --kill-after=5s \
        "${TOOL_TIMEOUT:-300}" \
        nmap "${arguments[@]}" \
        -oX "${evidence}/discovery.xml" \
        -oN "${evidence}/discovery.txt" \
        -- "$target" || result=$?

    if (( result != 0 )); then

        nh_error "Host discovery failed: exit $result"

        return 1

    fi

    if ! reachable="$(python3 - \
        "${evidence}/discovery.xml" <<'PY'
import sys
import xml.etree.ElementTree as ET

root = ET.parse(sys.argv[1]).getroot()

finished = root.find("./runstats/finished")

if finished is None or finished.get("exit") != "success":
    sys.exit(1)

hosts = root.findall("./host/status")

print(sum(
    host.get("state") == "up"
    for host in hosts
))
PY
    )"; then

        nh_error "Invalid discovery evidence"

        return 1

    fi

    if (( reachable > 0 )); then

        nh_success "Host detected"

        nh_result "Reachable hosts" "$reachable"

    else

        nh_warn "No discovery response received"

        nh_info "Host may be filtering discovery probes"

    fi

    # Optional secondary reachability check

    if [[ "${ENABLE_FPING:-true}" == true ]] &&
       nh_tool_available fping; then

        nh_info "Checking ICMP response with Fping"

        local -a fping_args=(-c 2 -t 1000)

        if [[ "$target" == *:* ]]; then

            fping_args+=(-6)

        fi

        if timeout --kill-after=2s 10s \
            fping "${fping_args[@]}" \
            -- "$target" \
            > "${evidence}/fping.txt" 2>&1; then

            nh_success "ICMP response received"

        else

            nh_warn "ICMP response unavailable"

        fi

        cat "${evidence}/fping.txt"

    fi

    nh_success "Host discovery completed"

    return 0

}
