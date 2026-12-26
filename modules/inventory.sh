
#!/usr/bin/env bash

# ==================================================
# NETHUNT - SERVICE ENUMERATION ENGINE
# Author: Ajay Chouhan
# Version: 2.0.0
# ==================================================

nh_build_inventory() {

    local session_dir="${1:-}"

    if [[ ! -d "$session_dir/reports" ]]; then

        nh_error "Invalid session directory"

        return 1

    fi

    python3 \
        "${NH_ROOT}/modules/fingerprint.py" \
        "$session_dir"

}

nh_select_scripts() {

    local service="${1,,}"
    local tunnel="${2:-}"

    case "$service" in

        ftp)
            echo "ftp-syst"
            ;;

        ssh)
            echo "ssh-hostkey,ssh2-enum-algos"
            ;;

        telnet)
            echo "telnet-encryption"
            ;;

        http|http-proxy|http-alt)

            if [[ "$tunnel" == "ssl" ]]; then

                echo "http-title,http-headers,ssl-cert,ssl-enum-ciphers"

            else

                echo "http-title,http-headers"

            fi
            ;;

        https|https-alt)
            echo "http-title,http-headers,ssl-cert,ssl-enum-ciphers"
            ;;

        microsoft-ds|netbios-ssn)
            echo "smb-protocols,smb2-security-mode"
            ;;

        smtp|submission)
            echo "smtp-commands"
            ;;

        smtps)
            echo "smtp-commands,ssl-cert"
            ;;

        domain|dns)
            echo "dns-nsid"
            ;;

        mysql)
            echo "mysql-info"
            ;;

        redis)
            echo "redis-info"
            ;;

        ms-wbt-server|rdp)
            echo "rdp-enum-encryption"
            ;;

        ldap)
            echo "ldap-rootdse"
            ;;

        ldaps)
            echo "ldap-rootdse,ssl-cert"
            ;;

        vnc)
            echo "vnc-info"
            ;;

        ntp)
            echo "ntp-info"
            ;;

        *)
            echo ""
            ;;

    esac

}

nh_validate_endpoint() {

    python3 - "$1" "$2" "$3" <<'PY'
import ipaddress
import sys

try:

    ipaddress.ip_address(sys.argv[1])

    port = int(sys.argv[2])

    if not 1 <= port <= 65535:
        sys.exit(1)

    if sys.argv[3] not in ("tcp", "udp"):
        sys.exit(1)

except ValueError:

    sys.exit(1)

sys.exit(0)
PY

}

nh_run_nse() {

    local target="$1"
    local port="$2"
    local protocol="$3"
    local scripts="$4"
    local destination="$5"

    local result=0

    [[ -n "$scripts" ]] || return 2

    nh_validate_endpoint \
        "$target" "$port" "$protocol" || return 1

    mkdir -p "$destination" || return 1

    local -a arguments=(
        -n
        -Pn
        -p "$port"
        --reason
        --script "$scripts"
        --script-timeout 45s
        --max-retries 1
        -T3
    )

    if [[ "$target" == *:* ]]; then

        arguments+=(-6)

    fi

    if [[ "$protocol" == "udp" ]]; then

        if [[ "$EUID" -ne 0 ]]; then

            nh_skip "UDP NSE requires root privileges"

            return 2

        fi

        arguments+=(-sU)

    else

        arguments+=(-sT)

    fi

    nh_info "Nmap NSE: $scripts"

    timeout --kill-after=5s \
        "${TOOL_TIMEOUT:-300}" \
        nmap "${arguments[@]}" \
        -oX "$destination/nse.xml" \
        -oN "$destination/nse.txt" \
        -- "$target" || result=$?

    if (( result != 0 )); then

        nh_warn "NSE execution failed: $result"

        return 1

    fi

    if ! python3 \
        "${NH_ROOT}/modules/parser.py" \
        "$destination/nse.xml" \
        "$destination/nse.json"; then

        return 1

    fi

    if ! jq -e \
        '.scan_status == "success"' \
        "$destination/nse.json" >/dev/null; then

        return 1

    fi

    nh_success "NSE execution completed"

    return 0

}

nh_run_external_tool() {

    local tool="$1"
    local output="$2"

    shift 2

    if ! command -v "$tool" >/dev/null 2>&1; then

        nh_skip "$tool is not installed"

        return 2

    fi

    local result=0

    nh_info "Running $tool"

    timeout --kill-after=5s \
        "${TOOL_TIMEOUT:-300}" \
        "$tool" "$@" \
        > "$output" 2>&1 || result=$?

    if [[ -f "$output" ]]; then

        # Strip terminal control characters from
        # the displayed preview, not raw evidence.

        python3 - "$output" <<'PY'
import sys
from pathlib import Path

path = Path(sys.argv[1])

with path.open("rb") as handle:

    data = handle.read(16384)

text = data.decode("utf-8", errors="replace")

text = "".join(
    character
    if character.isprintable()
    or character in "\n\t"
    else "?"
    for character in text
)

print(text)
PY

    fi

    if (( result == 0 )); then

        nh_success "$tool completed"

        return 0

    fi

    nh_warn "$tool returned exit code $result"

    return 1

}

nh_run_service_tools() {

    local target="$1"
    local port="$2"
    local protocol="$3"
    local service="$4"
    local tunnel="$5"
    local destination="$6"

    local authority="$target"
    local scheme="http"

    if [[ "$target" == *:* ]]; then

        authority="[$target]"

    fi

    if [[ "$tunnel" == "ssl" ||
          "$service" == "https" ||
          "$service" == "https-alt" ]]; then

        scheme="https"

    fi

    case "$service" in

        ssh)

            nh_run_external_tool \
                ssh-audit \
                "$destination/ssh-audit.txt" \
                -p "$port" \
                "$target"
            ;;

        http|http-alt|http-proxy|https|https-alt)

            nh_run_external_tool \
                whatweb \
                "$destination/whatweb.txt" \
                --aggression=1 \
                --follow-redirect=never \
                "${scheme}://${authority}:${port}/"
            ;;

        domain|dns)

            nh_run_external_tool \
                dig \
                "$destination/dig.txt" \
                "@$target" \
                -p "$port" \
                version.bind TXT CH \
                +norecurse \
                +time=3 \
                +tries=1
            ;;

        *)

            return 2
            ;;

    esac

}

nh_service_checks() {

    local session_dir="$1"

    local inventory="$session_dir/reports/services.json"

    local evidence="$session_dir/evidence/service_checks"

    if [[ ! -f "$inventory" ]]; then

        nh_error "Service inventory unavailable"

        return 1

    fi

    mkdir -p "$evidence" || return 1

    local index=0
    local completed=0
    local failed=0
    local skipped=0

    local entry target port protocol
    local service tunnel scripts destination
    local nse_status tool_status result

    local entries

    if ! entries="$(jq -c '
        .services[]
        | select(.state == "open")
    ' "$inventory")"; then

        return 1

    fi

    while IFS= read -r entry; do

        [[ -n "$entry" ]] || continue

        index=$((index + 1))

        target="$(jq -r '.addresses[0] // empty' <<< "$entry")"

        port="$(jq -r '.port' <<< "$entry")"

        protocol="$(jq -r '.protocol' <<< "$entry")"

        service="$(jq -r '.service // "unknown"' <<< "$entry")"

        tunnel="$(jq -r '.tunnel // ""' <<< "$entry")"

        if ! nh_validate_endpoint \
            "$target" "$port" "$protocol"; then

            failed=$((failed + 1))

            continue

        fi

        destination="$evidence/service_${index}_${port}_${protocol}"

        mkdir -p "$destination" || return 1

        printf '\n'

        nh_info "$port/$protocol - $service"

        scripts="$(nh_select_scripts "$service" "$tunnel")"

        nse_status="not_applicable"
        tool_status="not_applicable"

        if [[ -n "$scripts" ]]; then

            result=0

            nh_run_nse \
                "$target" \
                "$port" \
                "$protocol" \
                "$scripts" \
                "$destination" || result=$?

            case "$result" in

                0) nse_status="completed" ;;

                2) nse_status="skipped" ;;

                *) nse_status="failed" ;;

            esac

        fi

        result=0

        nh_run_service_tools \
            "$target" \
            "$port" \
            "$protocol" \
            "$service" \
            "$tunnel" \
            "$destination" || result=$?

        case "$result" in

            0) tool_status="completed" ;;

            2) tool_status="skipped" ;;

            *) tool_status="failed" ;;

        esac

        jq -n \
            --arg target "$target" \
            --argjson port "$port" \
            --arg protocol "$protocol" \
            --arg service "$service" \
            --arg scripts "$scripts" \
            --arg nse_status "$nse_status" \
            --arg tool_status "$tool_status" \
            --arg evidence "$destination" \
            '{
                target: $target,
                port: $port,
                protocol: $protocol,
                service: $service,
                selected_scripts: $scripts,
                nse_status: $nse_status,
                tool_status: $tool_status,
                evidence: $evidence,
                host_vulnerability_confirmed: false
            }' > "$destination/status.json" || return 1

        if [[ "$nse_status" == "failed" ||
              "$tool_status" == "failed" ]]; then

            failed=$((failed + 1))

        elif [[ "$nse_status" == "completed" ||
                "$tool_status" == "completed" ]]; then

            completed=$((completed + 1))

        else

            skipped=$((skipped + 1))

        fi

    done <<< "$entries"

    jq -n \
        --argjson services "$index" \
        --argjson completed "$completed" \
        --argjson failed "$failed" \
        --argjson skipped "$skipped" \
        '{
            services: $services,
            completed: $completed,
            failed: $failed,
            skipped: $skipped
        }' > "$session_dir/reports/service_checks.json" || return 1

    printf '\n'

    nh_result "Services checked" "$index"
    nh_result "Completed" "$completed"
    nh_result "Failed" "$failed"
    nh_result "Skipped" "$skipped"

    if (( failed > 0 )); then

        return 2

    fi

    return 0

}

# Standalone execution

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then

    set -Eeuo pipefail

    NH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

    source "$NH_ROOT/config/settings.conf"
    source "$NH_ROOT/modules/logger.sh"

    nh_init_colors

    if [[ $# -eq 2 && "$1" == "--checks" ]]; then

        printf 'Only check authorized systems.\n'

        read -r -p "Confirm authorization [yes/no]: " consent

        [[ "$consent" == "yes" ]] || exit 1

        nh_service_checks "$2"

    elif [[ $# -eq 1 ]]; then

        nh_build_inventory "$1"

    else

        echo "Usage:"
        echo "  $0 SESSION_DIR"
        echo "  $0 --checks SESSION_DIR"

        exit 1

    fi

fi
