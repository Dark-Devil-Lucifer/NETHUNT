
#!/usr/bin/env bash

# ==================================================
# NETHUNT - Network Enumeration Framework
# Author: Ajay Chouhan
# Version: 2.0.0
# ==================================================

set -Eeuo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$ROOT_DIR/config/settings.conf"
source "$ROOT_DIR/modules/logger.sh"
source "$ROOT_DIR/modules/core.sh"
source "$ROOT_DIR/modules/discovery.sh"
source "$ROOT_DIR/modules/portscan.sh"
source "$ROOT_DIR/modules/inventory.sh"

NETHUNT_VERSION="2.0.0"
INTELLIGENCE_MODE="online"
SCAN_STAGE="integrated"

SCAN_PROFILE="${DEFAULT_PROFILE:-standard}"

TCP_ENABLED=false
UDP_ENABLED=false

REPORT_HTML=false
REPORT_JSON=false
REPORT_TXT=false

DRY_RUN=false
WORKERS=1

TOTAL_TARGETS=0
SUCCESS_TARGETS=0
PARTIAL_TARGETS=0
FAILED_TARGETS=0

TOTAL_OPEN_SERVICES=0
TOTAL_CVE_MATCHES=0
TOTAL_CHECKED_SERVICES=0

ROOT_SESSION_DIR=""

declare -a REPORT_FLAGS=()


# ==================================================
# CLI HELP
# ==================================================

usage() {

    cat <<EOF

NETHUNT $NETHUNT_VERSION
Network Enumeration Framework
Developed by Ajay Chouhan

USAGE:

    bash nethunt.sh -t TARGET [OPTIONS]

TARGET OPTIONS:

    -t, --target TARGET    IP, hostname or HTTP(S) URL
    -l, --list FILE        Targets from a text file

SCAN OPTIONS:

    --tcp                 TCP enumeration
    --udp                 UDP enumeration
    --quick               Quick scan
    --full                Full port coverage
    --timeout SECONDS     Per-scan timeout
    --threads NUMBER      Sequential worker count: 1

REPORT OPTIONS:

    --html                HTML report
    --json                JSON report
    --txt                 Text report
    --all                 All report formats
    -o, --output DIR      Output directory

GENERAL OPTIONS:

    --dry-run             Validate without network activity
    --no-color            Disable terminal colors
    -v, --verbose         Verbose logging
    -V, --version         Show version
    -h, --help            Show help

DEFAULTS:

    Profile: standard
    Protocols: TCP and UDP
    Report: TXT
    Intelligence: Online NVD

Use only against systems you own or are authorized to test.

EOF

}


require_value() {

    if [[ $# -lt 2 ||
          -z "${2:-}" ||
          "${2:-}" == -* ]]; then

        echo "[-] Missing value for $1" >&2

        exit 1

    fi

}


# ==================================================
# ARGUMENT PROCESSING
# ==================================================

while (( $# > 0 )); do

    case "$1" in

        -t|--target)

            require_value "$@"

            nh_add_targets "$2" || exit 1

            shift 2
            ;;

        -l|--list)

            require_value "$@"

            nh_load_targets "$2" || exit 1

            shift 2
            ;;

        --tcp)

            TCP_ENABLED=true
            shift
            ;;

        --udp)

            UDP_ENABLED=true
            shift
            ;;

        --quick)

            SCAN_PROFILE="quick"
            shift
            ;;

        --full)

            SCAN_PROFILE="full"
            shift
            ;;

        --html)

            REPORT_HTML=true
            shift
            ;;

        --json)

            REPORT_JSON=true
            shift
            ;;

        --txt)

            REPORT_TXT=true
            shift
            ;;

        --all)

            REPORT_HTML=true
            REPORT_JSON=true
            REPORT_TXT=true

            shift
            ;;

        -o|--output)

            require_value "$@"

            OUTPUT_DIR="$2"

            shift 2
            ;;

        --timeout)

            require_value "$@"

            SCAN_TIMEOUT="$2"

            shift 2
            ;;

        --threads)

            require_value "$@"

            WORKERS="$2"

            shift 2
            ;;

        --dry-run)

            DRY_RUN=true
            shift
            ;;

        --no-color)

            COLOR_OUTPUT=false
            shift
            ;;

        -v|--verbose)

            VERBOSE=true
            shift
            ;;

        -V|--version)

            echo "NETHUNT $NETHUNT_VERSION"

            exit 0
            ;;

        -h|--help)

            usage

            exit 0
            ;;

        *)

            echo "[-] Unknown option: $1" >&2

            exit 1
            ;;

    esac

done


# ==================================================
# CONFIGURATION VALIDATION
# ==================================================

nh_init_colors

TOTAL_TARGETS="${#NH_TARGETS[@]}"

if (( TOTAL_TARGETS == 0 )); then

    nh_error "No targets specified"

    exit 1

fi

if [[ "$WORKERS" != "1" ]]; then

    nh_error "Parallel workers are not supported yet"

    exit 1

fi

if [[ ! "$SCAN_TIMEOUT" =~ ^[0-9]{1,4}$ ]]; then

    nh_error "Invalid timeout"

    exit 1

fi

SCAN_TIMEOUT=$((10#$SCAN_TIMEOUT))

if (( SCAN_TIMEOUT < 10 ||
      SCAN_TIMEOUT > 3600 )); then

    nh_error "Timeout must be between 10 and 3600 seconds"

    exit 1

fi

if [[ "$TCP_ENABLED" == false &&
      "$UDP_ENABLED" == false ]]; then

    TCP_ENABLED=true
    UDP_ENABLED=true

fi

if [[ "$REPORT_HTML" == false &&
      "$REPORT_JSON" == false &&
      "$REPORT_TXT" == false ]]; then

    REPORT_TXT=true

fi

[[ "$REPORT_HTML" == true ]] && REPORT_FLAGS+=(--html)
[[ "$REPORT_JSON" == true ]] && REPORT_FLAGS+=(--json)
[[ "$REPORT_TXT" == true ]] && REPORT_FLAGS+=(--txt)


# ==================================================
# PORT PROFILE SELECTION
# ==================================================

case "$SCAN_PROFILE" in

    quick)

        ACTIVE_TCP_PORTS="${QUICK_TCP_PORTS:-1-1024}"

        ACTIVE_UDP_PORTS="${QUICK_UDP_PORTS:-53,67,68,123,161}"
        ;;

    standard)

        ACTIVE_TCP_PORTS="1-1024,3306,3389,5432,5900,6379,8000,8080,8443,9200"

        ACTIVE_UDP_PORTS="53,67,68,69,123,137,138,161,162,500,514,1900,4500,5353"
        ;;

    full)

        ACTIVE_TCP_PORTS="1-65535"

        ACTIVE_UDP_PORTS="1-65535"
        ;;

    *)

        nh_error "Invalid scan profile"

        exit 1
        ;;

esac

nh_validate_ports "$ACTIVE_TCP_PORTS" || exit 1

nh_validate_ports "$ACTIVE_UDP_PORTS" || exit 1


# ==================================================
# TARGET NORMALIZATION
# ==================================================

nh_target_details() {

    python3 - "$1" <<'PY'
import json
import sys
from urllib.parse import urlsplit

target = sys.argv[1]

if target.startswith(("http://", "https://")):

    parsed = urlsplit(target)

    print(json.dumps({
        "original": target,
        "host": parsed.hostname,
        "port": parsed.port or (
            443 if parsed.scheme == "https" else 80
        ),
        "type": "url"
    }))

else:

    print(json.dumps({
        "original": target,
        "host": target,
        "port": None,
        "type": "host"
    }))
PY

}


# ==================================================
# DRY RUN
# ==================================================

if [[ "$DRY_RUN" == true ]]; then

    nh_banner

    nh_result "Profile" "$SCAN_PROFILE"
    nh_result "Targets" "$TOTAL_TARGETS"
    nh_result "TCP" "$TCP_ENABLED"
    nh_result "UDP" "$UDP_ENABLED"
    nh_result "TCP scope" "$ACTIVE_TCP_PORTS"
    nh_result "UDP scope" "$ACTIVE_UDP_PORTS"
    nh_result "HTML" "$REPORT_HTML"
    nh_result "JSON" "$REPORT_JSON"
    nh_result "TXT" "$REPORT_TXT"
    nh_result "Workers" "$WORKERS"
    nh_result "Timeout" "${SCAN_TIMEOUT}s"
    nh_result "Intelligence" "online"

    printf '\nValidated targets:\n'

    for target in "${NH_TARGETS[@]}"; do

        printf '  %s\n' "$target"

    done

    nh_success "Configuration validated"

    nh_info "No network activity performed"

    exit 0

fi


# ==================================================
# AUTHORIZATION AND SESSION
# ==================================================

nh_check_dependencies || exit 1

nh_detect_tools

nh_banner

printf '\nAuthorized assessment targets:\n'

for target in "${NH_TARGETS[@]}"; do

    printf '  %s\n' "$target"

done

printf '\n'

read -r -p "Confirm authorization [yes/no]: " consent

if [[ "$consent" != "yes" ]]; then

    nh_error "Authorization not confirmed"

    exit 1

fi

nh_create_session || exit 1

ROOT_SESSION_DIR="$NH_SESSION_DIR"

trap 'nh_warn "Scan interrupted"; exit 130' INT TERM


# ==================================================
# EVIDENCE PARSING
# ==================================================

parse_evidence() {

    local protocol="$1"

    python3 \
        "$ROOT_DIR/modules/parser.py" \
        "$NH_SESSION_DIR/evidence/${protocol}.xml" \
        "$NH_SESSION_DIR/reports/${protocol}.json" \
        || return 1

    jq -e \
        '.scan_status == "success"' \
        "$NH_SESSION_DIR/reports/${protocol}.json" \
        >/dev/null

}


# ==================================================
# LIVE SERVICE DISPLAY
# ==================================================

show_services() {

    local inventory="$1"

    printf '\n%-12s %-18s %-25s %s\n' \
        "PORT" "SERVICE" "PRODUCT" "VERSION"

    printf '%s\n' \
        "--------------------------------------------------------------------------"

    jq -r '
        .services[]
        | [
            ((.port | tostring) + "/" + .protocol),
            (.service // "unknown"),
            (.product // "unknown"),
            (.version.raw // "unknown")
        ]
        | map(gsub("[[:cntrl:]]"; "?"))
        | @tsv
    ' "$inventory" |

    while IFS=$'\t' read -r port service product version; do

        printf '%-12s %-18s %-25s %s\n' \
            "$port" "$service" "$product" "$version"

    done

}


# ==================================================
# SESSION METADATA
# ==================================================

save_target_metadata() {

    local status="$1"
    local discovery="$2"
    local tcp="$3"
    local udp="$4"
    local fingerprint="$5"
    local cve="$6"
    local checks="$7"
    local report="$8"
    local scan_host="$9"
    local tcp_scope="${10}"

    jq -n \
        --arg version "$NETHUNT_VERSION" \
        --arg target "$NH_TARGET" \
        --arg scan_host "$scan_host" \
        --arg session "$NH_SESSION" \
        --arg status "$status" \
        --arg profile "$SCAN_PROFILE" \
        --arg discovery "$discovery" \
        --arg tcp "$tcp" \
        --arg udp "$udp" \
        --arg fingerprint "$fingerprint" \
        --arg cve "$cve" \
        --arg checks "$checks" \
        --arg report "$report" \
        --arg tcp_scope "$tcp_scope" \
        --arg udp_scope "$ACTIVE_UDP_PORTS" \
        --arg timestamp "$(date -Iseconds)" \
        '{
            version: $version,
            target: $target,
            scan_host: $scan_host,
            session_id: $session,
            status: $status,
            profile: $profile,
            intelligence: "online",
            timestamp: $timestamp,
            modules: {
                discovery: $discovery,
                tcp: $tcp,
                udp: $udp,
                fingerprinting: $fingerprint,
                cve_lookup: $cve,
                service_checks: $checks,
                reporting: $report
            },
            port_scope: {
                tcp: $tcp_scope,
                udp: $udp_scope
            }
        }' > "$NH_SESSION_DIR/reports/session.json"

}


# ==================================================
# COMPLETE TARGET WORKFLOW
# ==================================================

scan_target() {

    local target="$1"
    local index="$2"

    local discovery_status="pending"
    local tcp_status="disabled"
    local udp_status="disabled"
    local fingerprint_status="not_run"
    local cve_status="not_run"
    local checks_status="not_run"
    local report_status="not_run"

    local errors=0
    local skipped=0
    local successful_scans=0
    local result=0

    local details scan_host url_port
    local tcp_scope="$ACTIVE_TCP_PORTS"

    NH_TARGET="$target"

    NH_SESSION_DIR="$ROOT_SESSION_DIR/target_${index}"

    mkdir -p \
        "$NH_SESSION_DIR/evidence" \
        "$NH_SESSION_DIR/reports" || return 1

    details="$(nh_target_details "$target")" || return 1

    scan_host="$(jq -r '.host' <<< "$details")"

    url_port="$(jq -r '.port // empty' <<< "$details")"

    if [[ -n "$url_port" ]]; then

        tcp_scope="${tcp_scope},${url_port}"

    fi

    printf '\n============================================================\n'

    nh_result "Target" "$target"
    nh_result "Progress" "$index/$TOTAL_TARGETS"

    printf '============================================================\n'


    # STAGE 01: HOST DISCOVERY

    nh_section "01" "HOST DISCOVERY"

    if nh_discover_host "$scan_host"; then

        discovery_status="success"

    else

        discovery_status="failed"

        errors=$((errors + 1))

    fi


    # STAGE 02: PORT ENUMERATION

    nh_section "02" "PORT ENUMERATION"

    if [[ "$TCP_ENABLED" == true ]]; then

        if nh_scan_tcp "$scan_host" "$tcp_scope" &&
           parse_evidence tcp; then

            tcp_status="success"

            successful_scans=$((successful_scans + 1))

        else

            tcp_status="failed"

            errors=$((errors + 1))

        fi

    fi

    if [[ "$UDP_ENABLED" == true ]]; then

        if [[ "$EUID" -ne 0 ]]; then

            nh_skip "UDP scanning requires root"

            udp_status="skipped"

            skipped=$((skipped + 1))

        elif nh_scan_udp "$scan_host" "$ACTIVE_UDP_PORTS" &&
             parse_evidence udp; then

            udp_status="success"

            successful_scans=$((successful_scans + 1))

        else

            udp_status="failed"

            errors=$((errors + 1))

        fi

    fi


    # STAGE 03: SERVICE FINGERPRINTING

    nh_section "03" "SERVICE FINGERPRINTING"

    local inventory="$NH_SESSION_DIR/reports/services.json"

    if (( successful_scans > 0 )); then

        if nh_build_inventory "$NH_SESSION_DIR"; then

            fingerprint_status="success"

            show_services "$inventory"

            local open_count

            open_count="$(jq -r \
                '.summary.open_services // 0' \
                "$inventory")"

            TOTAL_OPEN_SERVICES=$(
                (exit 0) >/dev/null
                echo "$((TOTAL_OPEN_SERVICES + open_count))"
            )

        else

            fingerprint_status="failed"

            errors=$((errors + 1))

        fi

    else

        nh_skip "No successful port scan evidence"

    fi


    # STAGE 04: ONLINE CVE LOOKUP

    nh_section "04" "CVE LOOKUP"

    if [[ "$fingerprint_status" == "success" ]]; then

        result=0

        python3 \
            "$ROOT_DIR/intelligence/cve_lookup.py" \
            --inventory "$inventory" || result=$?

        case "$result" in

            0)

                cve_status="success"
                ;;

            2)

                cve_status="partial"

                errors=$((errors + 1))
                ;;

            *)

                cve_status="failed"

                errors=$((errors + 1))
                ;;

        esac

        local cve_count

        cve_count="$(jq -r \
            '.cve_summary.unique_cves // 0' \
            "$inventory")"

        TOTAL_CVE_MATCHES=$((TOTAL_CVE_MATCHES + cve_count))

    else

        nh_skip "Service inventory unavailable"

    fi


    # STAGE 05: DEEP SERVICE ENUMERATION

    nh_section "05" "DEEP SERVICE ENUMERATION"

    if [[ "$fingerprint_status" == "success" ]]; then

        result=0

        nh_service_checks \
            "$NH_SESSION_DIR" || result=$?

        case "$result" in

            0)

                checks_status="success"
                ;;

            2)

                checks_status="partial"

                errors=$((errors + 1))
                ;;

            *)

                checks_status="failed"

                errors=$((errors + 1))
                ;;

        esac

        local checks_file="$NH_SESSION_DIR/reports/service_checks.json"

        if [[ -f "$checks_file" ]]; then

            local completed

            completed="$(jq -r \
                '.completed // 0' \
                "$checks_file")"

            TOTAL_CHECKED_SERVICES=$((TOTAL_CHECKED_SERVICES + completed))

        fi

    else

        nh_skip "Service inventory unavailable"

    fi


    # FINAL STATUS

    local final_status="success"

    if (( successful_scans == 0 )) ||
       [[ "$fingerprint_status" == "failed" ]]; then

        final_status="failed"

    elif (( errors > 0 || skipped > 0 )); then

        final_status="partial"

    fi


    # SAVE REPORTS WITHOUT A SEPARATE STAGE

    if [[ "$fingerprint_status" == "success" ]]; then

        report_status="success"

        save_target_metadata \
            "$final_status" \
            "$discovery_status" \
            "$tcp_status" \
            "$udp_status" \
            "$fingerprint_status" \
            "$cve_status" \
            "$checks_status" \
            "$report_status" \
            "$scan_host" \
            "$tcp_scope" || return 1

        if ! python3 \
            "$ROOT_DIR/modules/fingerprint.py" \
            "$NH_SESSION_DIR" \
            --final \
            "${REPORT_FLAGS[@]}"; then

            report_status="failed"

            final_status="partial"

        fi

    fi

    save_target_metadata \
        "$final_status" \
        "$discovery_status" \
        "$tcp_status" \
        "$udp_status" \
        "$fingerprint_status" \
        "$cve_status" \
        "$checks_status" \
        "$report_status" \
        "$scan_host" \
        "$tcp_scope" || return 1

    printf '\n'

    nh_result "Target status" "$final_status"

    case "$final_status" in

        success) return 0 ;;

        partial) return 2 ;;

        *) return 1 ;;

    esac

}


# ==================================================
# MULTI-TARGET EXECUTION
# ==================================================

index=0

for target in "${NH_TARGETS[@]}"; do

    index=$((index + 1))

    result=0

    scan_target "$target" "$index" || result=$?

    case "$result" in

        0)

            SUCCESS_TARGETS=$((SUCCESS_TARGETS + 1))
            ;;

        2)

            PARTIAL_TARGETS=$((PARTIAL_TARGETS + 1))
            ;;

        *)

            FAILED_TARGETS=$((FAILED_TARGETS + 1))
            ;;

    esac

done


# ==================================================
# FINAL SCAN SUMMARY
# ==================================================

NH_SESSION_DIR="$ROOT_SESSION_DIR"

printf '\n============================================================\n'
printf 'SCAN SUMMARY\n'
printf '============================================================\n'

nh_result "Total targets" "$TOTAL_TARGETS"
nh_result "Successful" "$SUCCESS_TARGETS"
nh_result "Partial" "$PARTIAL_TARGETS"
nh_result "Failed" "$FAILED_TARGETS"
nh_result "Open services" "$TOTAL_OPEN_SERVICES"
nh_result "CVE matches" "$TOTAL_CVE_MATCHES"
nh_result "Services checked" "$TOTAL_CHECKED_SERVICES"
nh_result "Evidence" "$ROOT_SESSION_DIR"
nh_result "Log" "$NH_LOG_FILE"

jq -n \
    --arg version "$NETHUNT_VERSION" \
    --argjson targets "$TOTAL_TARGETS" \
    --argjson successful "$SUCCESS_TARGETS" \
    --argjson partial "$PARTIAL_TARGETS" \
    --argjson failed "$FAILED_TARGETS" \
    --argjson services "$TOTAL_OPEN_SERVICES" \
    --argjson cves "$TOTAL_CVE_MATCHES" \
    --argjson checked "$TOTAL_CHECKED_SERVICES" \
    '{
        version: $version,
        targets: $targets,
        successful: $successful,
        partial: $partial,
        failed: $failed,
        open_services: $services,
        cve_matches_per_target_total: $cves,
        services_checked: $checked
    }' > "$ROOT_SESSION_DIR/reports/summary.json"

printf '\n'

if (( FAILED_TARGETS == TOTAL_TARGETS )); then

    nh_error "Enumeration failed"

    exit 1

elif (( PARTIAL_TARGETS > 0 || FAILED_TARGETS > 0 )); then

    nh_warn "Enumeration completed with limitations"

    exit 2

else

    nh_success "Enumeration completed"

    exit 0

fi
