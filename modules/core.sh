#!/usr/bin/env bash

# ==================================================
# NETHUNT - CORE ENGINE
# Author: Ajay Chouhan
# ==================================================

NH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

NH_TARGET=""
NH_SESSION=""
NH_SESSION_DIR=""

NH_TARGETS=()
NH_AVAILABLE_TOOLS=()
NH_MISSING_TOOLS=()

# Application banner

nh_banner() {

    nh_init_colors

    printf '%s' "$NH_GREEN"

    cat <<'EOF'

 _   _ _____ _____ _   _ _   _ _   _ _____
| \ | | ____|_   _| | | | | | | \ | |_   _|
|  \| |  _|   | | | |_| | | | |  \| | | |
| |\  | |___  | | |  _  | |_| | |\  | | |
|_| \_|_____| |_| |_| |_|\___/|_| \_| |_|

EOF

    printf '%s' "$NH_RESET"

    printf ' Network Enumeration Framework\n'
    printf ' Version: %s\n' "$NETHUNT_VERSION"
    printf ' By - Ajay Chouhan\n\n'

}

# Legacy target validation

nh_validate_target() {

    local target="${1:-}"

    [[ -n "$target" ]] || return 1

    python3 - "$target" <<'PY'
import ipaddress
import re
import sys

target = sys.argv[1]

try:
    network = ipaddress.ip_network(
        target,
        strict=False
    )

    sys.exit(
        0 if network.version == 4 else 1
    )

except ValueError:
    pass

if re.fullmatch(r"[0-9./]+", target):
    sys.exit(1)

if len(target) > 253:
    sys.exit(1)

labels = target.rstrip(".").split(".")

for label in labels:

    if not re.fullmatch(
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
        label
    ):

        sys.exit(1)

sys.exit(0)
PY

}

# Normalize individual target inputs

nh_normalize_target() {

    local target="${1:-}"

    python3 - "$target" <<'PY'
import ipaddress
import re
import sys

from urllib.parse import urlsplit

value = sys.argv[1].strip()

def fail(message):
    print(message, file=sys.stderr)
    sys.exit(1)

if not value or len(value) > 2048:
    fail("Invalid target length")

if value.startswith("-"):
    fail("Invalid target prefix")

if any(
    c.isspace() or ord(c) < 32 or ord(c) == 127
    for c in value
):
    fail("Invalid target characters")

if "\\" in value:
    fail("Invalid target characters")

scheme = None
port = None
path = None

if "://" in value:

    try:
        parsed = urlsplit(value)

        if parsed.scheme not in ("http", "https"):
            fail("Unsupported URL scheme")

        if parsed.username is not None:
            fail("URL credentials are unsupported")

        if parsed.password is not None:
            fail("URL credentials are unsupported")

        if parsed.query or parsed.fragment:
            fail("Remove URL query and fragment")

        host = parsed.hostname

        if not host:
            fail("URL hostname missing")

        scheme = parsed.scheme

        port = parsed.port

        if port is None:
            port = 443 if scheme == "https" else 80

        if not 1 <= port <= 65535:
            fail("Invalid port")

        path = parsed.path or "/"

    except ValueError:
        fail("Malformed URL")

else:

    if "/" in value:
        fail("CIDR input is not enabled")

    host = value

host = host.rstrip(".")

if "%" in host:
    fail("Scoped addresses are unsupported")

try:

    address = ipaddress.ip_address(host)

    host = str(address)

except ValueError:

    if re.fullmatch(r"[0-9.]+", host):
        fail("Invalid IP address")

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        fail("Invalid hostname")

    if not host or len(host) > 253:
        fail("Invalid hostname length")

    for label in host.split("."):

        if not re.fullmatch(
            r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",
            label
        ):
            fail("Invalid hostname")

if scheme:

    authority = (
        f"[{host}]" if ":" in host else host
    )

    print(
        f"{scheme}://{authority}:{port}{path}"
    )

else:

    print(host)
PY

}

# Register a validated target

nh_add_target() {

    local raw="${1:-}"
    local normalized
    local existing

    if ! normalized="$(nh_normalize_target "$raw")"; then

        nh_error "Invalid target input"

        return 1

    fi

    for existing in "${NH_TARGETS[@]}"; do

        if [[ "$existing" == "$normalized" ]]; then

            return 0

        fi

    done

    if (( ${#NH_TARGETS[@]} >= MAX_TARGETS )); then

        nh_error "Maximum target limit reached"

        return 1

    fi

    NH_TARGETS+=("$normalized")

}

# Process comma-separated targets

nh_add_targets() {

    local input="$1"
    local target

    local -a entries=()

    if [[ -z "$input" ||
          "$input" == ,* ||
          "$input" == *, ||
          "$input" == *,,* ]]; then

        nh_error "Invalid target list"

        return 1

    fi

    IFS=',' read -r -a entries <<< "$input"

    for target in "${entries[@]}"; do

        nh_add_target "$target" || return 1

    done

}

# Load targets from a file

nh_load_targets() {

    local filename="$1"
    local line
    local size

    if [[ ! -f "$filename" ||
          ! -r "$filename" ]]; then

        nh_error "Target file unavailable: $filename"

        return 1

    fi

    size="$(wc -c < "$filename")" || return 1

    if (( size > 1048576 )); then

        nh_error "Target file exceeds 1 MB"

        return 1

    fi

    while IFS= read -r line ||
          [[ -n "$line" ]]; do

        line="${line%$'\r'}"

        # Trim surrounding whitespace

        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"

        [[ -z "$line" ]] && continue
        [[ "$line" == \#* ]] && continue

        nh_add_target "$line" || return 1

    done < "$filename"

}

# Required dependencies

nh_check_dependencies() {

    local missing=0
    local dependency

    local -a dependencies=(

        bash
        nmap
        curl
        jq
        python3
        date
        mkdir
        tee
        timeout
        cat

    )

    for dependency in "${dependencies[@]}"; do

        if ! command -v "$dependency" \
            >/dev/null 2>&1; then

            nh_error "Required dependency missing: $dependency"

            missing=1

        fi

    done

    return "$missing"

}

# Optional tool inventory

nh_detect_tools() {

    local tool

    NH_AVAILABLE_TOOLS=()
    NH_MISSING_TOOLS=()

    local -a tools=(

        nmap
        rustscan
        masscan
        fping
        arp-scan
        netdiscover
        nc
        whatweb
        httpx
        enum4linux-ng
        smbclient
        rpcclient
        snmpwalk
        dnsrecon
        dig
        sslscan
        testssl.sh
        ssh-audit
        nikto
        ldapsearch
        openssl

    )

    for tool in "${tools[@]}"; do

        if command -v "$tool" >/dev/null 2>&1; then

            NH_AVAILABLE_TOOLS+=("$tool")

        else

            NH_MISSING_TOOLS+=("$tool")

        fi

    done

}

nh_tool_available() {

    command -v "$1" >/dev/null 2>&1

}

# Session initialization

nh_create_session() {

    local timestamp
    local output_root
    local log_root

    timestamp="$(date '+%Y%m%d_%H%M%S')"

    NH_SESSION="nethunt_${timestamp}_$$"

    case "$OUTPUT_DIR" in

        /*)
            output_root="$OUTPUT_DIR"
            ;;

        *)
            output_root="${NH_ROOT}/${OUTPUT_DIR}"
            ;;

    esac

    case "$LOG_DIR" in

        /*)
            log_root="$LOG_DIR"
            ;;

        *)
            log_root="${NH_ROOT}/${LOG_DIR}"
            ;;

    esac

    NH_SESSION_DIR="${output_root}/${NH_SESSION}"

    mkdir -p \
        "${NH_SESSION_DIR}/evidence" \
        "${NH_SESSION_DIR}/reports" \
        "$log_root" || return 1

    nh_log_init \
        "$log_root" \
        "$NH_SESSION" || return 1

    nh_debug "Session: $NH_SESSION"
    nh_debug "Output: $NH_SESSION_DIR"

}

# Display essential configuration only

nh_show_configuration() {

    nh_result "Target" "$NH_TARGET"

    nh_result "Profile" "$SCAN_PROFILE"

    printf '\n'

}

# Legacy-compatible session metadata

nh_save_session() {

    local status="$1"
    local discovery_status="$2"
    local tcp_status="$3"
    local udp_status="$4"

    local destination

    destination="${NH_SESSION_DIR}/reports/session.json"

    jq -n \
        --arg version "$NETHUNT_VERSION" \
        --arg session "$NH_SESSION" \
        --arg target "$NH_TARGET" \
        --arg status "$status" \
        --arg profile "$SCAN_PROFILE" \
        --arg stage "$SCAN_STAGE" \
        --arg intelligence "$INTELLIGENCE_MODE" \
        --arg discovery "$discovery_status" \
        --arg tcp "$tcp_status" \
        --arg udp "$udp_status" \
        --arg tcp_ports "$TEST_TCP_PORTS" \
        --arg udp_ports "$TEST_UDP_PORTS" \
        --arg timestamp "$(date -Iseconds)" \
        '{
            version: $version,
            session_id: $session,
            target: $target,
            status: $status,
            profile: $profile,
            stage: $stage,
            intelligence: $intelligence,
            modules: {
                discovery: $discovery,
                tcp: $tcp,
                udp: $udp
            },
            port_scope: {
                tcp: $tcp_ports,
                udp: $udp_ports
            },
            timestamp: $timestamp
        }' > "${destination}.tmp" || return 1

    mv "${destination}.tmp" "$destination" || return 1

    nh_debug "Session metadata saved"

}
