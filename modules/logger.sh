#!/usr/bin/env bash

# ==================================================
# NETHUNT - LIVE OUTPUT ENGINE
# Author: Ajay Chouhan
# ==================================================

NH_LOG_FILE=""

NH_RED=""
NH_GREEN=""
NH_YELLOW=""
NH_BLUE=""
NH_CYAN=""
NH_GRAY=""
NH_BOLD=""
NH_RESET=""

nh_init_colors() {

    if [[ "${COLOR_OUTPUT:-true}" == "true" ]] &&
       [[ -t 1 ]] &&
       [[ -z "${NO_COLOR:-}" ]]; then

        NH_RED=$'\033[31m'
        NH_GREEN=$'\033[32m'
        NH_YELLOW=$'\033[33m'
        NH_BLUE=$'\033[34m'
        NH_CYAN=$'\033[36m'
        NH_GRAY=$'\033[90m'
        NH_BOLD=$'\033[1m'
        NH_RESET=$'\033[0m'

    else

        NH_RED=""
        NH_GREEN=""
        NH_YELLOW=""
        NH_BLUE=""
        NH_CYAN=""
        NH_GRAY=""
        NH_BOLD=""
        NH_RESET=""

    fi

}

nh_log_init() {

    local log_dir="$1"
    local session="$2"

    mkdir -p "$log_dir" || return 1

    NH_LOG_FILE="${log_dir}/${session}.log"

    touch "$NH_LOG_FILE" || return 1

    nh_init_colors

}

nh_log() {

    local level="$1"

    shift

    local message="$*"
    local timestamp
    local symbol
    local color

    timestamp="$(date '+%Y-%m-%d %H:%M:%S')"

    case "$level" in

        SUCCESS)
            symbol="[+]"
            color="$NH_GREEN"
            ;;

        ERROR)
            symbol="[-]"
            color="$NH_RED"
            ;;

        WARNING)
            symbol="[!]"
            color="$NH_YELLOW"
            ;;

        OPEN)
            symbol="[OPEN]"
            color="$NH_GREEN"
            ;;

        SKIP)
            symbol="[SKIP]"
            color="$NH_GRAY"
            ;;

        DEBUG)
            symbol="[DEBUG]"
            color="$NH_GRAY"
            ;;

        *)
            symbol="[*]"
            color="$NH_CYAN"
            ;;

    esac

    if [[ -n "$NH_LOG_FILE" ]]; then

        printf '[%s] [%s] %s\n' \
            "$timestamp" \
            "$level" \
            "$message" \
            >> "$NH_LOG_FILE" || return 1

    fi

    if [[ "$level" == "DEBUG" ]] &&
       [[ "${VERBOSE:-false}" != "true" ]]; then

        return 0

    fi

    printf '%s%s%s %s\n' \
        "$color" \
        "$symbol" \
        "$NH_RESET" \
        "$message"

}

nh_info() {

    nh_log "INFO" "$@"

}

nh_success() {

    nh_log "SUCCESS" "$@"

}

nh_warn() {

    nh_log "WARNING" "$@"

}

nh_error() {

    nh_log "ERROR" "$@"

}

nh_open() {

    nh_log "OPEN" "$@"

}

nh_skip() {

    nh_log "SKIP" "$@"

}

nh_debug() {

    nh_log "DEBUG" "$@"

}

nh_section() {

    local number="$1"
    local heading="$2"

    printf '\n%s%s[%s] %s%s\n' \
        "$NH_BOLD" \
        "$NH_CYAN" \
        "$number" \
        "$heading" \
        "$NH_RESET"

    printf '%s\n' \
        "------------------------------------------------------------"

    if [[ -n "$NH_LOG_FILE" ]]; then

        printf '\n[%s] %s\n' \
            "$number" \
            "$heading" \
            >> "$NH_LOG_FILE"

    fi

}

nh_result() {

    local key="$1"
    local value="$2"

    printf '  %-18s : %s\n' \
        "$key" \
        "$value"

    if [[ -n "$NH_LOG_FILE" ]]; then

        printf '%s: %s\n' \
            "$key" \
            "$value" \
            >> "$NH_LOG_FILE"

    fi

}
