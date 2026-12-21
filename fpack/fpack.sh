#!/bin/bash
# maravento.com
#
################################################################################
#
# fpack -- file extensions, patterns and user-agents to block
# FILE: fpack/fpack.sh
#
# USAGE:
# COMMAND        ACTION
# bash fpack.sh  Run (no arguments)
#
# LOG: fpack.log, in the directory where this script is located
#
################################################################################

set -uo pipefail

# no-root check
if [ "$(id -u)" == "0" ]; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') ERROR: This script should not be run as root -abort" >&2
    exit 1
fi

# ------------------------------------------------------------------------------
# REQUIREMENTS
# ------------------------------------------------------------------------------

# awk is a command, not a package: check it before its first use
command -v awk >/dev/null 2>&1 || { echo "$(date '+%Y-%m-%d %H:%M:%S') ERROR: awk not found -abort" >&2; exit 1; }

# prevent overlapping runs
script_lock="/var/lock/$(basename "$0" .sh).lock"
(umask 077; : >> "$script_lock") || {
    echo "$(date '+%Y-%m-%d %H:%M:%S') ERROR: cannot open $(basename "$script_lock") -abort" >&2
    exit 1
}
exec 200>"$script_lock"
if ! flock -n 200; then
    echo "$(date '+%Y-%m-%d %H:%M:%S') ERROR: script $(basename "$0") is already running -abort" >&2
    exit 1
fi

# logging
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
log_file="$script_dir/fpack.log"
{ > "$log_file"; } 2>/dev/null || true
log() {
    local log_msg="$(date '+%Y-%m-%d %H:%M:%S') $1"
    echo "$log_msg" >> "$log_file" 2>/dev/null || true
    if [[ "$1" == ERROR:* ]]; then
        echo "$log_msg" >&2
    else
        echo "$log_msg"
    fi
}

package_installed() {
    [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = installed ]
}

# dependencies
for dep_pkg in wget curl grep sed coreutils util-linux libc-bin iproute2; do
    if ! package_installed "$dep_pkg"; then
        log "ERROR: dependency '$dep_pkg' is not installed -abort"
        exit 1
    fi
done

# check ipv4 interfaces
list_ifaces() {
    ip -br link show 2>/dev/null | awk '$1 != "lo" {sub(/@.*/, "", $1); printf "%s %s\n", $1, ($2 == "UP") ? "UP" : "DOWN"}'
}

list_ipv4_ifaces() {
    local iface state
    while read -r iface state; do
        [ "$state" = UP ] || continue
        if ip -4 -o addr show dev "$iface" scope global 2>/dev/null \
            | awk '$4 != "" {found=1} END {exit !found}'; then
            printf '%s\n' "$iface"
        fi
    done < <(list_ifaces)
}

check_ipv4_interfaces() {
    local max_attempts=24 attempt=1

    while (( attempt <= max_attempts )); do
        if [ -n "$(list_ipv4_ifaces)" ]; then
            return 0
        fi
        if (( attempt == 1 )); then
            log "INFO: waiting for an interface with IPv4..."
        fi
        attempt=$((attempt + 1))
        sleep 5
    done

    log "ERROR: no interface with IPv4 -abort"
    exit 1
}

# check internet
check_internet() {
    local max_attempts=24 attempt=1

    while (( attempt <= max_attempts )); do
        if getent hosts www.google.com >/dev/null 2>&1; then
            return 0
        fi
        if (( attempt == 1 )); then
            log "INFO: waiting for internet..."
        fi
        attempt=$((attempt + 1))
        sleep 5
    done

    log "ERROR: no internet connection -abort"
    exit 1
}

check_ipv4_interfaces
check_internet

# Start
log "INFO: fpack start..."

# ------------------------------------------------------------------------------
# VARIABLES
# ------------------------------------------------------------------------------

cd "$script_dir" || { log "ERROR: cannot enter $(basename "$script_dir") path -abort"; exit 1; }

src_dir="rw"
ua_dir="ua"

tmp_dir=$(mktemp -d) || {
    log "ERROR: cannot create temporary directory -abort"
    exit 1
}
trap '[ -n "$tmp_dir" ] && rm -rf "$tmp_dir"' EXIT

tmp_file=$(mktemp "${tmp_dir}/output_lst.XXXXXX") || {
    log "ERROR: cannot create temporary file -abort"
    exit 1
}

wget_opts='wget -q --retry-connrefused --timeout=10 --tries=4'

# ------------------------------------------------------------------------------
# FUNCTIONS
# ------------------------------------------------------------------------------

# source check
check_url() {
    local source_url="$1" http_code
    http_code=$(curl -k -s -o /dev/null -w '%{http_code}' -I -L --connect-timeout 5 --max-time 15 --retry 1 "$source_url")
    case "$http_code" in
        2*|405) return 0 ;;
        000) log "TIMEOUT: $source_url" ;;
        5*)  log "BUSY: $http_code $source_url" ;;
        404|410) log "BROKEN: $http_code $source_url" ;;
        *)   log "HTTP_ERROR: $http_code $source_url" ;;
    esac
    return 1
}

# bad User-Agents
ua_url="https://raw.githubusercontent.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker/refs/heads/master/_generator_lists/bad-user-agents.list"
if check_url "$ua_url"; then
    if $wget_opts -O "${tmp_dir}/bad-user-agents.list" "$ua_url"; then
        if ! { sed -E 's/\\//g' "${tmp_dir}/bad-user-agents.list" |
            sort -u > "${tmp_dir}/blockua.txt"; }; then
            log "ERROR: cannot build blockua.txt -abort"
            exit 1
        fi
        if ! cp "${tmp_dir}/blockua.txt" "${ua_dir}/blockua.txt"; then
            log "ERROR: cannot publish blockua.txt -abort"
            exit 1
        fi
        log "SAVED: $(basename "$ua_url")"
    else
        log "PARTIAL: $ua_url"
    fi
fi

: > "${tmp_dir}/source_lst.txt"

# ransomware
rw() {
    check_url "$1" || return 1
    printf '\n' >> "${tmp_dir}/source_lst.txt" || {
        log "ERROR: cannot separate ransomware sources -abort"
        exit 1
    }
    if $wget_opts "$1" -O - >> "${tmp_dir}/source_lst.txt"; then
        log "SAVED: $(basename "$1")"
        return 0
    else
        log "PARTIAL: $1"
        return 1
    fi
}
rw 'https://raw.githubusercontent.com/dannyroemhild/ransomware-fileext-list/refs/heads/master/fileextlist.txt' && sleep 1 || true
rw 'https://raw.githubusercontent.com/eshlomo1/Ransomware-NOTE/refs/heads/main/ransomware-extension-list.txt' && sleep 1 || true
rw 'https://raw.githubusercontent.com/giacomoarru/ransomware-extensions-2024/refs/heads/main/ransomware-extensions.txt' && sleep 1 || true
#rw 'https://raw.githubusercontent.com/kinomakino/ransomware_file_extensions/master/extensions.csv' && sleep 1 || true
rw 'https://raw.githubusercontent.com/nspoab/malicious_extensions/refs/heads/main/list1' && sleep 1 || true

if [ -s "${src_dir}/rw.txt" ]; then
    if ! { printf '\n' >> "${tmp_dir}/source_lst.txt" &&
        cat "${src_dir}/rw.txt" >> "${tmp_dir}/source_lst.txt"; }; then
        log "ERROR: cannot read rw.txt -abort"
        exit 1
    fi
fi

# normalize raw entries: keep only ASCII, trim whitespace, drop empty lines
LC_ALL=C grep -v '[^[:print:][:space:]]' "${tmp_dir}/source_lst.txt" | sed -E 's/[[:space:]]+$//; s/^[[:space:]]+//' | sed '/^$/d' | sort -u > "${tmp_dir}/normalized_lst.txt"
pipe_status=("${PIPESTATUS[@]}")
if [ "${pipe_status[0]}" -gt 1 ] || [ "${pipe_status[1]}" -ne 0 ] ||
    [ "${pipe_status[2]}" -ne 0 ] || [ "${pipe_status[3]}" -ne 0 ]; then
    log "ERROR: cannot normalize source lists -abort"
    exit 1
fi

# Treat "ext", ".ext", "_ext", "-ext", "*ext" and "*.ext" as the same idea:
# normalize all to "*.ext"
# - "ext"   (bare alnum start, no dot/asterisk) -> "*.ext"
# - ".ext"  (leading dot, no asterisk)          -> "*.ext"
# - "_ext"/"-ext" (leading underscore/hyphen)   -> "*._ext" / "*.-ext"
# - "*ext"  (leading wildcard, missing the dot) -> "*.ext"
# - "*.ext" (already correct)                   -> unchanged
if ! { sed -E 's/^([a-zA-Z0-9][^*[:space:]]*)$/*.\1/; s/^\.([^*[:space:]]*)$/*.\1/; s/^([_-][^*[:space:]]*)$/*.\1/; s/^\*([^.*[:space:]][^*[:space:]]*)$/*.\1/' "${tmp_dir}/normalized_lst.txt" | sort -u > "${tmp_dir}/normalized_lst2.txt" &&
    mv "${tmp_dir}/normalized_lst2.txt" "${tmp_dir}/normalized_lst.txt"; }; then
    log "ERROR: cannot unify extension patterns -abort"
    exit 1
fi

# Keep only simple "*.ext" patterns (single leading wildcard, no internal
# wildcards or whitespace). Anything else (bare filenames, multi-wildcard
# patterns, patterns with embedded spaces) is not supported by the Squid
# generation below and is set aside instead of silently corrupting the
# generated ACL.
#
# Entries containing bracketed ID/key placeholders such as "[ID-KEY]" or
# "[ID]" are also discarded: external source lists use this as template
# notation (the attacker substitutes a real ID/key at infection time), so
# it never appears literally in real file extensions and would only
# generate a dead rule.
#
# Entries containing other unescaped regex/glob metacharacters
# ([ ] @ { } ( ) ? ^ | \) are discarded as well: square brackets are
# character classes (not literals) in Squid regex, '?' and '^' are active
# wildcards/anchors, '|' is an alternation that would turn one entry into
# a match-anything rule, '\' escapes the next character, and '@'/'{'/'}'/
# '('/')' combined with brackets produce malformed or unintended ACL
# rules, e.g. "*.[attacker@tuta.io].kix" or "*.CROWN!?".
unsafe_pattern='\[[A-Za-z]*ID[A-Za-z_-]*\]|\[KEY\]|[][@{}()?^|\\]'
grep -E '^\*\.[^*[:space:]]+$' "${tmp_dir}/normalized_lst.txt" | grep -E -v "${unsafe_pattern}" > "${tmp_dir}/output_lst.txt"
pipe_status=("${PIPESTATUS[@]}")
if [ "${pipe_status[0]}" -gt 1 ] || [ "${pipe_status[1]}" -gt 1 ]; then
    log "ERROR: cannot select supported patterns -abort"
    exit 1
fi

grep -E -v '^\*\.[^*[:space:]]+$' "${tmp_dir}/normalized_lst.txt" > "${tmp_dir}/discarded_lst.txt"
if [ "$?" -gt 1 ]; then
    log "ERROR: cannot select unsupported patterns -abort"
    exit 1
fi

grep -E '^\*\.[^*[:space:]]+$' "${tmp_dir}/normalized_lst.txt" | grep -E "${unsafe_pattern}" >> "${tmp_dir}/discarded_lst.txt"
pipe_status=("${PIPESTATUS[@]}")
if [ "${pipe_status[0]}" -gt 1 ] || [ "${pipe_status[1]}" -gt 1 ]; then
    log "ERROR: cannot select unsafe patterns -abort"
    exit 1
fi

if ! sort -u -o "${tmp_dir}/discarded_lst.txt" "${tmp_dir}/discarded_lst.txt"; then
    log "ERROR: cannot sort discarded patterns -abort"
    exit 1
fi

# Discarded lst
if [ -s "${tmp_dir}/discarded_lst.txt" ]; then
    log "INFO: $(wc -l < "${tmp_dir}/discarded_lst.txt") entries discarded"
fi

# Apply administrator-defined whitelist (exact match exclusions)
if [ -s "${src_dir}/wl.txt" ]; then
    grep -Fivx -f "${src_dir}/wl.txt" "${tmp_dir}/output_lst.txt" > "$tmp_file"
    if [ "$?" -gt 1 ]; then
        log "ERROR: cannot apply wl.txt -abort"
        exit 1
    fi
else
    if ! cp "${tmp_dir}/output_lst.txt" "$tmp_file"; then
        log "ERROR: cannot copy selected patterns -abort"
        exit 1
    fi
fi
if ! mv "$tmp_file" "${tmp_dir}/output_lst.txt"; then
    log "ERROR: cannot keep selected patterns -abort"
    exit 1
fi

# Discard entries that look like ransom-note filenames rather than real
# encryption extensions:
# - ends in a whitelisted document extension (*.ext), or
# - ends in an extra segment plus a whitelisted extension (*.algo.ext),
#   e.g. "*.DATA_RECOVERY.html", "*.README.txt"
# - the extension segment itself is implausibly long (ransom note names
#   or attacker IDs, e.g. "*.NEED_TO_MAKE_THE_PAYMENT_IN_MAXIM_24_HOURS...")
if [ -s "${src_dir}/wl.txt" ]; then
    if ! wl_extensions=$(grep -v '^#' "${src_dir}/wl.txt" | grep -v '^$' | sed 's/^\*\.//; s/[]^$.+*?{}()|[]/\\&/g' | paste -sd '|' -
        pipe_status=("${PIPESTATUS[@]}")
        [ "${pipe_status[0]}" -le 1 ] && [ "${pipe_status[1]}" -le 1 ] &&
            [ "${pipe_status[2]}" -eq 0 ] && [ "${pipe_status[3]}" -eq 0 ]); then
        log "ERROR: cannot read wl.txt extensions -abort"
        exit 1
    fi
    grep -iE -v "^\*\.(${wl_extensions})\$|^\*\.[^.]+\.(${wl_extensions})\$" "${tmp_dir}/output_lst.txt" > "$tmp_file"
    if [ "$?" -gt 1 ]; then
        log "ERROR: cannot apply wl.txt extensions -abort"
        exit 1
    fi
    if ! mv "$tmp_file" "${tmp_dir}/output_lst.txt"; then
        log "ERROR: cannot keep filtered patterns -abort"
        exit 1
    fi
fi

if ! { awk '{seg=$0; sub(/^\*\./,"",seg); if (length(seg) <= 35) print}' "${tmp_dir}/output_lst.txt" > "$tmp_file" &&
    mv "$tmp_file" "${tmp_dir}/output_lst.txt"; }; then
    log "ERROR: cannot apply length filter -abort"
    exit 1
fi

# For Squid Extensions/Patterns
# Each rule also covers variants (one letter and digits), except when a
# variant would match an extension of wl.txt
if ! { awk -v wl="${src_dir}/wl.txt" '
    BEGIN {
        while ((getline line < wl) > 0)
            if (line ~ /^\*\.[^.*]+$/ && match(tolower(line), /[a-z][0-9]*$/))
                base[tolower(substr(line, 3, RSTART - 3))]
    }
    {
        ext = substr($0, 3)
        variant = (tolower(ext) in base) ? "" : "([a-zA-Z][0-9]*)?"
        gsub(/[][(){}+.$]/, "\\\\&", ext)
        print "^[^?]*\\." ext variant "(\\?.*)?$"
    }' "${tmp_dir}/output_lst.txt" |
    sort -u > "${tmp_dir}/rwext.txt"; }; then
    log "ERROR: cannot build rwext.txt -abort"
    exit 1
fi
if ! cp "${tmp_dir}/rwext.txt" "${src_dir}/rwext.txt"; then
    log "ERROR: cannot publish rwext.txt -abort"
    exit 1
fi
log "INFO: ransomware ACL for Squid: rwext.txt"

# ------------------------------------------------------------------------------
# END
# ------------------------------------------------------------------------------

log "INFO: fpack done"
