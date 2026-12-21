#!/bin/bash
# maravento.com
#
################################################################################
#
# checksources -- BlackWeb sources check
# FILE: bwupdate/tools/checksources.sh
#
# USAGE:
# COMMAND               ACTION
# bash checksources.sh  Run (no arguments)
#
# LOG: checksources.log, in the directory where this script is located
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
log_file="$script_dir/checksources.log"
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

# Function: Report whether a package is installed, not merely residual
package_installed() {
    [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = installed ]
}

# dependencies
for dep_pkg in wget curl tar gzip grep sed coreutils util-linux libc-bin iproute2; do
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

log "INFO: checksources start..."

# ------------------------------------------------------------------------------
# VARIABLES
# ------------------------------------------------------------------------------

wget_opts='wget -q --no-check-certificate --retry-connrefused --timeout=10 --tries=4'

# ------------------------------------------------------------------------------
# FUNCTIONS
# ------------------------------------------------------------------------------

download_lists() {
    local source_url download_file extract_dir http_code
    local src_url="https://raw.githubusercontent.com/maravento/blackweb/refs/heads/master/bwupdate/bwupdate.sh"

    if ! { rm -rf downloaded_lists >/dev/null 2>&1 && mkdir -p downloaded_lists/lists; }; then
        log "ERROR: cannot prepare downloaded_lists -abort"
        return 1
    fi

    if ! $wget_opts -O downloaded_lists/bwupdate_src.sh "$src_url"; then
        log "PARTIAL: $src_url"
        return 1
    fi
    log "SAVED: $(basename "$src_url")"

    log "INFO: extracting URLs"
    if ! { sed -n '/# SOURCES_START/,/# SOURCES_END/p' downloaded_lists/bwupdate_src.sh | \
    grep -E "^[[:space:]]*blurls '" | \
    sed -E "s/^.*blurls '//; s/' && sleep 1.*$//" > downloaded_lists/urls.txt; } || [ ! -s downloaded_lists/urls.txt ]; then
        log "ERROR: cannot extract source URLs -abort"
        return 1
    fi

    echo "http://dsi.ut-capitole.fr/blacklists/download/blacklists.tar.gz" >> downloaded_lists/urls.txt || {
        log "ERROR: cannot append archive URL -abort"
        return 1
    }

    log "INFO: downloading lists"
    while IFS= read -r source_url; do
        download_file=$(echo "$source_url" | sed -E 's~https?://~~; s~/~-~g')
        http_code=$(curl -k -s -o /dev/null -w '%{http_code}' -I -L --connect-timeout 5 --max-time 15 --retry 1 "$source_url")
        case "$http_code" in
            2*|405) ;;
            000) log "TIMEOUT: $source_url"; continue ;;
            5*)  log "BUSY: $http_code $source_url"; continue ;;
            404|410)   log "BROKEN: $http_code $source_url"; continue ;;
            *)   log "HTTP_ERROR: $http_code $source_url"; continue ;;
        esac
        if ! $wget_opts -O "downloaded_lists/lists/$download_file" "$source_url"; then
            log "PARTIAL: $source_url"
            continue
        fi
        log "SAVED: $(basename "${source_url%%\?*}")"

        if [[ "$download_file" == *.tar.gz ]]; then
            log "INFO: extracting $(basename "${source_url%%\?*}")"
            extract_dir="downloaded_lists/lists/${download_file%.tar.gz}_extracted"
            mkdir -p "$extract_dir" || {
                log "WARNING: cannot prepare $extract_dir -alert"
                continue
            }
            if tar -xzf "downloaded_lists/lists/$download_file" -C "$extract_dir"; then
                rm -f "downloaded_lists/lists/$download_file"
            else
                log "WARNING: extraction failed for $download_file -alert"
            fi
        fi
    done < downloaded_lists/urls.txt
}

# Prints the names that contain the text: exact name first, then subdomains
show_matches() {
    local search_text="$1" list_path="$2" source_label="$3" match_list
    match_list=$(LC_ALL=C grep -rahioE -- "[a-z0-9._-]*${search_text//./\\.}[a-z0-9._-]*" "$list_path" 2>/dev/null |
        tr '[:upper:]' '[:lower:]' | sed 's/^\.*//; s/\.*$//' | LC_ALL=C sort -u |
        awk -v name="${search_text,,}" 'BEGIN {sub(/^\.+/, "", name); suffix = "." name}
            $0 != "" {
                rank = 2
                if ($0 == name) rank = 0
                else if (substr($0, length($0) - length(suffix) + 1) == suffix) rank = 1
                print rank, length($0), $0
            }' | LC_ALL=C sort -k1,1n -k2,2n -k3,3 |
        awk 'NR <= 10 {names = names (NR > 1 ? ", " : "") $3}
            END {print (NR > 10 ? "10 of " : "") NR (NR == 1 ? " match: " : " matches: ") names}'
        exit "${PIPESTATUS[0]}")
    case "$?" in
        0) log "INFO: Domain found in: $source_label"
           log "INFO: $match_list" ;;
        1) return 1 ;;
        *) log "ERROR: cannot read $source_label -abort"
           return 2 ;;
    esac
}

search_lists() {
    local search_domain source_url download_file extract_dir domain_found

    while true; do
        read -r -p "Enter domain to search, or 'q' to quit (e.g: kickass.to): " search_domain
        echo
        if [[ "$search_domain" == "q" ]] || [[ -z "$search_domain" ]]; then
            return 0
        fi
        if ! echo "$search_domain" | grep -qP '^[a-zA-Z0-9._-]+$'; then
            log "INFO: invalid domain format -retry"
            continue
        fi
        break
    done

    log "INFO: searching for '$search_domain'"
    domain_found=0
    while IFS= read -r source_url; do
        download_file=$(echo "$source_url" | sed -E 's~https?://~~; s~/~-~g')
        if [[ "$download_file" == *.tar.gz ]]; then
            extract_dir="downloaded_lists/lists/${download_file%.tar.gz}_extracted"
            if [ -d "$extract_dir" ]; then
                show_matches "$search_domain" "$extract_dir" "$source_url (extracted)"
                case "$?" in
                    0) domain_found=1 ;;
                    1) ;;
                    *) return 1 ;;
                esac
            fi
        else
            if [ -f "downloaded_lists/lists/$download_file" ]; then
                show_matches "$search_domain" "downloaded_lists/lists/$download_file" "$source_url"
                case "$?" in
                    0) domain_found=1 ;;
                    1) ;;
                    *) return 1 ;;
                esac
            fi
        fi
    done < downloaded_lists/urls.txt

    if [[ $domain_found -eq 0 ]]; then
        log "INFO: domain not found"
    fi
}

# ------------------------------------------------------------------------------
# MENU
# ------------------------------------------------------------------------------

if [ ! -d downloaded_lists/lists ] || [ -z "$(ls -A downloaded_lists/lists 2>/dev/null)" ]; then
    download_lists || exit 1
fi

while true; do
    echo ""
    echo "==== Check Sources ===="
    echo "    1) Search domain"
    echo "    2) Download all lists again"
    echo "    3) Exit"
    read -r -p "Choose an option [1/2/3]: " menu_opt || { log "ERROR: no menu option read -abort"; exit 1; }
    echo ""
    menu_opt="${menu_opt:-3}"
    case "$menu_opt" in
        1) search_lists || exit 1; break ;;
        2) download_lists || exit 1; break ;;
        3) log "INFO: cancelled by user"
           break ;;
        *) log "INFO: invalid option -retry" ;;
    esac
done

# ------------------------------------------------------------------------------
# END
# ------------------------------------------------------------------------------

log "INFO: checksources done"
