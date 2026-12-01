#!/bin/bash


set -euo pipefail

BACKUP_DIR="/var/backups/nexus-firewall-$(date +%Y%m%d%H%M%S)"
LOG_FILE="/var/log/nexus-firewall.log"

log() {
    local message="$1"

    printf '%s %s\n' "$(date -u +%FT%TZ)" "$message" | tee -a "$LOG_FILE"
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: network_defense.sh must be run as root." >&2
    exit 1
fi

if ! command -v ufw >/dev/null 2>&1; then
    echo "Error: ufw is not installed." >&2
    exit 1
fi

mkdir -p "$BACKUP_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"

ufw status numbered > "$BACKUP_DIR/ufw-before.txt" || true
log "Saved the current UFW rules."

ufw --force reset

ufw default deny incoming
ufw default deny routed
ufw default allow outgoing

ufw allow from 10.0.10.10 to any port 22 proto tcp

ufw allow from 10.0.20.10 to any port 5432 proto tcp
ufw deny 5432/tcp

ufw logging low
ufw --force enable

log "UFW default-deny firewall rules are active."
ufw status verbose
