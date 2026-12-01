#!/bin/bash


set -euo pipefail

SUDOERS_FILE="/etc/sudoers.d/nexus-rbac"
BACKUP_DIR="/var/backups/nexus-rbac-$(date +%Y%m%d%H%M%S)"
LOG_FILE="/var/log/nexus-rbac.log"

log() {
    local message="$1"

    printf '%s %s\n' "$(date -u +%FT%TZ)" "$message" | tee -a "$LOG_FILE"
}

create_user() {
    local username="$1"

    if ! id "$username" >/dev/null 2>&1; then
        useradd --create-home --user-group --shell /bin/bash "$username"
        passwd --lock "$username" >/dev/null
        log "Created locked user $username."
    fi
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Error: rbac_setup.sh must be run as root." >&2
    exit 1
fi

for command in groupadd useradd usermod passwd visudo install; do
    if ! command -v "$command" >/dev/null 2>&1; then
        echo "Error: $command is not installed." >&2
        exit 1
    fi
done

mkdir -p "$BACKUP_DIR"
touch "$LOG_FILE"
chmod 600 "$LOG_FILE"
log "Starting RBAC setup."

groupadd --force devs
groupadd --force ops
groupadd --force auditors

if ! id sarah >/dev/null 2>&1; then
    useradd --create-home --user-group --shell /bin/bash sarah
    passwd --lock sarah >/dev/null
    log "Created locked user sarah."
fi

if ! id dave >/dev/null 2>&1; then
    useradd --create-home --user-group --shell /bin/bash dave
    passwd --lock dave >/dev/null
    log "Created locked user dave."
fi

create_user opsadmin

usermod --append --groups devs sarah

usermod --append --groups auditors dave

usermod --append --groups ops opsadmin

mkdir -p "$(dirname "$SUDOERS_FILE")"
TEMP_SUDOERS="$(mktemp)"
trap 'rm -f "$TEMP_SUDOERS"' EXIT

cat > "$TEMP_SUDOERS" <<'EOF'
# Sarah can only check and restart Nginx.
sarah ALL=(root) NOPASSWD: /usr/bin/systemctl status nginx, \
    /usr/bin/systemctl restart nginx

# Dave can read selected service logs, but cannot edit configuration files.
dave ALL=(root) NOPASSWD: /usr/bin/journalctl -u nginx, \
    /usr/bin/journalctl -u postgresql
EOF

visudo -cf "$TEMP_SUDOERS"

if [ -e "$SUDOERS_FILE" ]; then
    cp -a "$SUDOERS_FILE" "$BACKUP_DIR/"
fi

install -o root -g root -m 0440 "$TEMP_SUDOERS" "$SUDOERS_FILE"
visudo -cf "$SUDOERS_FILE"
log "Installed and checked the sudoers file."

for username in sarah dave opsadmin; do
    home_dir="/home/$username"

    if [ -d "$home_dir" ]; then
        chown "$username:$username" "$home_dir"
        chmod 700 "$home_dir"
    fi
done

log "Protected the user home directories with mode 700."
log "RBAC setup completed. Backups are in $BACKUP_DIR."
