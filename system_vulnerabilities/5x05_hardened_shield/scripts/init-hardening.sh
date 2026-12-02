#!/bin/bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo '[ERROR] Run this script as root in the container.' >&2
    exit 1
fi

echo '=== System Hardening ==='

# Kernel parameters from the Bastion Host project.
# Docker may refuse some parameters. We report them to be set at launch.
sysctl_rules=(
    'net.ipv4.ip_forward=0'
    'net.ipv4.conf.all.accept_redirects=0'
    'net.ipv4.conf.default.accept_redirects=0'
    'net.ipv4.conf.all.send_redirects=0'
    'net.ipv4.conf.default.send_redirects=0'
    'net.ipv4.conf.all.rp_filter=1'
    'net.ipv4.conf.default.rp_filter=1'
    'net.ipv4.tcp_syncookies=1'
    'net.ipv4.conf.all.accept_source_route=0'
    'net.ipv4.conf.default.accept_source_route=0'
    'net.ipv4.icmp_echo_ignore_broadcasts=1'
    'net.ipv4.conf.all.log_martians=1'
    'net.ipv4.conf.default.log_martians=1'
    'net.ipv6.conf.all.accept_redirects=0'
    'net.ipv6.conf.default.accept_redirects=0'
    'net.ipv6.conf.all.accept_source_route=0'
    'net.ipv6.conf.default.accept_source_route=0'
    'net.ipv6.conf.all.forwarding=0'
    'kernel.randomize_va_space=2'
    'kernel.kptr_restrict=2'
    'kernel.dmesg_restrict=1'
    'fs.suid_dumpable=0'
)

for rule in "${sysctl_rules[@]}"; do
    if ! sysctl -w "$rule" >/dev/null 2>&1; then
        echo "[WARNING] $rule cannot be modified here; set it with Docker or on the host."
    fi
done

# Protect temp directories and files containing secrets.
if ! chmod 1777 /tmp /var/tmp; then
    echo '[ERROR] Cannot secure /tmp and /var/tmp.' >&2
    exit 4
fi
if [ -d /var/log/nginx ]; then
    if ! chown -R root:appuser /var/log/nginx || \
        ! chmod 0770 /var/log/nginx; then
        echo '[ERROR] Cannot secure Nginx logs.' >&2
        exit 4
    fi
    for log_file in /var/log/nginx/*.log; do
        if [ -f "$log_file" ]; then
            if ! chmod 0660 "$log_file"; then
                echo "[ERROR] Cannot protect $log_file." >&2
                exit 4
            fi
        fi
    done
fi
for file in /etc/shadow /etc/gshadow /etc/ssh/ssh_host_*_key; do
    if [ -f "$file" ]; then
        if ! chmod 600 "$file"; then
            echo "[ERROR] Cannot protect $file." >&2
            exit 4
        fi
    fi
done

echo '[INFO] Add noexec,nosuid,nodev to temporary mounts in Docker.'

# Stop some unnecessary services if installed.
# We keep SSH, Nginx, and Fail2ban which are used by the project.
for service in avahi-daemon cups rpcbind postfix snapd; do
    if [ -x "/etc/init.d/$service" ]; then
        service "$service" stop >/dev/null 2>&1 || true
        if command -v update-rc.d >/dev/null 2>&1; then
            update-rc.d "$service" disable >/dev/null 2>&1 || true
        fi
        echo "[INFO] Service disabled: $service"
    fi
done

# List SUID/SGID files for verification.
find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin \
    -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null \
    | sort -u > /usr/share/hardened-shield/suid-audit.txt || {
        echo '[ERROR] Cannot perform SUID/SGID audit.' >&2
        exit 2
    }
echo '[INFO] SUID/SGID result: /usr/share/hardened-shield/suid-audit.txt'

# Show the same banner on console and SSH login.
banner='Authorized access only. Activity may be monitored and recorded.'
for file in /etc/issue /etc/issue.net; do
    if [ ! -f "$file" ] || [ "$(cat "$file")" != "$banner" ]; then
        printf '%s\n' "$banner" > "$file" || {
            echo "[ERROR] Cannot write to $file." >&2
            exit 3
        }
        chmod 644 "$file" || {
            echo "[ERROR] Cannot set permissions on $file." >&2
            exit 3
        }
    fi
done

echo '[SUCCESS] System hardening completed.'
exit 0