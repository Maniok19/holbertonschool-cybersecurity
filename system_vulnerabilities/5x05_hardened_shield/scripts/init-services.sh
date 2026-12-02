#!/bin/bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo '[ERROR] Run this script as root in the container.' >&2
    exit 1
fi

if ! /opt/hardened-shield/scripts/init-identity.sh; then
    echo '[ERROR] Account configuration failed.' >&2
    exit 2
fi

# Host keys created at startup in temporary directory.
mkdir -p /run/ssh-host-keys /run/sshd /var/lib/nginx
ssh-keygen -q -t ed25519 -N '' \
    -f /run/ssh-host-keys/ssh_host_ed25519_key
chmod 600 /run/ssh-host-keys/ssh_host_ed25519_key

# Verify configurations before starting services.
if ! nginx -t >/dev/null 2>&1; then
    echo '[ERROR] Nginx configuration is invalid.' >&2
    exit 3
fi
if ! sshd -t >/dev/null 2>&1; then
    echo '[ERROR] SSH configuration is invalid.' >&2
    exit 3
fi

if ! service rsyslog start >/dev/null 2>&1; then
    echo '[ERROR] rsyslog service failed to start.' >&2
    exit 3
fi
if ! service ssh start >/dev/null 2>&1; then
    echo '[ERROR] SSH service failed to start.' >&2
    exit 3
fi
if ! service fail2ban start >/dev/null 2>&1; then
    echo '[ERROR] Fail2ban service failed to start.' >&2
    exit 3
fi

if ! fail2ban-client status sshd >/dev/null 2>&1; then
    echo '[ERROR] Fail2ban SSH jail is not working.' >&2
    exit 3
fi

if ! service ssh status >/dev/null 2>&1; then
    echo '[ERROR] SSH service is not working.' >&2
    exit 3
fi

# Nginx stays in foreground so Docker tracks the web service.
nginx -g 'daemon off;' &
nginx_pid=$!
web_ready=0

for attempt in 1 2 3 4 5; do
    if curl --fail --silent http://127.0.0.1/health | grep -qx 'ok'; then
        web_ready=1
        break
    fi
    sleep 1
done

if [ "$web_ready" -ne 1 ]; then
    echo '[ERROR] HTTP /health check failed.' >&2
    exit 4
fi

echo '[SUCCESS] SSH, Nginx, and Fail2ban started.'

if wait "$nginx_pid"; then
    exit 0
else
    echo '[ERROR] Nginx exited unexpectedly.' >&2
    exit 5
fi