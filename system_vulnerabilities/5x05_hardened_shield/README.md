# Hardened Shield

A hardened Ubuntu 20.04 container with Nginx, OpenSSH, and Fail2ban. Key-based SSH only, root login disabled, PAM password policies, container restrictions (read-only root, limited capabilities, no-new-privileges, Seccomp).

## Quick Start

```sh
export AUTHORIZED_KEYS_FILE="$HOME/.ssh/authorized_keys"
docker compose up --build -d
curl --fail http://localhost/health
ssh shieldadmin@localhost
```

See [SECURITY.md](SECURITY.md) for architecture and controls.