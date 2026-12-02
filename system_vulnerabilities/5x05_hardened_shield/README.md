# Hardened Shield

A hardened Ubuntu 20.04 container with Nginx, OpenSSH, and Fail2ban.

Security features include:
- Key-based SSH authentication only.
- Root SSH login disabled.
- PAM password policies.
- Read-only root filesystem.
- Restricted Linux capabilities.
- No-new-privileges security setting.
- Seccomp security profile.
- Fail2ban intrusion prevention.
- Nginx health endpoint.

## Project Structure

The repository is organized as follows:

```text
.
├── Dockerfile                  # Builds the hardened Ubuntu container image
├── docker-compose.yml          # Defines container services, networking and security restrictions
├── README.md                   # Project overview, documentation and usage instructions
├── SECURITY.md                 # Security architecture, implemented controls and hardening details
├── COMPLIANCE_REPORT.md        # Security compliance assessment and verification results
├── scripts/                    # Initialization and configuration scripts
├── config/                     # Service and security configuration files
│   ├── nginx/                  # Nginx configuration
│   ├── ssh/                    # OpenSSH server configuration
│   ├── fail2ban/               # Fail2ban configuration
│   └── pam/                    # PAM authentication and password policies
└── .dockerignore               # Files excluded from the Docker build context
```

### Key Files and Directories

| File / Directory | Description |
|---|---|
| `Dockerfile` | Defines the Ubuntu base image, installs required packages, applies hardening measures and configures the container. |
| `docker-compose.yml` | Configures container deployment, port mappings, volumes, environment variables and runtime security restrictions. |
| `scripts/` | Contains scripts used for initialization, service startup and container configuration. |
| `config/` | Contains configuration files for the services and security mechanisms. |
| `config/nginx/` | Stores Nginx configuration, including the HTTP health endpoint. |
| `config/ssh/` | Contains OpenSSH security settings, including key-based authentication and disabled root login. |
| `config/fail2ban/` | Defines Fail2ban jails and intrusion prevention rules. |
| `config/pam/` | Contains PAM authentication and password policy configuration. |
| `SECURITY.md` | Documents the security architecture, threat mitigations and implemented hardening controls. |
| `COMPLIANCE_REPORT.md` | Documents security compliance checks, findings and verification results. |
| `.dockerignore` | Prevents unnecessary files from being included in the Docker build context. |

## Quick Start

```sh
export AUTHORIZED_KEYS_FILE="$HOME/.ssh/authorized_keys"

docker compose up --build -d

curl --fail http://localhost/health

ssh shieldadmin@localhost
```

## Security Documentation

See [SECURITY.md](SECURITY.md) for detailed information about the security architecture and implemented controls.

See [COMPLIANCE_REPORT.md](COMPLIANCE_REPORT.md) for security assessment and compliance verification results.