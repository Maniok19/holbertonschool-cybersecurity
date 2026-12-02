# Security Architecture and Controls

## 1. Overview

The image uses Ubuntu 20.04, Nginx for web, and OpenSSH for administration. The entry script prepares services and keeps Nginx in the foreground. The image contains no private key or password.

The `shieldadmin` account is the only one authorized for SSH. Compose mounts a public key file from the host and the script installs it in `authorized_keys`. Nginx serves the `/health` check.

## 2. Security Controls

### System and Files

- `init-hardening.sh` applies permitted sysctl settings, protects temporary directories and sensitive files, disables some unnecessary services, and creates a SUID/SGID inventory.
- A banner is written to `/etc/issue` and `/etc/issue.net`.
- The root filesystem is mounted read-only by Compose. Directories needed for runtime are provided via temporary mounts or volumes.
- Global kernel parameters not modifiable from the container are flagged by the audit and must be verified on the host.

### Accounts, PAM, and SSH

- `pam_pwquality` requires a minimum length of 12 characters, one uppercase, one lowercase, one digit, and one special character.
- `pam_pwhistory` retains the last five passwords.
- `pam_faillock` blocks after five failures within a 900-second window.
- SSH refuses root connections and passwords. It accepts public keys and restricts access to `shieldadmin`.
- Root password is locked. The host public key is mounted read-only and installed with restricted permissions.
- Google Authenticator is installed, but the TOTP factor is not enabled in SSH. User secrets must be provisioned before requiring it.

### Services and Container

- Nginx, SSH, and Fail2ban start at boot and are verified by the entry script. The `sshd` jail reads `/var/log/auth.log`.
- Fail2ban runs as `root:adm` to read logs without additional discretionary read rights.
- Compose drops default capabilities and adds only those required by services. It enables `no-new-privileges` and keeps the default Seccomp profile.
- Compose limits memory to 512 MiB, CPU to 1, and processes to 128.
- Temporary mounts use `noexec`, `nosuid`, and `nodev`. Logs and the audit report are persisted in volumes.
- The HEALTHCHECK verifies `/health` every 30 seconds.

## 3. Usage

From this directory, select a file containing authorized public keys, then start the container:

```sh
export AUTHORIZED_KEYS_FILE="$HOME/.ssh/authorized_keys"
docker compose up --build -d
docker compose ps
```

The file must exist and contain a valid public key. Host ports 80 and 22 must be free. Verify the web server with:

```sh
curl --fail http://localhost/health
```

Connect with the corresponding private key:

```sh
ssh shieldadmin@localhost
```

To stop the container:

```sh
docker compose down
```

Do not place passwords, private keys, or TOTP secrets in the image or repository. `AUTHORIZED_KEYS_FILE` provides a public key, not a private key.

## 4. Audit Procedure

Run the audit in the running container:

```sh
docker compose exec hardened-shield \
  python3 /opt/hardened-shield/scripts/audit.py
```

The tool checks visible kernel settings, permissions and mounts, PAM and SSH, services, and Docker restrictions. It writes the report to `/var/lib/hardened-shield/audit_result.md`, a persistent volume. To copy it to the repository:

```sh
docker cp hardened-shield:/var/lib/hardened-shield/audit_result.md \
  ./audit_result.md
```

During the November 27, 2026 integration test, the Ubuntu 20.04 image became `healthy`, `/health` responded `ok`, key-based SSH succeeded, and Fail2ban monitored `/var/log/auth.log`. The audit showed `100% (50/50), PASS` for container-applicable controls. Host-managed kernel settings appear as `INFO` outside the score. The report is kept in [`audit_result.md`](audit_result.md).

This result covers only controls implemented in the audit. It does not certify host parameters or TOTP activation. Risk and test details are in [`COMPLIANCE_REPORT.md`](COMPLIANCE_REPORT.md).

## 5. Maintenance

- Rebuild the image after security updates and verify package versions.
- Re-run the audit after any image, Compose, or configuration file changes.
- Examine `FAIL` and `INFO` results, then verify host parameters before deployment.
- Update public keys and remove those no longer needed.
- Regularly review Nginx, SSH, and Fail2ban logs.
- Provision and test TOTP secrets before enabling this requirement.