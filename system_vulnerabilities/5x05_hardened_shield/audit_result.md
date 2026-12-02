# Hardened Shield Security Audit

- Date: 2026-11-27 20:12:31 UTC
- Overall Result: **PASS**
- Global Score: **100%** (50/50)

## Scores by Category

- Kernel Hardening: **100%** (17/17)
- Filesystem Security: **100%** (7/7)
- Identity Security: **100%** (14/14)
- Service Security: **100%** (5/5)
- Container Security: **100%** (7/7)

## Control Details

### Kernel Hardening: 100% (17/17)

- [PASS] IPv4 Routing disabled: 0
- [INFO] IPv4 Redirects disabled: Docker exposes 1 despite sysctl=0; value not modifiable from container
- [PASS] Default IPv4 Redirects disabled: 0
- [PASS] IPv4 Send Redirects disabled: 0
- [PASS] Default IPv4 Send Redirects disabled: 0
- [PASS] IPv4 Reverse Path Filtering enabled: 1
- [PASS] Default IPv4 Reverse Path Filtering enabled: 1
- [PASS] TCP SYN Cookies enabled: 1
- [PASS] IPv4 Source Routing disabled: 0
- [PASS] Default IPv4 Source Routing disabled: 0
- [PASS] ICMP Broadcasts ignored: 1
- [PASS] Martian Packets logged: 1
- [PASS] Default Martian Packets logged: 1
- [PASS] IPv6 Redirects disabled: 0
- [PASS] Default IPv6 Redirects disabled: 0
- [PASS] IPv6 Source Routing disabled: 0
- [PASS] Default IPv6 Source Routing disabled: 0
- [PASS] IPv6 Routing disabled: 0
- [INFO] Memory Space Randomization enabled: verify on host (value read: 2)
- [INFO] Kernel Pointer Access restricted: verify on host (value read: 0)
- [INFO] Kernel Log Access restricted: verify on host (value read: 1)
- [INFO] SUID File Memory Dumps disabled: verify on host (value read: 0)

### Filesystem Security: 100% (7/7)

- [PASS] Safe permissions on /tmp: 1777
- [PASS] noexec,nosuid,nodev options on /tmp: nodev,noexec,nosuid,rw
- [PASS] Safe permissions on /var/tmp: 1777
- [PASS] noexec,nosuid,nodev options on /var/tmp: nodev,noexec,nosuid,rw
- [PASS] Private access to /etc/shadow: 0600
- [PASS] Private access to /etc/gshadow: 0600
- [PASS] SUID/SGID inventory present: /usr/share/hardened-shield/suid-audit.txt

### Identity Security: 100% (14/14)

- [PASS] pam_pwquality module enabled: common-password
- [PASS] Password policy minlen: 12
- [PASS] Password policy dcredit: -1
- [PASS] Password policy ucredit: -1
- [PASS] Password policy lcredit: -1
- [PASS] Password policy ocredit: -1
- [PASS] Five password history: PAM
- [PASS] Lockout after five failures: faillock.conf
- [PASS] SSH PermitRootLogin: no
- [PASS] SSH PasswordAuthentication: no
- [PASS] SSH PubkeyAuthentication: yes
- [PASS] SSH AllowUsers: shieldadmin
- [PASS] sshd_config syntax: valid configuration
- [PASS] Root password locked: passwd -S

### Service Security: 100% (5/5)

- [PASS] Nginx active: process present
- [PASS] SSH active: process present
- [PASS] Fail2ban active: process present
- [PASS] HTTP /health check: ok
- [PASS] Unnecessary services stopped: no process detected

### Container Security: 100% (7/7)

- [PASS] Running in a container: Docker/OCI marker
- [PASS] Nginx worker without root privileges: UID 999
- [PASS] Capabilities limited to necessary rights: 00000000000414c1
- [PASS] no-new-privileges option enabled: 1
- [PASS] Seccomp filter enabled: 2
- [PASS] Root filesystem read-only: ro
- [PASS] No secrets in Dockerfile: Dockerfile

## Conclusion

INFO controls concern kernel settings managed by the host. They are not counted in the container score and must be verified separately on the machine running Docker.
