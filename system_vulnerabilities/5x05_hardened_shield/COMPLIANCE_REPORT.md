# Technical Compliance Report

**Project:** The Hardened Shield
**Date:** November 27, 2026
**Scope:** Project 5x05 criteria and controls executed in the container

## 1. Executive Summary

The Ubuntu 20.04 image was built and started with Compose and the planned restrictions. Nginx, SSH, and Fail2ban are active. The web endpoint is accessible, a key-based SSH connection succeeded, and the audit returned **100% (50/50), PASS** for controls applicable to the container.

This score does not certify the host configuration or TOTP activation. Google Authenticator is installed, but SSH does not yet require the TOTP code. This limitation must be considered before declaring the solution compliant with a policy requiring two factors.

## 2. Scope

Tests covered the Dockerfile, scripts, configuration files, and Compose launch under Ubuntu 20.04. To avoid interrupting other host services, the test mapped host ports `18082` and `12224` to container ports 80 and 22.

Validation covers image build, container startup and health, HTTP response, key-based SSH authentication, PAM and SSH configuration, Fail2ban jail startup, permissions, mounts, and Docker restrictions. Global kernel parameters are managed by the host and require separate verification.

## 3. Implemented Controls

- **Passwords:** Minimum length of 12 characters and character class requirements via `pam_pwquality`.
- **History and Lockout:** Five passwords remembered by PAM; lockout after five failures within a 900-second window.
- **SSH:** Root login and password authentication disabled; public keys allowed for `shieldadmin`.
- **Accounts:** Root password locked and SSH directories protected.
- **System:** Sensitive file protection, banner, and SUID/SGID inventory.
- **Services:** Nginx, OpenSSH, and Fail2ban start without manual intervention. The `sshd` jail monitors `/var/log/auth.log`.
- **Container:** Root filesystem read-only, limited capabilities, `no-new-privileges`, Seccomp profile, and resource limits.
- **Secrets:** Public key provided via read-only mount; no passwords or secrets hardcoded in the image.

The Google Authenticator package is installed, but TOTP authentication is not enabled for SSH. User secrets must be provisioned before making this second factor mandatory.

## 4. Test Results

| Verification | Result |
| --- | --- |
| Ubuntu 20.04 Image Build | PASS |
| Compose Startup and Health | PASS |
| HTTP Response on Container Port 80 | PASS, `/health` returns `ok` |
| Key-Based SSH Connection on Container Port 22 | PASS |
| Fail2ban Jail and SSH Log Reading | PASS |
| Container-Applicable Controls Audit | PASS, 100% (50/50) |

The audit details `PASS`, `FAIL`, and `INFO` results in [`audit_result.md`](audit_result.md). Host-managed kernel settings appear as `INFO` and are not included in the container score.

## 5. Residual Risks

- Kernel parameters must be evaluated and verified on each production Docker host.
- TOTP is not yet a mandatory SSH factor. Prepare user secrets, test recovery, and enable the PAM module in a controlled deployment before requiring the second factor.
- Tests do not certify network rules, host backups, key rotation, or image update processes.
- Host ports 80 and 22 must be available in the target environment.

## 6. Validation

**Integration Criteria Result: PASS.** The image builds, Compose starts the service, HTTP and key-based SSH access work, and the audit passes on all controls it measures.

**Manual QA Review: Pending.** TOTP and host security parameters must be evaluated per deployment policy before any production approval.

**Owner:** To be completed
**Signature Date:** To be completed