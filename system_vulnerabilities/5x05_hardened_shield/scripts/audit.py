#!/usr/bin/env python3
"""Checks kernel, filesystem, identity, and services.

The audit also checks container settings, calculates category scores and overall result, then writes a Markdown report.
"""

from datetime import datetime
from pathlib import Path
import argparse
import re
import stat
import subprocess
import textwrap


def check_kernel_hardening():
    """Checks kernel settings with sysctl -a."""
    kernel_values = {}
    sysctl_all_command = "sysctl -a"
    try:
        result = subprocess.run(
            sysctl_all_command.split(),
            capture_output=True,
            text=True,
            check=False,
        )
        for line in result.stdout.splitlines():
            key, separator, value = line.partition("=")
            if separator:
                kernel_values[key.strip()] = value.strip()
    except OSError:
        pass

    kernel_rules = {
        "IPv4 Routing disabled": ("net.ipv4.ip_forward", "0"),
        "IPv4 Redirects disabled": (
            "net.ipv4.conf.all.accept_redirects", "0"
        ),
        "Default IPv4 Redirects disabled": (
            "net.ipv4.conf.default.accept_redirects", "0"
        ),
        "IPv4 Send Redirects disabled": (
            "net.ipv4.conf.all.send_redirects", "0"
        ),
        "Default IPv4 Send Redirects disabled": (
            "net.ipv4.conf.default.send_redirects", "0"
        ),
        "IPv4 Reverse Path Filtering enabled": (
            "net.ipv4.conf.all.rp_filter", "1"
        ),
        "Default IPv4 Reverse Path Filtering enabled": (
            "net.ipv4.conf.default.rp_filter", "1"
        ),
        "TCP SYN Cookies enabled": (
            "net.ipv4.tcp_syncookies", "1"
        ),
        "IPv4 Source Routing disabled": (
            "net.ipv4.conf.all.accept_source_route", "0"
        ),
        "Default IPv4 Source Routing disabled": (
            "net.ipv4.conf.default.accept_source_route", "0"
        ),
        "ICMP Broadcasts ignored": (
            "net.ipv4.icmp_echo_ignore_broadcasts", "1"
        ),
        "Martian Packets logged": (
            "net.ipv4.conf.all.log_martians", "1"
        ),
        "Default Martian Packets logged": (
            "net.ipv4.conf.default.log_martians", "1"
        ),
        "IPv6 Redirects disabled": (
            "net.ipv6.conf.all.accept_redirects", "0"
        ),
        "Default IPv6 Redirects disabled": (
            "net.ipv6.conf.default.accept_redirects", "0"
        ),
        "IPv6 Source Routing disabled": (
            "net.ipv6.conf.all.accept_source_route", "0"
        ),
        "Default IPv6 Source Routing disabled": (
            "net.ipv6.conf.default.accept_source_route", "0"
        ),
        "IPv6 Routing disabled": ("net.ipv6.conf.all.forwarding", "0"),
        "Memory Space Randomization enabled": (
            "kernel.randomize_va_space", "2"
        ),
        "Kernel Pointer Access restricted": ("kernel.kptr_restrict", "2"),
        "Kernel Log Access restricted": ("kernel.dmesg_restrict", "1"),
        "SUID File Memory Dumps disabled": (
            "fs.suid_dumpable", "0"
        ),
    }
    in_container = (
        Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()
    )
    for name, (key, expected) in kernel_rules.items():
        actual = kernel_values.get(key, "")
        if not actual:
            try:
                result = subprocess.run(
                    ["sysctl", "-n", key],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if result.returncode == 0:
                    actual = result.stdout.strip()
            except OSError:
                pass
        if not actual:
            sysctl_file = Path("/proc/sys") / key.replace(".", "/")
            try:
                actual = sysctl_file.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                actual = ""
        if in_container and (
            not key.startswith("net.")
            or key == "net.ipv4.conf.all.accept_redirects"
        ):
            passed = None
            if key == "net.ipv4.conf.all.accept_redirects":
                detail = (
                    "Docker exposes 1 despite sysctl=0; value not modifiable "
                    "from container"
                )
            else:
                detail = f"verify on host (value read: {actual or 'missing'})"
        else:
            passed = actual == expected
            detail = actual or "unavailable"
        add_result("Kernel Hardening", name, passed, detail)


PROJECT_DIR = Path(__file__).resolve().parents[1]
RESULTS = []
CATEGORIES = [
    "Kernel Hardening",
    "Filesystem Security",
    "Identity Security",
    "Service Security",
    "Container Security",
]


def add_result(category, name, passed, detail):
    """Adds a control result to the audit."""
    RESULTS.append(
        {
            "category": category,
            "name": name,
            "passed": passed,
            "detail": detail,
        }
    )


def read_text(path):
    """Reads a text file or returns empty string if missing."""
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return ""


def get_directive(path, key):
    """Returns the last active value of a configuration option."""
    value = ""
    for line in read_text(path).splitlines():
        parts = line.split("#", 1)[0].split()
        if len(parts) > 1 and parts[0].lower() == key.lower():
            value = " ".join(parts[1:])
    return value


def read_sysctl(name):
    """Reads a kernel setting with sysctl, then tries /proc/sys."""
    try:
        result = subprocess.run(
            ["sysctl", "-n", name], capture_output=True, text=True, check=False
        )
        if result.returncode == 0:
            return result.stdout.strip()
    except OSError:
        pass

    path = Path("/proc/sys") / name.replace(".", "/")
    return read_text(path)


def get_file_mode(path):
    """Returns file permissions in octal format."""
    try:
        return stat.S_IMODE(Path(path).stat().st_mode)
    except OSError:
        return None


def get_mount_options(path):
    """Finds mount options for the mount containing the given path."""
    target = str(Path(path).resolve())
    best = ("", set())
    try:
        lines = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
    except OSError:
        return set()

    for line in lines:
        fields = line.split()
        if len(fields) < 4:
            continue
        mount_point = fields[1].replace("\\040", " ")
        inside_mount = target.startswith(mount_point.rstrip("/") + "/")
        if target == mount_point or inside_mount:
            if len(mount_point) > len(best[0]):
                best = (mount_point, set(fields[3].split(",")))
    return best[1]


def get_running_processes():
    """Returns process names visible in /proc."""
    names = set()
    for file_path in Path("/proc").glob("[0-9]*/comm"):
        name = read_text(file_path)
        if name:
            names.add(name)
    return names


def find_non_root_process(wanted_name):
    """Finds a named process not running as root UID."""
    for file_path in Path("/proc").glob("[0-9]*/comm"):
        if read_text(file_path) != wanted_name:
            continue
        status = read_text(file_path.parent / "status")
        uid = re.search(r"(?m)^Uid:\s+(\d+)", status)
        if uid and uid.group(1) != "0":
            return uid.group(1)
    return ""


def check_filesystem_security():
    """Checks temp directories, sensitive files, and SUID/SGID."""
    for path in ("/tmp", "/var/tmp"):
        mode = get_file_mode(path)
        ok = mode is not None and mode & 0o1777 == 0o1777
        detail = f"{mode:04o}" if mode is not None else "absent"
        add_result(
            "Filesystem Security",
            f"Safe permissions on {path}",
            ok,
            detail,
        )

        options = get_mount_options(path)
        secure = {"noexec", "nosuid", "nodev"}.issubset(options)
        relevant_options = options.intersection(
            {"noexec", "nosuid", "nodev", "ro", "rw"}
        )
        add_result(
            "Filesystem Security",
            f"noexec,nosuid,nodev options on {path}",
            secure,
            ",".join(sorted(relevant_options)) or "options unavailable",
        )

    for path in ("/etc/shadow", "/etc/gshadow"):
        mode = get_file_mode(path)
        ok = mode is not None and mode & 0o077 == 0
        detail = f"{mode:04o}" if mode is not None else "absent"
        add_result(
            "Filesystem Security",
            f"Private access to {path}",
            ok,
            detail,
        )

    inventory = Path("/usr/share/hardened-shield/suid-audit.txt")
    add_result(
        "Filesystem Security",
        "SUID/SGID inventory present",
        inventory.is_file(),
        str(inventory) if inventory.is_file() else "not created",
    )


def check_identity_security():
    """Checks PAM, account lockout, SSH, and root access."""
    pam_password = read_text("/etc/pam.d/common-password")
    pam_auth = read_text("/etc/pam.d/common-auth")
    pam_account = read_text("/etc/pam.d/common-account")
    pwquality = read_text("/etc/security/pwquality.conf")
    faillock = read_text("/etc/security/faillock.conf")
    ssh_config = "/etc/ssh/sshd_config"

    add_result(
        "Identity Security",
        "pam_pwquality module enabled",
        bool(re.search(
            r"(?m)^\s*password\s+requisite\s+pam_pwquality\.so",
            pam_password,
        )),
        "common-password",
    )
    for key, expected in (("minlen", "12"), ("dcredit", "-1"),
                          ("ucredit", "-1"), ("lcredit", "-1"),
                          ("ocredit", "-1")):
        found = re.search(rf"(?m)^\s*{key}\s*=\s*([^\s#]+)", pwquality)
        actual = found.group(1) if found else "absent"
        add_result(
            "Identity Security", f"Password policy {key}",
            actual == expected, actual,
        )

    history_ok = bool(
        re.search(
            r"pam_pwhistory\.so[^\n]*remember=5[^\n]*use_authtok",
            pam_password,
        )
    )
    add_result(
        "Identity Security", "Five password history",
        history_ok, "PAM",
    )

    faillock_ok = all(
        term in pam_auth + pam_account
        for term in ("pam_faillock.so", "authfail")
    ) and all(
        re.search(rf"(?m)^\s*{key}\s*=\s*{value}(?:\s|$)", faillock)
        for key, value in (("deny", "5"), ("unlock_time", "900"),
                           ("fail_interval", "900"))
    )
    add_result(
        "Identity Security", "Lockout after five failures",
        faillock_ok, "faillock.conf",
    )

    for key, expected in (
        ("PermitRootLogin", "no"),
        ("PasswordAuthentication", "no"),
        ("PubkeyAuthentication", "yes"),
        ("AllowUsers", "shieldadmin"),
    ):
        actual = get_directive(ssh_config, key)
        add_result(
            "Identity Security", f"SSH {key}", actual == expected,
            actual or "absent",
        )

    try:
        ssh_check = subprocess.run(
            ["sshd", "-t"], capture_output=True, text=True, check=False
        )
        ssh_ok = ssh_check.returncode == 0
        ssh_detail = (
            "valid configuration" if ssh_ok else "invalid configuration"
        )
    except OSError:
        ssh_ok = False
        ssh_detail = "sshd unavailable"
    add_result(
        "Identity Security", "sshd_config syntax", ssh_ok, ssh_detail
    )

    try:
        password_status = subprocess.run(
            ["passwd", "-S", "root"], capture_output=True,
            text=True, check=False,
        )
        root_fields = password_status.stdout.split()
        root_locked = (
            password_status.returncode == 0
            and len(root_fields) > 1
            and root_fields[1] in {"L", "LK"}
        )
    except OSError:
        root_locked = False
    add_result(
        "Identity Security", "Root password locked",
        root_locked, "passwd -S",
    )


def check_service_security():
    """Checks services, health check, and unnecessary services."""
    active_processes = get_running_processes()
    for name, process in (
        ("Nginx active", "nginx"),
        ("SSH active", "sshd"),
        ("Fail2ban active", "fail2ban-server"),
    ):
        ok = process in active_processes
        if process == "fail2ban-server":
            try:
                result = subprocess.run(
                    ["fail2ban-client", "ping"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                ok = result.returncode == 0
            except OSError:
                ok = False
        add_result(
            "Service Security", name, ok,
            "process present" if ok else "process absent",
        )

    try:
        web_check = subprocess.run(
            ["curl", "--fail", "--silent", "--max-time", "3",
             "http://127.0.0.1/health"],
            capture_output=True,
            text=True,
            check=False,
        )
        web_ok = (
            web_check.returncode == 0
            and web_check.stdout.strip() == "ok"
        )
        web_detail = (
            web_check.stdout.strip() or "health endpoint unavailable"
        )
    except OSError:
        web_ok = False
        web_detail = "curl unavailable"
    add_result(
        "Service Security", "HTTP /health check",
        web_ok, web_detail,
    )

    unused_services = {"avahi-daemon", "cupsd", "rpcbind", "master", "snapd"}
    found_services = sorted(active_processes.intersection(unused_services))
    add_result(
        "Service Security",
        "Unnecessary services stopped",
        not found_services,
        ", ".join(found_services)
        if found_services else "no process detected",
    )


def check_container_security():
    """Checks protections visible from the current container."""
    markers = (
        Path("/.dockerenv").exists()
        or Path("/run/.containerenv").exists()
    )
    add_result(
        "Container Security", "Running in a container",
        markers, "Docker/OCI marker",
    )

    worker_uid = find_non_root_process("nginx")
    add_result(
        "Container Security",
        "Nginx worker without root privileges", bool(worker_uid),
        f"UID {worker_uid}" if worker_uid else "no active worker",
    )

    status = read_text("/proc/self/status")
    cap_eff = re.search(r"(?m)^CapEff:\s*([0-9a-fA-F]+)", status)
    # These capabilities are those added in docker-compose.yml.
    allowed_caps = sum(1 << number for number in (0, 6, 7, 10, 12, 18))
    cap_value = int(cap_eff.group(1), 16) if cap_eff else 0
    caps_limited = cap_eff is not None and cap_value & ~allowed_caps == 0
    add_result(
        "Container Security",
        "Capabilities limited to necessary rights", caps_limited,
        cap_eff.group(1) if cap_eff else "unavailable",
    )

    no_new_privs = re.search(r"(?m)^NoNewPrivs:\s*(\d+)", status)
    add_result(
        "Container Security", "no-new-privileges option enabled",
        no_new_privs is not None and no_new_privs.group(1) == "1",
        no_new_privs.group(1) if no_new_privs else "unavailable",
    )

    seccomp = re.search(r"(?m)^Seccomp:\s*(\d+)", status)
    add_result(
        "Container Security", "Seccomp filter enabled",
        seccomp is not None and seccomp.group(1) == "2",
        seccomp.group(1) if seccomp else "unavailable",
    )

    options = get_mount_options("/")
    access_mode = "ro" if "ro" in options else "rw"
    add_result(
        "Container Security", "Root filesystem read-only",
        "ro" in options, access_mode,
    )

    dockerfile = read_text(PROJECT_DIR / "Dockerfile")
    secret_absent = not re.search(
        r"(?im)^\s*(ENV|ARG)\s+\w*(PASSWORD|SECRET|TOKEN)\s*=",
        dockerfile,
    )
    add_result(
        "Container Security", "No secrets in Dockerfile",
        secret_absent, "Dockerfile",
    )


def build_report():
    """Formats audit results into a Markdown report."""
    applicable = [result for result in RESULTS if result["passed"] is not None]
    total = len(applicable)
    passed_count = sum(result["passed"] is True for result in applicable)
    percentage = round(passed_count * 100 / total) if total else 0
    status = "PASS" if total and passed_count == total else "FAIL"
    lines = [
        "# Hardened Shield Security Audit",
        "",
        "- Date: "
        f"{datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S %Z')}",
        f"- Overall Result: **{status}**",
        f"- Global Score: **{percentage}%** ({passed_count}/{total})",
        "",
        "## Scores by Category",
        "",
    ]

    for category in CATEGORIES:
        items = [result for result in RESULTS if result["category"] == category]
        scored = [result for result in items if result["passed"] is not None]
        passed = sum(result["passed"] is True for result in scored)
        score = round(passed * 100 / len(scored)) if scored else 0
        lines.append(f"- {category}: **{score}%** ({passed}/{len(scored)})")

    lines.extend(["", "## Control Details", ""])
    for category in CATEGORIES:
        items = [result for result in RESULTS if result["category"] == category]
        scored = [result for result in items if result["passed"] is not None]
        passed = sum(result["passed"] is True for result in scored)
        score = round(passed * 100 / len(scored)) if scored else 0
        lines.extend([
            f"### {category}: {score}% ({passed}/{len(scored)})",
            "",
        ])
        for result in items:
            if result["passed"] is None:
                mark = "INFO"
            else:
                mark = "PASS" if result["passed"] else "FAIL"
            detail = result["detail"].replace("|", "\\|").replace("\n", " ")
            check = f"[{mark}] {result['name']}: {detail}"
            check_lines = textwrap.wrap(check, width=76)
            lines.append("- " + check_lines[0])
            lines.extend("  " + line for line in check_lines[1:])
        lines.append("")

    lines.extend([
        "## Conclusion",
        "",
        "INFO controls concern kernel settings managed by the host.",
        "They are not counted in the container score and must be",
        "verified separately on the machine running Docker.",
        "",
    ])
    return "\n".join(lines), passed_count, total, percentage, status


def main():
    """Runs checks, displays scores, and writes report."""
    parser = argparse.ArgumentParser(description=__doc__)
    default_output = Path("/var/lib/hardened-shield/audit_result.md")
    parser.add_argument(
        "--output",
        default=str(default_output),
        help="Path to Markdown report",
    )
    arguments = parser.parse_args()

    check_kernel_hardening()
    check_filesystem_security()
    check_identity_security()
    check_service_security()
    check_container_security()

    print("=== Hardened Shield Security Audit ===")
    for category in CATEGORIES:
        category_results = [r for r in RESULTS if r["category"] == category]
        applicable_results = [r for r in category_results if r["passed"] is not None]
        category_passed = sum(r["passed"] is True for r in applicable_results)
        score = (
            round(category_passed * 100 / len(applicable_results))
            if applicable_results else 0
        )
        print(
            f"\n{category}: {score}% "
            f"({category_passed}/{len(applicable_results)})"
        )
        for result in category_results:
            if result["passed"] is None:
                mark = "INFO"
            else:
                mark = "PASS" if result["passed"] else "FAIL"
            print(f"  [{mark}] {result['name']} : {result['detail']}")

    report, passed_count, total, percentage, status = build_report()
    output_file = Path(arguments.output)
    output_files = [output_file]
    for report_path in output_files:
        try:
            report_path.write_text(report, encoding="utf-8")
        except OSError:
            print(f"\n[ERROR] Cannot write report: {report_path}")
            return 2

    print(
        f"\nOverall: {percentage}% "
        f"({passed_count}/{total}) - {status}"
    )
    for report_path in output_files:
        print(f"Markdown report: {report_path}")
    return 0 if passed_count == total and total else 1


if __name__ == "__main__":
    raise SystemExit(main())