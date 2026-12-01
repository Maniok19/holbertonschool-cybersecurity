# Incident Response Plan

## Purpose and scope

This playbook sets out what Sarah and Dave must do when the production
database is compromised. It targets a genuine incident in which an attacker may
have read, altered or copied customer data.

The first rule is to stay calm and log every significant action. Do not reboot
the database server and do not delete files before evidence has been
collected. Where the incident involves personal or payment data, the manager
and the legal team must be looped in right away.

## Roles

- **Sarah, technical lead:** inspects the application and database connection,
  applies the approved firewall changes and coordinates the technical work.
- **Dave, auditor:** gathers logs, records the timeline and keeps evidence
  read-only. Dave must not modify configuration files during the investigation.
- **Manager or incident lead:** approves major business decisions, such as
  taking the database offline or restoring service.
- **Legal and privacy contact:** determines whether the incident must be
  reported to the CNIL, to customers or to payment partners.

Open an incident folder named after the incident number and the UTC time. Every
note should carry the time, the person who made the change and the reason.

## 1. Identification

The incident begins when an alert, a customer report or a log reveals
unexpected database activity. Typical signs: repeated failed logins, a new
database administrator, unknown connections on port `5432`, unusual queries or
a large volume of data leaving the server.

Sarah and Dave should proceed as follows:

1. Note when the alert arrived and who reported it.
2. Confirm the database server name, its IP address and the current business
   impact.
3. Establish whether the database can be reached from the public Internet.
4. Inspect active connections and recent database authentication events.
5. Cross-check the alert against the central rsyslog and auditd logs.
6. Decide whether this is a real compromise or a false positive.

Useful read-only commands are:

```bash
date -u
sudo ss -tulpn
sudo ss -tnp | grep ':5432'
sudo journalctl -u postgresql --since '30 minutes ago'
sudo ausearch -k privileged_commands --start recent
sudo ufw status numbered
```

Never connect to a suspicious IP in order to investigate it. Save command
output in the incident folder and compute a SHA-256 hash for exported evidence.

If customer data may have been accessed, classify the incident as high
priority and alert the incident lead and the legal contact without delay.

## 2. Containment

The aim is to cut off further access while keeping evidence intact.

### Immediate actions

1. Leave the database server powered on. Do not reboot it.
2. Record the current connections, processes, firewall rules and time.
3. Pull the database off the public network path or load balancer.
4. Apply the approved UFW rules so port `5432` is reachable only from the
   private Web Server IP and the approved administration path.
5. Block the suspicious source IP at the firewall once it is confirmed.
6. Disable compromised accounts and revoke their SSH keys.
7. Rotate database, application and administrator credentials through the
   approved password process.

Sarah must confirm that the application still holds the minimum access it
needs. Dave must copy the central logs before any local rotation discards them.
The incident lead must approve a full shutdown if isolation proves insufficient
to stop ongoing damage.

The containment decision must record the time, the rule that was added, the
person who approved it and the expected customer impact.

## 3. Eradication

Once containment is in place, the team removes the attacker's access and the
root cause of the compromise.

1. Preserve a copy of database, SSH, UFW, rsyslog and auditd evidence.
2. Review `/etc/passwd`, `/etc/sudoers.d/`, SSH keys and group membership.
3. Inspect cron jobs, systemd services and recent files for persistence.
4. Identify unauthorized database users, roles, extensions and queries.
5. Delete malicious accounts, keys, jobs and software only after recording and
   hashing the evidence.
6. Patch the database server and the application that exposed it.
7. Rotate every credential that could have been exposed.
8. Prefer rebuilding the server from a trusted image when system integrity
   cannot be demonstrated. Never call a compromised server clean just because
   one process was killed.

The team must compare the rebuilt configuration against the access control and
network policies. Root SSH login must remain disabled. PostgreSQL must not be
open to `0.0.0.0/0`. Central logging and audit rules must be running.

## 4. Recovery

Recovery begins only once the incident lead accepts the evidence and the
technical checks.

1. Restore the database from a known good backup if data was altered.
2. Verify the backup date, checksum and restoration logs.
3. Test the database on an isolated network before it goes back to production.
4. Check users, permissions, firewall rules, SSH settings and audit rules.
5. Run vulnerability and malware scans on the rebuilt system.
6. Reconnect the application gradually while watching logs, connections and
   CPU.
7. Keep heightened monitoring active for at least the first business day.
8. Tell customers and internal teams which service is available and what is
   still under investigation.

The system may return to normal operation only when the database is clean, the
original access path is fixed, monitoring works and the incident lead has
approved the decision. Keep the original evidence read-only throughout.

## 5. Lessons learned

Within a few business days, Sarah, Dave, the manager and the legal contact
should hold a short blameless review, answering:

- How did the attacker get into the environment?
- What data was accessed, altered or copied?
- Why did the first alert or control fail to stop the activity?
- Which actions helped, and which ones caused delays?
- What must change before the next incident?

Every answer has to turn into an owner, a deadline and a technical action.
Typical actions for this environment are:

- Keep PostgreSQL behind UFW, allowing only the application network and the
  approved administration path.
- Keep individual SSH keys, disabled root login and restricted sudo rules.
- Forward authentication, database and audit logs to the central server.
- Review auditd alerts for privileged commands and sensitive file changes.
- Test backups and database restoration on a regular schedule.
- Add MFA to VPN and administration services.
- Train staff to report unusual access rather than conceal it.

The final report must contain the timeline, evidence hashes, impact, root
cause, decisions, notifications and the status of every improvement action.
