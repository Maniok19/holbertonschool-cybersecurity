# Access Control Policy

## Objective and Scope

This policy sets out how Nexus Financial's users and systems authenticate,
obtain permissions and reach the network. The aim is to protect production and
customer data without getting in the way of developers doing their job.

The shared `nexus_master.pem` key is retired. Each person must use an
individual account and an individual SSH key, which makes access simpler to
control, audit and revoke.

## Authentication

The following authentication rules apply:

- Every employee must own a unique named account. Shared human accounts are
  prohibited.
- SSH access must rely on personal public keys. Private keys must never live in
  Slack, in email or on shared folders.
- Once key-based access has been tested, the SSH server must run with
  `PubkeyAuthentication yes` and `PasswordAuthentication no`.
- Direct root login must be turned off via `PermitRootLogin no`.
- Administrators must use a separate named account for administration and may
  call on controlled `sudo` access when needed.
- The administration panel, the VPN and other sensitive services must require
  MFA.
- Every SSH key must carry an owner, a creation date and a review date.
- Lost keys must be revoked at once, and removed when a person leaves the
  company.
- Service accounts may use restricted keys, but must not permit interactive
  login unless an exception is documented.

The implementation script must verify the SSH configuration before applying any
change that could lock the team out. At least one tested administrative key
must exist before password authentication is disabled.

## Authorization

Access must follow the user's role and work requirements. The initial roles
are:

- **Developer:** access to development and approved staging resources. No
  production root access and no direct database administration.
- **Operations administrator:** controlled production access through a named
  account and approved `sudo` commands.
- **Database administrator:** access to database administration tasks, without
  unnecessary reach into application servers.
- **Security auditor:** read-only access to logs and configuration evidence.
- **Service account:** access limited to the files, ports and processes its
  service requires.

The implementation relies on these Linux groups:

- `nexus-dev`: developers with development and approved staging access;
- `nexus-ops`: operations administrators;
- `nexus-dba`: database administrators;
- `nexus-auditor`: read-only security auditors;
- `nexus-web-operator`: approved users who may operate the web service;
- `nexus-log-reader`: approved users who may read security and service logs;
- `nexus-service`: approved non-human service accounts.

The RBAC script must create these groups with `groupadd --force` and add users
only from an approved user list. A developer must not join `nexus-ops` or
`nexus-dba` without a documented role change. The script must record every
`usermod --append --groups` operation.

### Sarah and Dave Use Cases

Sarah is the lead developer. Her named account must belong to `nexus-dev` and
to the restricted `nexus-web-operator` group. She may restart or check the
nginx service through the approved sudo commands, but she must not log in as
root, open a root shell or edit production configuration files.

Dave is the CTO. His named account may belong to `nexus-log-reader` so he can
read service and security logs during an incident. Dave must not edit
configuration files, change firewall rules or receive unrestricted sudo.

This mapping gives Sarah the operational access she needs and gives Dave
visibility, without handing either of them full root access.

The following rules must be implemented:

- Use role-based groups rather than attaching permissions to users one by one.
- Apply least privilege: a user receives the smallest set of permissions the
  current job demands.
- Do not give developers unrestricted `sudo` or a shared production key.
- Define allowed administrative commands in files under `/etc/sudoers.d/`.
- Syntax-check every sudoers change before enabling it.
- Keep production, staging and development permissions separate.
- Do not let a user approve and deploy their own high-risk change where
  separation of duties is required.
- Break-glass access must use a named emergency account, be time-limited,
  require approval and leave a log entry for later review.

The RBAC implementation script must create groups, add approved users to them
and apply explicit permissions. It must not quietly create privileged users or
overwrite existing access without a backup and a log.

### Sudo Rules

The file `/etc/sudoers.d/nexus-ops` must contain only approved commands. For
example, operations administrators may use these commands:

```text
Cmnd_Alias NEXUS_OPS = /usr/bin/systemctl status nginx, \
    /usr/bin/systemctl restart nginx, \
    /usr/bin/journalctl -u nginx
%nexus-ops ALL=(root) NEXUS_OPS
```

Database administrators may use the following read and service commands:

```text
Cmnd_Alias NEXUS_DBA = /usr/bin/systemctl status postgresql, \
    /usr/bin/journalctl -u postgresql
%nexus-dba ALL=(root) NEXUS_DBA
```

Sarah's restricted web operations must be defined separately:

```text
Cmnd_Alias NEXUS_SARAH_WEB = /usr/bin/systemctl status nginx, \
    /usr/bin/systemctl restart nginx
%nexus-web-operator ALL=(root) NEXUS_SARAH_WEB
```

Dave's log access must stay read-only:

```text
Cmnd_Alias NEXUS_LOG_READ = /usr/bin/journalctl -u nginx, \
    /usr/bin/journalctl -u postgresql
%nexus-log-reader ALL=(root) NEXUS_LOG_READ
```

The script must create the file as `root:root` with mode `0440`, then run
`visudo --check --file=/etc/sudoers.d/nexus-ops` before enabling it. No role
may receive `ALL=(ALL) ALL`, and developers must never receive unrestricted
sudo.

### File and Key Permissions

The script must enforce these ownership and mode values:

- `/home/<user>/.ssh` must be owned by `<user>:<user>` with mode `0700`;
- `/home/<user>/.ssh/authorized_keys` must be owned by `<user>:<user>` with
  mode `0600`;
- private SSH keys must be owned by their user with mode `0600`;
- `/etc/ssh/sshd_config` must be owned by `root:root` with mode `0644`;
- `/etc/sudoers.d/nexus-ops` must be owned by `root:root` with mode `0440`;
- application secrets must be owned by `root:nexus-service` with mode `0640`;
- directories holding production configuration must be owned by `root:nexus-ops`
  with mode `0750`.

The script must verify ownership and permissions after applying them. It must
not copy private keys onto the server and must not create a shared key.

## Network

Network access must follow a default-deny approach: only documented traffic is
permitted.

The following RFC1918 ranges are lab implementation examples. They must be
replaced by the approved network plan before any production deployment:

- `VPN_CIDR=10.8.0.0/24` for administrator VPN clients;
- `ADMIN_CIDR=10.0.10.0/24` for the management network;
- `APP_CIDR=10.0.20.0/24` for application servers;
- `DB_CIDR=10.0.30.0/24` for database servers.

The firewall script must keep these values in a single configuration file
instead of repeating them across several rules.

### Bali Remote Team Access

The Bali team must never connect directly to the public PostgreSQL service. The
following design provides secure access without forcing every remote user onto
a slow, distant VPN endpoint:

- Provide a regional VPN endpoint near Bali, for example in Singapore, after
  checking latency, packet loss and local legal requirements.
- Use WireGuard or another approved VPN with MFA and individual user keys.
- Keep the endpoint name, VPN port and assigned client CIDR in the approved
  deployment configuration. The script must never guess these values.
- Prefer a split-tunnel setup for ordinary Internet traffic, while routing all
  Nexus Financial traffic through the protected VPN.
- Monitor latency, throughput and packet loss. Add a second regional endpoint
  or a failover path if the service misses its performance target.
- Give the remote frontend team HTTPS access to the application API rather than
  direct access to the primary database.
- If database reads are required, create a protected PostgreSQL read replica on
  a separate network. The Bali VPN CIDR may reach only the replica on TCP
  `5432`, through a read-only database role.
- The primary PostgreSQL database must accept connections only from the
  application network and from approved database administrators over the VPN.
- The read replica must reject write commands, replication administration and
  any access from the public Internet.

### Required Network Rules

The firewall must apply a default deny policy to inbound and forwarded traffic,
and must allow established connections and loopback traffic. The minimum
approved rules are:

- Allow UDP `51820` from any source to the VPN gateway for WireGuard.
- Allow TCP `22` from `VPN_CIDR` to production servers for SSH.
- Allow TCP `22` from `ADMIN_CIDR` to production servers for management.
- Allow TCP `5432` from `APP_CIDR` to database servers for applications.
- Allow TCP `5432` from `VPN_CIDR` to database servers for DBAs.
- Allow TCP `5432` from the assigned Bali VPN CIDR to the read replica only.
- Deny and log all other traffic to protected hosts.

Direct Internet access to TCP `22` and TCP `5432` must be denied. The script
must also allow only the documented outbound DNS, HTTPS and time services the
system needs, and must log denied connections without filling the disk.

- SSH must be reachable only from the approved VPN or administration network.
  The exact ranges belong in the deployment configuration, not hard-coded from
  assumptions.
- PostgreSQL port `5432` must not be open to `0.0.0.0/0`.
- PostgreSQL must accept connections only from the application network and from
  approved database administrators over the VPN.
- Production administration must go through the VPN or an approved bastion
  host.
- Development and staging networks must not have unrestricted access to
  production systems or customer data.
- Firewall rules must allow only the required source, destination, protocol and
  port.
- Denied connection attempts and administrative connections must be logged.
- Network rules must be reviewed whenever a service, role or environment
  changes.

The network implementation script must apply rules in a safe order, preserve
the current administrative connection during testing and provide a rollback or
recovery procedure. It must not apply a default-deny policy before the approved
management path has been verified.

## Implementation Order

The technical scripts must follow this order:

1. Back up SSH, sudoers and firewall configuration files.
2. Create the role groups and verify the approved user mapping.
3. Install and test each user's public SSH key.
4. Validate `sshd_config` with `sshd -t`.
5. Reload SSH only after a second administrative session succeeds.
6. Create and validate the restricted sudoers files.
7. Apply file ownership and permission checks.
8. Apply firewall rules with a rollback timer and test VPN access.
9. Verify that SSH is available only through the approved management paths.

Every step must stop on an error and write a clear result to an audit log.

### Example Script Actions

The technical scripts can use actions such as these, once the approved
configuration has been checked:

```bash
groupadd --force nexus-dev
groupadd --force nexus-ops
groupadd --force nexus-dba
groupadd --force nexus-auditor
groupadd --force nexus-web-operator
groupadd --force nexus-log-reader
usermod --append --groups nexus-dev <developer>
install -o root -g root -m 0440 nexus-ops /etc/sudoers.d/nexus-ops
chown <user>:<user> /home/<user>/.ssh/authorized_keys
chmod 0600 /home/<user>/.ssh/authorized_keys
sshd -t
systemctl reload ssh
```

The placeholders must be replaced by values from an approved configuration
file. The script must confirm the user exists before running `usermod`, and must
never add an unapproved user to a privileged group.

For the firewall, the script must create equivalent rules for the approved
CIDRs. For example, it must allow TCP `22` from `VPN_CIDR`, allow TCP `5432`
from `APP_CIDR`, allow TCP `5432` from `VPN_CIDR`, and deny all other traffic
to those services. It must test the rules before saving them permanently.

## Review and Removal

Access rights must be reviewed at least once a quarter and after any role
change. Managers must confirm that each permission is still required. When
someone leaves, their account, SSH keys, group memberships, badges and sessions
must be disabled or revoked without delay.

Every change must be recorded with the user, the date, the reason and the
approver. Those records will serve during the audit and are kept in the
project's `audit/` directory.
