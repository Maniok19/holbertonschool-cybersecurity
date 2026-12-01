# Threat Model

## Sources and Scope

This assessment is drawn from the Field Notes provided in the project brief.
It spans Nexus Financial's servers, data, user accounts, workstations, network
equipment and office buildings.

The purpose is to rank the most significant risks ahead of the external
auditor's visit. For each component, a single primary threat and the actor
most likely to exploit it have been selected.

This remains a first-pass analysis. It still has to be completed with technical
verification and hard evidence during the audit and validation phases.

## Assets to Protect

The assets that matter most are:

- customer and financial data;
- the PostgreSQL database together with its backups;
- SSH access to the production servers;
- administrator accounts and the administration panel;
- employee MacBook workstations;
- security logs and incident evidence;
- the office, the server room and the network equipment.

## Threats and Risk Scenarios

Threats are classified using STRIDE:

- **Spoofing**: posing as a legitimate user or device;
- **Tampering**: altering a file, a configuration or a piece of equipment;
- **Repudiation**: denying an action because no reliable evidence exists;
- **Information Disclosure**: reaching confidential information;
- **Denial of Service**: rendering a service unavailable;
- **Elevation of Privilege**: gaining more permissions than granted.

### Building access and server room

- **Main STRIDE threat:** Tampering
- **Threat:** An unauthorized person could walk into the server room and alter
  or unplug equipment.
- **Likely actor:** Visitor or external contractor.
- **Justification:** No receptionist is present and the server room door is
  propped open with a fire extinguisher.

### MacBook workstations

- **Main STRIDE threat:** Information Disclosure
- **Threat:** Anyone passing by could read data from a workstation left
  unlocked.
- **Likely actor:** Unauthorized visitor.
- **Justification:** Most laptops stay unlocked over lunch and breaks.

### Whiteboard

- **Main STRIDE threat:** Information Disclosure
- **Threat:** Passwords written on the whiteboard could be read and reused.
- **Likely actor:** Visitor.
- **Justification:** The whiteboard sits in an open area and holds several
  sensitive credentials.

### Unused network ports

- **Main STRIDE threat:** Elevation of Privilege
- **Threat:** A device plugged into a live port could reach the internal
  network.
- **Likely actor:** Person with physical access to the office.
- **Justification:** Several unused switch ports remain active and the cabling
  is poorly organized.

### SSH key `nexus_master.pem`

- **Main STRIDE threat:** Spoofing
- **Threat:** Whoever holds the key could impersonate an administrator and
  reach production.
- **Likely actor:** External attacker who retrieves the key from Slack.
- **Justification:** The same private key is shared with the entire team in a
  Slack channel.

### PostgreSQL database

- **Main STRIDE threat:** Information Disclosure
- **Threat:** An attacker could connect straight from the Internet and attempt
  to pull data out.
- **Likely actor:** External attacker.
- **Justification:** PostgreSQL port 5432 is exposed to every address through
  `0.0.0.0/0`.

### S3 backups

- **Main STRIDE threat:** Information Disclosure
- **Threat:** A backup holding sensitive data could be copied or leaked.
- **Likely actor:** External attacker who obtains cloud credentials.
- **Justification:** The backup script is outdated and nobody has reviewed it
  since Kevin left.

### Security logging

- **Main STRIDE threat:** Repudiation
- **Threat:** A malicious action could go untraced, or be impossible to prove,
  for lack of proper logs.
- **Likely actor:** Compromised user account.
- **Justification:** The company has no correctly configured logging system.

### Administration panel

- **Main STRIDE threat:** Spoofing
- **Threat:** An attacker could guess the PIN and sign in as an administrator.
- **Likely actor:** External attacker.
- **Justification:** The CEO insists on using his birth year, `1975`, as the
  PIN.

## Impact and Likelihood

The most pressing risks are those able to trigger a data leak or give direct
access to production:

1. The PostgreSQL database is reachable from the Internet and can be attacked
   head-on.
2. The shared SSH key could hand out privileged production access.
3. The whiteboard passwords can be harvested with almost no effort.
4. Physical access plus live network ports could let an attacker slip past
   several safeguards.

These risks are highly likely: the weaknesses already exist and exploiting
them calls for no sophisticated attack. Their impact could be critical for a
company heading into an IPO.

## Risk Reduction Measures

The first measures to schedule are:

- control office entry and keep the server room locked;
- wipe the passwords off the whiteboard and switch to a password manager;
- turn on automatic screen locking on workstations;
- shut down unused network ports;
- retire the shared SSH key in favour of individual, revocable keys;
- close public access to PostgreSQL and accept only approved sources;
- verify backup permissions, encryption and restore procedures;
- roll out centralized, protected logging;
- replace the weak PIN with stronger authentication and enforce MFA.

Each measure will be detailed further in a policy document or a technical
script later in the project.

## Remaining Risks

Some risk will survive these corrections. Human error, misconfiguration and
compromised accounts can never be fully eliminated.

Nexus Financial must keep reviewing access rights, testing backups, checking
physical security and rehearsing incident response. The outcome of those
checks belongs in the `audit/` directory.
