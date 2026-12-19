[README.md](https://github.com/user-attachments/files/36599393/README.md)
# RDP Brute Force Followed by Successful Logon

| | |
|---|---|
| **MITRE ATT&CK** | [T1110.001 – Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Tactic** | Credential Access (TA0006) |
| **Target** | Windows 10 (`DESKTOP-M5160T3`) |
| **Severity (as alerted)** | Medium (Risk Score 47) |

## Overview

This lab targets a **brute force attack against RDP**: an attacker with a
known username and a password list repeatedly attempts to log in over Remote
Desktop until one password succeeds. The goal of this entry is to go through
the full lifecycle end to end — launch the attack, find it in the raw logs,
build a detection rule for it, and triage the alert the way an L1 analyst
would when it lands in a real queue.

RDP (Remote Desktop Protocol) runs over TCP port 3389 and uses NLA (Network
Level Authentication) to validate credentials *before* a full interactive
session is established. This matters for log analysis: a failed RDP logon
attempt is recorded as **Logon Type 3 (Network)**, not Logon Type 10. Only a
*successful* RDP session is logged as **Logon Type 10 (RemoteInteractive)**.
An analyst expecting Type 10 on both failure and success will miss the
correlation.

Relevant Windows Security events:
- **4625** – An account failed to log on
- **4624** – An account successfully logged on

---

## Lab Setup

| Role | Machine | IP |
|---|---|---|
| Target | Windows 10 | `11.0.0.20` |
| Attacker | Kali Linux | `11.0.0.30` |
| SIEM | Elastic Stack (Elasticsearch + Kibana + Fleet) | `11.0.0.11` |

- Windows 10 target: Remote Desktop enabled (Settings → System → Remote
  Desktop), target user added to the **Remote Desktop Users** local group,
  Sysmon + Elastic Agent shipping Security + Sysmon logs to the Fleet Server.
- Kali: Hydra and `xfreerdp` installed.
- Network: both VMs reachable on the same subnet (host-only/NAT in this lab).

---

## Launching the Attack

**Tool:** Hydra (RDP module — experimental)

```bash
hydra -l <username> -P <wordlist>.txt rdp://<target-ip> -t 4
```

Hydra attempts a password list against a known username over RDP. The attack
produces a burst of failed logons at roughly sub-second to one-second
intervals — timing consistent with an automated tool, not a human typing.

![Hydra finding a valid password](screenshots/01-hydra-attempt.png)

Once a valid password is confirmed, open the actual session manually:

```bash
xfreerdp /u:<username> /p:<password> /v:<target-ip>
```

![Successful RDP session via xfreerdp](screenshots/02-rdp-success.png)

**Finding — tool artifact (OPSEC leak):** in testing, one failed logon attempt
recorded the username `hydra` instead of a real account name (sub-status: bad
user). This is the attacking tool leaking its own identity into the target's
logs — a useful pivot point for an analyst reviewing failed-logon usernames
during triage.

**Note on the RDP module:** Hydra's RDP module is explicitly marked
experimental by its own developers. In practice it can fail to establish a
connection intermittently, independent of target configuration. Test more
than once before concluding a target is hardened against it.

---

## Investigating in Kibana

Open **Discover** against your Winlogbeat/Elastic Agent data view and search:

```
winlog.event_id: (4624 or 4625)
```

Narrow by source IP and exclude local/service logon types to isolate the
attack traffic:

```
winlog.event_id: (4624 or 4625) and not winlog.event_data.LogonType: (2 or 5)
```

**Fields to actually focus on, in order:**

1. **Event ID** (4625 / 4624) — confirms a logon failure/success occurred at all.
2. **Logon Type** — 3 (Network) on failures, 10 (RemoteInteractive) on a
   genuine RDP success. If both show Type 3, you're likely looking at a
   different protocol (e.g. SMB), not a completed RDP session.
3. **Source IP** — where the attempts came from; check whether the *same*
   source also hit other hosts, or whether it switched source IPs mid-attack
   (an evasion signal).
4. **Status / Sub-status code** — this is the field most analysts skip, and
   it's the one that actually tells the story:
   - *"User logon with misspelled or bad password"* → the **username is
     valid**; this is targeted password guessing, not enumeration.
   - *"Unknown user name or bad password" / bad user* → the username does
     **not** exist.
   The generic on-screen message ("bad username or bad password") is
   deliberately ambiguous by design — an anti-enumeration measure, not
   evidence of enumeration. Only the sub-status code disambiguates it.
5. **Logon ID** — on the successful 4624, this lets you pivot forward into
   process creation (4688) and other logons (4648) under the same session,
   to check what happened *after* access was gained.
6. **Timing between attempts** — sub-second/one-second intervals between
   failures is a strong signal of automated tooling, not a human retrying.

![Raw events: failed Network logons leading to a successful RemoteInteractive logon](screenshots/03-kibana-raw-events-success.png)

![Raw events: failed attempts carrying different usernames (Administrator, hydra), showing the sub-status difference between a valid and an invalid username](screenshots/04-kibana-raw-events-usernames.png)

---

## Building the Detection Rule

Elastic's prebuilt rules did not reliably match this exact sequence — a
completed RDP session logs its success as Logon Type 10 (RemoteInteractive),
not 3, and most brute-force rules expect Type 3 on both ends. A custom rule
was written to match the actual RDP logon-type sequence (failure → success).

**Rule type:** Event Correlation (EQL)

```eql
sequence by winlog.computer_name, source.ip with maxspan=2m
  [authentication where event.action == "logon-failed" and
   winlog.logon.type : "Network" and source.ip != null and
   not user.name : ("ANONYMOUS LOGON", "-", "*$")] with runs=3
  [authentication where event.action == "logged-in" and
   winlog.logon.type : "RemoteInteractive" and source.ip != null]
```

| Setting | Value |
|---|---|
| Index pattern | `logs-*` |
| Severity | Medium |
| Risk Score | 47 |
| MITRE mapping | Credential Access (TA0006) → Brute Force (T1110) → Password Guessing (T1110.001) |
| Schedule | Runs every 1m, look-back 2m |

**How it detects:** three consecutive failed Network-type logons from the
same source/host within a 2-minute window, immediately followed by one
RemoteInteractive success from that same source/host — the exact shape of a
completed RDP brute force, rather than a generic "many failures" pattern that
would also fire on honest typos.

![Custom rule definition: EQL query, severity, MITRE mapping](screenshots/05-custom-rule-definition.png)

**Result:**
> *authentication event with source 11.0.0.30 by moura on desktop-m5160t3
> created medium alert RDP Brute Force Followed by Successful Logon (T1110.001)*

![Alert fired in the Alerts list](screenshots/06-alert-list.png)

![Alert detail view with the full alert reason](screenshots/07-alert-detail.png)

---

## Triaging the Alert

This is the general workflow used across every entry in this repo once an
alert fires — not just for this case. The goal each time is to move from
"something happened" to a verdict backed by evidence.

1. **Read the alert's reason line first.** It already names the key entities
   (source, user, host, rule) — don't re-derive what's already handed to you.
2. **Pull the core IOCs:** source IP, target user, target host, event IDs
   involved. This is your starting evidence set.
3. **Check volume and timing before calling it an attack.** A handful of
   failures over a long period is often a typo, not an attacker. A burst of
   failures at sub-second intervals is not something a human types.
4. **Read the status/sub-status code on the failures**, not just the generic
   message — it tells you whether this was targeted password guessing
   against a real account or broad username enumeration (see the Kibana
   section above).
5. **Take the Logon ID of the successful session and pivot forward with it**
   (filter on `winlog.logon.id`) for Process Creation (4688), Explicit
   Credential Logon (4648), and outbound network activity — this tells you
   what happened *after* access was gained, which is the difference between
   "they got in" and "they got in and did something."
6. **Check scope:** did the same source IP touch any other host? Did the
   same account log on from elsewhere around the same time?
7. **Reach a verdict** — True Positive or False Positive — and write down
   the reasoning, not just the label.
8. **Decide the next action within your own role.** For L1, that's usually
   escalation with a clear recommendation (e.g. host containment, account
   owner confirmation, policy review) — not taking containment action
   unilaterally.

The worked example below applies this exact workflow to this case.

---

## Sample Investigation Report

The following is a worked example of how this alert was actually triaged,
start to finish, using the workflow above.

### Timeline

| Time (UTC) | Event | Logon Type | Status / Sub-status |
|---|---|---|---|
| T+0 | First of ~24 failed logons, user `moura`, source `11.0.0.30` | 3 (Network) | User logon with misspelled or bad password |
| T+~X | One failed logon, user `hydra`, source `11.0.0.30` | 3 (Network) | Bad user (username does not exist) |
| T+~1m | Successful logon (4624), Logon ID `0x46d062`, user `moura`, source `11.0.0.30` | 10 (RemoteInteractive) | — |
| Dec 19, 2026 @ 22:03:03.906 | Custom detection rule fired (Alert, Medium) | — | — |

### IOCs / Evidence

| Field | Value |
|---|---|
| Source IP | `11.0.0.30` |
| Target host | `DESKTOP-M5160T3` |
| Target user | `moura` |
| Event IDs | 4625 (failure), 4624 (success) |
| Logon Types observed | 3 (Network, failures) → 10 (RemoteInteractive, success) |
| Failed attempt count | ~24–25 in under two minutes |
| Logon ID (successful session) | `0x46d062` |

### Scope / Impact

The successful session's Logon ID was traced forward for Sysmon Event ID 1
(Process Creation), 3 (Network Connection), and additional logon events
(4648) under the same Logon ID. **No post-exploitation activity was
observed** — no process creation, no outbound connections, no further logons.

### Verdict

**True Positive.** A successful interactive (RDP) logon followed ~24 failed
password-guessing attempts from the same source address against the same
account, with timing consistent with automated tooling. In a live
environment, this sequence represents a completed Initial Access event
(T1110.001) and should be escalated regardless of whether post-exploitation
activity is later found.

### Recommendation

- Escalate to L2 with a recommendation for host containment — isolation
  decisions sit above L1 scope.
- Confirm with the account owner whether the successful logon was
  legitimate before treating the account as compromised.
- Review whether an account lockout policy (e.g., lock after 5 failed
  attempts) is enforced — none appears to have been in effect here, given
  the attempt count.
- Review whether RDP access is actually required for this account/host, or
  whether access should be restricted to a VPN/jump host.

---

## References

- [MITRE ATT&CK – T1110.001: Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [Microsoft – Event 4625](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft – Event 4624](https://docs.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
