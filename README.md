# 🛡️ Cloud & Endpoint Detection Lab

![tests](https://github.com/abdiqanicusman9/cloud-detection-lab/actions/workflows/tests.yml/badge.svg)

A mini SIEM written in Python. It collects **Windows**, **Linux** and **AWS CloudTrail**
logs, runs **24 Sigma-style detection rules** mapped to **MITRE ATT&CK**, and builds an
interactive HTML dashboard with an attack timeline, ATT&CK coverage and response steps
for every alert.

It ships with a realistic multi-stage attack ("Operation Night Shift") so you can see it
work in seconds, plus a full [incident report](docs/incident-report.md) written from the alerts.

📊 **[Live dashboard demo](https://abdiqanicusman9.github.io/cloud-detection-lab/)**

## The attack it detects

One attacker moves from a Linux server, into AWS, and on to a Windows workstation:

```
 Linux web01                    AWS account                         Windows WS01
 ───────────                    ───────────                         ────────────
 SSH brute force ──► finds AWS keys ──► AccessDenied recon            RDP brute force
 sudo root shell                        new IAM admin user      ┌──► Mimikatz
 backdoor user                          CloudTrail stopped      │    backdoor admin + service
                                        GuardDuty deleted       │    Security log cleared
                                        RDP opened to internet ─┘
                                        S3 bucket made public
```

Normal activity (admins logging in, a mistyped password, routine `sudo apt update`,
S3 uploads) is mixed in, and **none of it triggers an alert**.

Result: **24 alerts from 24 rules, covering 12 of the 14 ATT&CK tactics.**

## Features

- **3 log sources**: Windows Security/System events, Linux `auth.log`, AWS CloudTrail
  (S3 export or `aws cloudtrail lookup-events` output)
- **Normalization**: every event gets common fields (`user`, `src_ip`, `host`, `action`,
  `outcome`), so rules work the same way across sources
- **Sigma-style YAML rules** with field modifiers (`contains`, `startswith`, `endswith`,
  `re`), conditions such as `selection and not filter`, and **threshold rules**
  (for example 10 failures in 5 minutes per source IP) for brute-force detection
- **MITRE ATT&CK mapping** on every rule, with links to the technique pages
- **Response playbook** and false-positive notes on every alert
- **HTML dashboard**: one file, no JavaScript or internet needed
- **JSON output** to feed other tools
- **Tests** with pytest and GitHub Actions

## Quick start

```bash
git clone https://github.com/abdiqanicusman9/cloud-detection-lab.git
cd cloud-detection-lab
pip install -e .
python -m detlab --logs sample_logs --year 2026
```

Then open `report.html` in your browser.

```
Loaded 24 rules and 71 events (19 aws, 28 linux, 24 windows)
2026-12-15 02:10:00  HIGH     linux   SSH brute force  [T1110.001]  ... from 203.0.113.50
2026-12-15 02:28:40  CRITICAL aws     AdministratorAccess policy attached  [T1098.003]
2026-12-15 02:33:00  CRITICAL aws     CloudTrail logging stopped or deleted  [T1562.008]
2026-12-15 03:05:00  CRITICAL windows Credential dumping tool (Mimikatz) command line  [T1003.001]
...
24 alerts: 5 critical, 11 high, 8 medium
```

## Detection rules

| ID | Rule | Level | ATT&CK |
|---|---|---|---|
| DL-LNX-001 | SSH brute force (10 in 5 min) | high | T1110.001 |
| DL-LNX-002 | SSH login as root | high | T1078.003 |
| DL-LNX-003 | Sudo to an interactive root shell | medium | T1548.003 |
| DL-LNX-004 | New local Linux user created | medium | T1136.001 |
| DL-LNX-005 | User added to sudo / wheel group | high | T1098 |
| DL-AWS-001 | Root account console login | high | T1078.004 |
| DL-AWS-002 | Console login without MFA | medium | T1078.004 |
| DL-AWS-003 | CloudTrail logging stopped or deleted | critical | T1562.008 |
| DL-AWS-004 | GuardDuty detector deleted | critical | T1562.001 |
| DL-AWS-005 | IAM user created | medium | T1136.003 |
| DL-AWS-006 | AdministratorAccess policy attached | critical | T1098.003 |
| DL-AWS-007 | Access key created | medium | T1098.001 |
| DL-AWS-008 | Console password set for IAM user | medium | T1098 |
| DL-AWS-009 | Security group opened to 0.0.0.0/0 | high | T1562.007 |
| DL-AWS-010 | S3 bucket made public | high | T1530 |
| DL-AWS-011 | Burst of AccessDenied errors (5 in 10 min) | medium | T1580 |
| DL-WIN-001 | RDP / logon brute force (10 in 5 min) | high | T1110.001 |
| DL-WIN-002 | RDP logon from a public IP | high | T1021.001 |
| DL-WIN-003 | Encoded PowerShell | high | T1059.001, T1027 |
| DL-WIN-004 | Mimikatz command line | critical | T1003.001 |
| DL-WIN-005 | Local user created | medium | T1136.001 |
| DL-WIN-006 | User added to Administrators | high | T1098 |
| DL-WIN-007 | Service installed from user-writable folder | high | T1543.003 |
| DL-WIN-008 | Security log cleared | critical | T1070.001 |

### Writing a rule

Rules live in [`detlab/rules/`](detlab/rules). Example:

```yaml
title: SSH brute force
id: DL-LNX-001
level: high
tags: [attack.credential_access, attack.t1110.001]
logsource: {product: linux}
detection:
  selection:
    action: ssh_failed
  condition: selection
threshold: {count: 10, timeframe: 5m, group_by: [src_ip, host]}
response:
  - Block the IP (fail2ban or firewall)
```

## Use your own logs

Put files in a folder (for example `my_logs/`) and run `python -m detlab --logs my_logs`.
The format of each file is detected automatically.

| Source | How to get it |
|---|---|
| **Windows** | Run PowerShell as Administrator: `.\scripts\export_windows_logs.ps1 -Hours 24` |
| **Linux** | Copy `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL) |
| **AWS** | `aws cloudtrail lookup-events --max-results 50 > my_logs/cloudtrail.json`, or files from your CloudTrail S3 bucket |

`my_logs/` is in `.gitignore`, so your real logs are never committed.

## How it works

```
 log files ──► parsers.py ──► normalized events ──► engine.py ◄── rules/*.yml
                                                       │
                                                       ▼
                                                    alerts ──► report.py ──► report.html
                                                                        └──► alerts.json
```

| File | Purpose |
|---|---|
| `detlab/parsers.py` | Reads each log format and normalizes events |
| `detlab/rules.py` | Loads YAML rules; field matching and a safe condition compiler |
| `detlab/engine.py` | Runs rules, groups threshold rules into time windows, builds alerts |
| `detlab/report.py` | Builds the HTML dashboard |
| `detlab/mitre.py` | ATT&CK tactics and technique names |
| `scripts/generate_sample_logs.py` | Builds the sample attack logs |
| `docs/incident-report.md` | SOC-style write-up of the sample attack |

## Run the tests

```bash
pip install -e ".[dev]"
pytest
```

## Limitations

- It processes log files in batches; it does not stream in real time.
- Rules use a practical subset of Sigma, not the full specification.
- The sample attack is simulated. All IPs are documentation addresses (RFC 5737) and
  all names are made up.

## License

MIT
