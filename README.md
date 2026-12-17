# cloud-detection-lab

![tests](https://github.com/abdiqanicusman9/cloud-detection-lab/actions/workflows/tests.yml/badge.svg)

A small SIEM I wrote to understand how detection actually works underneath tools like
Splunk and Sentinel. It reads Windows, Linux and AWS CloudTrail logs, runs 24 detection
rules written in a Sigma-style YAML format, and produces a report with a timeline, the
MITRE ATT&CK techniques involved and what to do about each alert.

**Report:** [sample attack, rendered](https://abdiqanicusman9.github.io/cloud-detection-lab/) ·
**Write-up:** [incident report](docs/incident-report.md)

![report](docs/screenshot.png)

## Why I built this

Reading about detection engineering only got me so far. I wanted to write the parser,
the rule engine and the rules myself, then throw an attack at it and see what it caught
and what it missed. It also turned out to be a good way to learn what CloudTrail and the
Windows Security log actually contain.

## The sample attack

To have something to detect, I wrote a generator (`scripts/generate_sample_logs.py`) for
one attack that crosses three systems:

```
Linux web01                AWS account                        Windows WS01
SSH brute force   ──►      keys found on web01 used           RDP brute force
sudo to root               new IAM admin user          ┌──►   Mimikatz
backdoor user              CloudTrail + GuardDuty off   │      backdoor admin and service
                           RDP opened to the internet ──┘      Security log cleared
                           S3 bucket made public
```

Normal activity is mixed in: an admin running `sudo apt update`, someone mistyping their
password once, routine S3 uploads, an RDP login from the office network. None of those
should alert, and the tests check that they don't.

Result: 24 alerts, every rule fires once on the attack side, 10 of the 14 ATT&CK tactics
covered, and no alerts on the normal activity.

## Running it

```bash
git clone https://github.com/abdiqanicusman9/cloud-detection-lab.git
cd cloud-detection-lab
pip install -e .
python -m detlab --logs sample_logs --year 2026
```

That prints the alerts and writes `report.html`. Add `--json alerts.json` to get the
alerts as JSON. My [soc-analyst](https://github.com/abdiqanicusman9/ai-soc-analyst) project
picks them up from there.

```
2026-12-15 02:10:00  HIGH     linux   SSH brute force  [T1110.001]  ... from 203.0.113.50
2026-12-15 02:28:40  CRITICAL aws     AdministratorAccess policy attached  [T1098.003]
2026-12-15 02:33:00  CRITICAL aws     CloudTrail logging stopped or deleted  [T1562.008]
2026-12-15 03:05:00  CRITICAL windows Credential dumping tool (Mimikatz) command line  [T1003.001]
...
24 alerts: 5 critical, 11 high, 8 medium
```

### On your own logs

Put them in a folder (`my_logs/` is git-ignored) and run `python -m detlab --logs my_logs`.
Each file's format is detected automatically.

- **Windows:** in an admin PowerShell, `.\scripts\export_windows_logs.ps1 -Hours 24`.
  Process creation (4688) isn't logged by default, so the PowerShell and Mimikatz rules
  need that audit policy turned on first.
- **Linux:** copy `/var/log/auth.log` (or `/var/log/secure` on RHEL).
- **AWS:** `aws cloudtrail lookup-events --max-results 50 > my_logs/cloudtrail.json`, or
  files from your CloudTrail bucket.

Only point it at systems you own or are allowed to look at.

## Rules

24 rules across three files in [`detlab/rules/`](detlab/rules). A rule looks like this:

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

Field modifiers are `contains`, `startswith`, `endswith` and `re`, conditions can be things
like `selection and not internal`, and `threshold` turns a rule into "N matches in a time
window per group", which is how the brute-force rules collapse 18 failures into one alert.

| Source | Rules |
|---|---|
| Linux | SSH brute force, root SSH login, sudo to a root shell, new user, user added to sudo/wheel |
| AWS | root console login, login without MFA, CloudTrail stopped, GuardDuty deleted, IAM user created, admin policy attached, access key created, console password set, security group open to 0.0.0.0/0, public S3 bucket, burst of AccessDenied |
| Windows | logon brute force, RDP from a public IP, encoded PowerShell, Mimikatz command line, local user created, user added to Administrators, service from a user-writable path, Security log cleared |

The full list with ATT&CK IDs is at the bottom of the report.

## How the code is laid out

```
log files ──► parsers.py ──► normalized events ──► engine.py ◄── rules/*.yml
                                                      │
                                                   alerts ──► report.py ──► report.html / alerts.json
```

- `parsers.py` turns each format into events with the same field names (`user`, `src_ip`,
  `host`, `action`, `outcome`), so one rule style works for all three sources.
- `rules.py` loads the YAML and compiles conditions. It only accepts names, `and`, `or`,
  `not` and brackets, so a rule file can't run code.
- `engine.py` matches rules and handles the threshold windows.
- `report.py` writes the HTML report, `mitre.py` holds the ATT&CK names.

Tests: `pip install -e ".[dev]"` then `pytest`.

## Limits

It works on log files after the fact, not a live stream. The rule format is a subset of
Sigma, not the whole spec. And the attack is simulated: the IPs are documentation ranges
and the names are made up.

MIT licence.
