# Incident Report: "Operation Night Shift"

| | |
|---|---|
| **Severity** | Critical |
| **Status** | Contained (simulated) |
| **Date** | 15 December 2026, 02:10 – 03:12 UTC |
| **Affected** | `web01` (Linux), AWS account `123456789012`, `WS01` (Windows) |
| **Attacker IP** | `203.0.113.50` |
| **Detected by** | Cloud & Endpoint Detection Lab: 22 alerts from 22 rules |

> This is a simulated incident built from the sample logs in this repository.
> It shows how the alerts would be triaged and reported by a SOC analyst.

## 1. Summary

An external attacker guessed the password of the `deploy` account on the Linux web
server `web01` over SSH. On that server they found AWS access keys for the
`deploy-bot` IAM user. With those keys they created a new admin user in AWS,
turned off CloudTrail and GuardDuty, made the `company-backups` S3 bucket public,
and opened RDP to the internet. They then brute-forced the local Administrator
on the Windows workstation `WS01`, dumped credentials with Mimikatz, created a
backdoor admin account and service, and cleared the Security log.

One further alert (AWS root login without MFA at 09:00) was **not** part of the
attack. It came from the office IP and is reported as a policy violation.

## 2. Timeline (UTC)

| Time | Source | What happened | Rule | ATT&CK |
|---|---|---|---|---|
| 02:10:00 | Linux | 18 failed SSH logins in 2 minutes from 203.0.113.50 | DL-LNX-001 | T1110.001 |
| 02:12:30 | Linux | Successful SSH login as `deploy` from the same IP | (context) | T1078 |
| 02:14:02 | Linux | `deploy` runs `sudo /bin/bash` (root shell) | DL-LNX-003 | T1548.003 |
| 02:15:40 | Linux | Backdoor user `sysupdate` created and added to `sudo` | DL-LNX-004, 005 | T1136.001, T1098 |
| 02:18:05 | Linux | SSH login directly as `root` | DL-LNX-002 | T1078.003 |
| 02:25:20 | AWS | `deploy-bot` keys used from attacker IP; 6 AccessDenied errors while probing | DL-AWS-011 | T1580 |
| 02:28:00 | AWS | IAM user `support-admin` created | DL-AWS-005 | T1136.003 |
| 02:28:40 | AWS | `AdministratorAccess` attached to `support-admin` | DL-AWS-006 | T1098.003 |
| 02:29:00 | AWS | Access key and console password created for `support-admin` | DL-AWS-007, 008 | T1098.001, T1098 |
| 02:33:00 | AWS | CloudTrail trail `org-trail` stopped | DL-AWS-003 | T1562.008 |
| 02:34:00 | AWS | GuardDuty detector deleted | DL-AWS-004 | T1562.001 |
| 02:36:00 | AWS | Security group opened RDP 3389 to 0.0.0.0/0 | DL-AWS-009 | T1562.007 |
| 02:38:00 | AWS | `company-backups` bucket policy set to `Principal: *` | DL-AWS-010 | T1530 |
| 03:00:00 | Windows | 14 failed RDP logons for `Administrator` | DL-WIN-001 | T1110.001 |
| 03:01:30 | Windows | RDP logon as `Administrator` from 203.0.113.50 | DL-WIN-002 | T1021.001 |
| 03:03:00 | Windows | Hidden, encoded PowerShell download cradle | DL-WIN-003 | T1059.001, T1027 |
| 03:05:00 | Windows | Mimikatz `sekurlsa::logonpasswords` | DL-WIN-004 | T1003.001 |
| 03:07:00 | Windows | User `svc_update` created and added to Administrators | DL-WIN-005, 006 | T1136.001, T1098 |
| 03:09:00 | Windows | Service `WinUpdaterSvc` installed from `C:\Users\Public\` | DL-WIN-007 | T1543.003 |
| 03:12:00 | Windows | Security event log cleared | DL-WIN-008 | T1070.001 |

## 3. Root causes

1. **Password login allowed over SSH**, with a guessable password on `deploy`.
2. **Long-lived AWS access keys stored on the server**, instead of an EC2 instance role.
3. **`deploy-bot` was over-privileged**: it could create users and attach policies.
4. **No guardrails**: nothing (for example an SCP) stopped CloudTrail or GuardDuty being disabled.
5. **No account lockout** for the local Administrator on `WS01`.

## 4. Containment and recovery

- Block `203.0.113.50` at the network edge and in all security groups.
- Revoke the security group rule for 3389; turn on S3 Block Public Access for the account.
- Restart CloudTrail logging and re-create the GuardDuty detector.
- Disable and delete `support-admin` and its keys; deactivate and rotate `deploy-bot` keys.
- Check S3 server access logs for downloads from `company-backups` while it was public.
- Isolate `WS01` and `web01`, collect disk and memory images, then rebuild both.
- Remove `sysupdate`, `svc_update` and `WinUpdaterSvc`.
- Reset every password that was used on `WS01` (Mimikatz exposed them).

## 5. Lessons learned and improvements

| Improvement | Stops |
|---|---|
| SSH keys only (`PasswordAuthentication no`, `PermitRootLogin no`), fail2ban | Initial access |
| EC2 instance roles instead of stored access keys | Credential theft from the server |
| Least privilege for `deploy-bot` (no `iam:*`) | AWS privilege escalation |
| SCP denying `cloudtrail:StopLogging`, `guardduty:Delete*` | Defense evasion |
| AWS Config rule / alert on public S3 and 0.0.0.0/0 on 22/3389 | Exposure |
| Never expose RDP; use a VPN or bastion. LAPS for local admin passwords | Windows access |
| Forward logs off-host in real time | Evidence loss when logs are cleared |

## 6. Separate finding: root login without MFA (09:00)

The AWS root user signed in from the office IP `192.0.2.10` without MFA. This
matches a known admin's location and is not linked to the attack, but it breaks
policy. **Action:** enable a hardware MFA key on root and confirm the reason for the login.
