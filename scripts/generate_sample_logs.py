"""Generate the sample attack logs in sample_logs/.

Scenario "Operation Night Shift" (all times UTC, 15 Dec 2026). One attacker
(203.0.113.50) moves from a Linux web server, into AWS, and on to a Windows
workstation. Normal activity is mixed in, so detections must tell them apart.

  02:10  SSH brute force against web01, then logs in as 'deploy'
  02:14  sudo to a root shell, creates backdoor user 'sysupdate', adds it to sudo
  02:25  Uses AWS keys found on web01 (deploy-bot): AccessDenied burst while probing
  02:28  Creates IAM user 'support-admin' with AdministratorAccess, keys and a password
  02:33  Stops CloudTrail, deletes GuardDuty, opens RDP to the internet, makes a bucket public
  03:00  RDP brute force on WS01, logs in, runs encoded PowerShell and Mimikatz,
         creates admin user, installs a service, clears the Security log
  09:00  (unrelated) an admin signs in as AWS root without MFA: a policy violation

All IP addresses are from documentation ranges (RFC 5737) and all names are made up.
"""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "sample_logs"
ATTACKER = "203.0.113.50"
ACCOUNT = "123456789012"


def T(h, m, s=0):
    return datetime(2026, 12, 15, h, m, tzinfo=timezone.utc) + timedelta(seconds=s)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------- Linux

def linux():
    lines = []

    def log(dt, proc, msg, pid=None):
        tag = f"{proc}[{pid}]" if pid else proc
        lines.append(f"{dt.strftime('%b %d %H:%M:%S')} web01 {tag}: {msg}")

    # normal activity
    log(T(1, 2, 11), "sshd", "Accepted publickey for alice from 10.0.0.5 port 50122 ssh2", 811)
    log(T(1, 30, 4), "sshd", "Failed password for bob from 10.0.0.8 port 50211 ssh2", 870)
    log(T(1, 30, 19), "sshd", "Accepted password for bob from 10.0.0.8 port 50211 ssh2", 870)
    log(T(1, 45, 0), "sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")
    log(T(1, 50, 0), "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", 902)

    # attack: brute force
    users = ["admin", "root", "test", "ubuntu", "oracle", "deploy"]
    for i in range(18):
        u = users[i % len(users)]
        invalid = "invalid user " if u in ("admin", "test", "oracle") else ""
        log(T(2, 10) + timedelta(seconds=7 * i), "sshd",
            f"Failed password for {invalid}{u} from {ATTACKER} port {51000 + i} ssh2", 1200 + i)
    log(T(2, 12, 30), "sshd", f"Accepted password for deploy from {ATTACKER} port 51990 ssh2", 1250)
    log(T(2, 14, 2), "sudo", "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/bash")
    log(T(2, 15, 40), "useradd",
        "new user: name=sysupdate, UID=1002, GID=1002, home=/home/sysupdate, shell=/bin/bash, from=/dev/pts/1", 1310)
    log(T(2, 15, 41), "usermod", "add 'sysupdate' to group 'sudo'", 1311)
    log(T(2, 18, 5), "sshd", f"Accepted password for root from {ATTACKER} port 52044 ssh2", 1320)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- AWS

def ct(dt, name, source, user, ip, params=None, error=None, response=None, extra=None, root=False):
    ident = ({"type": "Root", "principalId": ACCOUNT, "arn": f"arn:aws:iam::{ACCOUNT}:root",
              "accountId": ACCOUNT} if root else
             {"type": "IAMUser", "principalId": "AIDA" + user.upper().replace("-", "")[:12],
              "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}", "accountId": ACCOUNT, "userName": user,
              "accessKeyId": "AKIAEXAMPLE" + user.upper().replace("-", "")[:8]})
    rec = {
        "eventVersion": "1.09", "userIdentity": ident, "eventTime": iso(dt),
        "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
        "sourceIPAddress": ip, "userAgent": "aws-cli/2.17.0 Python/3.12",
        "requestParameters": params, "responseElements": response,
        "eventID": f"evt-{dt.strftime('%H%M%S')}-{name.lower()}", "eventType": "AwsApiCall",
        "recipientAccountId": ACCOUNT,
    }
    if error:
        rec["errorCode"] = error
        rec["errorMessage"] = f"User: arn:aws:iam::{ACCOUNT}:user/{user} is not authorized to perform this action"
    if extra:
        rec.update(extra)
    return rec


def login(dt, user, ip, mfa, root=False):
    return ct(dt, "ConsoleLogin", "signin.amazonaws.com", user, ip, None,
              response={"ConsoleLogin": "Success"}, root=root,
              extra={"eventType": "AwsConsoleSignIn", "userAgent": "Mozilla/5.0",
                     "additionalEventData": {"MFAUsed": mfa, "LoginTo": "https://console.aws.amazon.com/"}})


def aws():
    r = []
    # normal activity
    r.append(login(T(1, 0), "alice", "192.0.2.10", "Yes"))
    r.append(ct(T(1, 5), "DescribeInstances", "ec2.amazonaws.com", "alice", "192.0.2.10", {}))
    r.append(ct(T(1, 40), "PutObject", "s3.amazonaws.com", "deploy-bot", "198.51.100.10",
                {"bucketName": "build-artifacts", "key": "release/app-1.4.2.zip"}))

    # attacker uses deploy-bot keys stolen from web01
    bot = "deploy-bot"
    r.append(ct(T(2, 25, 0), "GetCallerIdentity", "sts.amazonaws.com", bot, ATTACKER, {}))
    probes = [("ListUsers", "iam.amazonaws.com"), ("GetAccountAuthorizationDetails", "iam.amazonaws.com"),
              ("ListRoles", "iam.amazonaws.com"), ("ListSecrets", "secretsmanager.amazonaws.com"),
              ("DescribeDBInstances", "rds.amazonaws.com"), ("ListKeys", "kms.amazonaws.com")]
    for i, (name, src) in enumerate(probes):
        r.append(ct(T(2, 25, 20 + i * 15), name, src, bot, ATTACKER, {}, error="AccessDenied"))
    r.append(ct(T(2, 28, 0), "CreateUser", "iam.amazonaws.com", bot, ATTACKER, {"userName": "support-admin"},
                response={"user": {"userName": "support-admin", "arn": f"arn:aws:iam::{ACCOUNT}:user/support-admin"}}))
    r.append(ct(T(2, 28, 40), "AttachUserPolicy", "iam.amazonaws.com", bot, ATTACKER,
                {"userName": "support-admin", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}))
    r.append(ct(T(2, 29, 0), "CreateAccessKey", "iam.amazonaws.com", bot, ATTACKER, {"userName": "support-admin"}))
    r.append(ct(T(2, 29, 30), "CreateLoginProfile", "iam.amazonaws.com", bot, ATTACKER,
                {"userName": "support-admin", "passwordResetRequired": False}))

    # attacker switches to the new admin user
    adm = "support-admin"
    r.append(ct(T(2, 33, 0), "StopLogging", "cloudtrail.amazonaws.com", adm, ATTACKER,
                {"name": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/org-trail"}))
    r.append(ct(T(2, 34, 0), "DeleteDetector", "guardduty.amazonaws.com", adm, ATTACKER,
                {"detectorId": "12abc34d567e8fa901bc2d34e56789f0"}))
    r.append(ct(T(2, 36, 0), "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com", adm, ATTACKER,
                {"groupId": "sg-0a1b2c3d4e5f60789", "ipPermissions": {"items": [
                    {"ipProtocol": "tcp", "fromPort": 3389, "toPort": 3389,
                     "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}}))
    r.append(ct(T(2, 38, 0), "PutBucketPolicy", "s3.amazonaws.com", adm, ATTACKER,
                {"bucketName": "company-backups", "bucketPolicy": {"Version": "2012-10-17", "Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                     "Resource": "arn:aws:s3:::company-backups/*"}]}}))

    # unrelated policy violation later in the day
    r.append(login(T(9, 0), "root", "192.0.2.10", "No", root=True))
    return json.dumps({"Records": r}, indent=2) + "\n"


# --------------------------------------------------------------------------- Windows

def win(dt, eid, host, **data):
    return {"TimeCreated": dt.strftime("%Y-%m-%dT%H:%M:%S.0000000Z"), "EventID": eid,
            "Computer": host, "EventData": data}


def windows():
    host = "WS01.corp.local"
    ev = []
    # normal activity
    ev.append(win(T(2, 50), 4624, host, TargetUserName="alice", TargetDomainName="CORP",
                  LogonType="2", IpAddress="-", WorkstationName="WS01"))
    ev.append(win(T(2, 51), 4688, host, SubjectUserName="alice", NewProcessName=r"C:\Windows\System32\notepad.exe",
                  CommandLine=r'"C:\Windows\System32\notepad.exe" C:\Users\alice\notes.txt',
                  ParentProcessName=r"C:\Windows\explorer.exe"))
    ev.append(win(T(2, 52), 4624, host, TargetUserName="alice", TargetDomainName="CORP",
                  LogonType="10", IpAddress="10.0.0.5", WorkstationName="LAPTOP-ALICE"))

    # attack: RDP brute force through the port opened in AWS
    for i in range(14):
        ev.append(win(T(3, 0) + timedelta(seconds=5 * i), 4625, host, TargetUserName="Administrator",
                      TargetDomainName="WS01", LogonType="10", IpAddress=ATTACKER, Status="0xc000006d",
                      SubStatus="0xc000006a"))
    ev.append(win(T(3, 1, 30), 4624, host, TargetUserName="Administrator", TargetDomainName="WS01",
                  LogonType="10", IpAddress=ATTACKER, WorkstationName="kali"))
    ev.append(win(T(3, 3), 4688, host, SubjectUserName="Administrator",
                  NewProcessName=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                  CommandLine="powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
                  ParentProcessName=r"C:\Windows\System32\cmd.exe"))
    ev.append(win(T(3, 5), 4688, host, SubjectUserName="Administrator", NewProcessName=r"C:\Users\Public\m.exe",
                  CommandLine=r'C:\Users\Public\m.exe "privilege::debug" "sekurlsa::logonpasswords" exit',
                  ParentProcessName=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"))
    ev.append(win(T(3, 7), 4720, host, SubjectUserName="Administrator", TargetUserName="svc_update",
                  TargetDomainName="WS01"))
    ev.append(win(T(3, 7, 20), 4732, host, SubjectUserName="Administrator", TargetUserName="Administrators",
                  MemberName="svc_update", MemberSid="S-1-5-21-1111111111-2222222222-3333333333-1005"))
    ev.append(win(T(3, 9), 7045, host, ServiceName="WinUpdaterSvc", ImagePath=r"C:\Users\Public\updater.exe",
                  ServiceType="user mode service", StartType="auto start", AccountName="LocalSystem"))
    ev.append(win(T(3, 12), 1102, host, SubjectUserName="Administrator", SubjectDomainName="WS01"))
    return "\n".join(json.dumps(e) for e in ev) + "\n"


def main():
    OUT.mkdir(exist_ok=True)
    (OUT / "linux_auth.log").write_text(linux(), encoding="utf-8", newline="\n")
    (OUT / "aws_cloudtrail.json").write_text(aws(), encoding="utf-8", newline="\n")
    (OUT / "windows_security.jsonl").write_text(windows(), encoding="utf-8", newline="\n")
    print(f"wrote sample logs to {OUT}")


if __name__ == "__main__":
    main()
