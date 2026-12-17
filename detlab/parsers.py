"""Log parsers. Each parser turns raw logs into normalized event dicts.

Every event has these common fields, whatever the source:
    timestamp (datetime, UTC), source (windows|linux|aws), host, user,
    src_ip, action, outcome (success|failure), message
plus all of the source's own fields (nested ones flattened with dots,
e.g. ``requestParameters.policyArn``) so rules can match on anything.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

# --------------------------------------------------------------------------- helpers


def parse_time(value: str) -> datetime:
    s = value.strip().replace("Z", "+00:00")
    # Windows writes 7 fractional digits; Python accepts at most 6
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def flatten(obj: dict, prefix: str = "") -> dict:
    """{'a': {'b': 1}} -> {'a': '{"b": 1}', 'a.b': 1}. Lists are kept as JSON text."""
    out: dict = {}
    for key, value in obj.items():
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            out[name] = json.dumps(value)
            out.update(flatten(value, name))
        elif isinstance(value, list):
            out[name] = json.dumps(value)
        else:
            out[name] = value
    return out


# --------------------------------------------------------------------------- Windows

WINDOWS_EVENTS = {
    "4624": "An account successfully logged on",
    "4625": "An account failed to log on",
    "4688": "A new process was created",
    "4720": "A user account was created",
    "4732": "A member was added to a security-enabled local group",
    "7045": "A service was installed in the system",
    "1102": "The audit log was cleared",
}


def parse_windows(text: str) -> list[dict]:
    """Windows events exported as JSON (array or one object per line).

    Expected shape (what scripts/export_windows_logs.ps1 produces):
      {"TimeCreated": "...", "EventID": 4625, "Computer": "WS01",
       "EventData": {"TargetUserName": "...", "IpAddress": "...", ...}}
    """
    text = text.strip()
    if not text:
        return []
    records = json.loads(text) if text.startswith("[") else [
        json.loads(line) for line in text.splitlines() if line.strip()]

    events = []
    for rec in records:
        data = rec.get("EventData") or {}
        eid = str(rec.get("EventID", ""))
        ev = flatten(rec)
        ev.update(data)  # allow plain field names like CommandLine in rules
        actor_first = eid in ("4720", "4732", "1102", "4688")
        user = (data.get("SubjectUserName") if actor_first else data.get("TargetUserName")) \
            or data.get("TargetUserName") or data.get("SubjectUserName") or ""
        ip = data.get("IpAddress") or ""
        ev.update(
            timestamp=parse_time(rec["TimeCreated"]),
            source="windows",
            host=rec.get("Computer", ""),
            user=user,
            src_ip="" if ip in ("-", "::1", "127.0.0.1") else ip,
            action=eid,
            EventID=eid,
            outcome="failure" if eid == "4625" else "success",
            target_user=data.get("MemberName") if eid == "4732" else data.get("TargetUserName", ""),
            message=rec.get("Message") or WINDOWS_EVENTS.get(eid, f"Event {eid}"),
            raw=json.dumps(rec),
        )
        events.append(ev)
    return events


# --------------------------------------------------------------------------- Linux

SYSLOG_RE = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\S+|\w{3}\s+\d{1,2}\s\d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

LINUX_PATTERNS = [
    ("ssh_failed", "failure",
     re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")),
    ("ssh_success", "success",
     re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")),
    ("sudo", "success",
     re.compile(r"^\s*(?P<user>\S+) : .*?USER=(?P<target>\S+) ; COMMAND=(?P<command>.*)$")),
    ("user_added", "success",
     re.compile(r"new user: name=(?P<target>[^,\s]+)")),
    ("group_member_added", "success",
     re.compile(r"add '(?P<target>[^']+)' to (?:shadow )?group '(?P<group>[^']+)'")),
]


def parse_linux(text: str, year: int | None = None) -> list[dict]:
    """Classic syslog / auth.log lines (sshd, sudo, useradd, usermod)."""
    year = year or datetime.now(timezone.utc).year
    events = []
    for line in text.splitlines():
        m = SYSLOG_RE.match(line.strip())
        if not m:
            continue
        ts = m["ts"]
        if ts[0].isdigit():
            when = parse_time(ts)
        else:
            when = datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S") \
                .replace(tzinfo=timezone.utc)
        ev = {
            "timestamp": when, "source": "linux", "host": m["host"], "process": m["proc"],
            "user": "", "src_ip": "", "action": "other", "outcome": "success",
            "message": m["msg"].strip(), "raw": line,
        }
        for action, outcome, pattern in LINUX_PATTERNS:
            pm = pattern.search(m["msg"])
            if pm:
                g = pm.groupdict()
                ev.update(action=action, outcome=outcome, user=g.get("user") or "",
                          src_ip=g.get("ip") or "", target_user=g.get("target") or "",
                          command=(g.get("command") or "").strip(), group=g.get("group") or "",
                          method=g.get("method") or "")
                break
        events.append(ev)
    return events


# --------------------------------------------------------------------------- AWS CloudTrail


def parse_cloudtrail(text: str) -> list[dict]:
    """CloudTrail JSON: {"Records": [...]}, a plain list, or `aws cloudtrail lookup-events` output."""
    data = json.loads(text)
    if isinstance(data, dict) and "Records" in data:
        records = data["Records"]
    elif isinstance(data, dict) and "Events" in data:  # lookup-events
        records = [json.loads(e["CloudTrailEvent"]) for e in data["Events"] if "CloudTrailEvent" in e]
    else:
        records = data if isinstance(data, list) else [data]

    events = []
    for rec in records:
        ident = rec.get("userIdentity") or {}
        if ident.get("type") == "Root":
            user = "root"
        else:
            user = ident.get("userName") or (ident.get("arn") or "").rsplit("/", 1)[-1] \
                or ident.get("type", "")
        outcome = "failure" if rec.get("errorCode") else "success"
        resp = rec.get("responseElements")
        if isinstance(resp, dict) and resp.get("ConsoleLogin"):
            outcome = str(resp["ConsoleLogin"]).lower()
        ev = flatten(rec)
        ev.update(
            timestamp=parse_time(rec["eventTime"]),
            source="aws",
            host=rec.get("recipientAccountId", ""),
            user=user,
            user_type=ident.get("type", ""),
            src_ip=rec.get("sourceIPAddress", ""),
            action=rec.get("eventName", ""),
            outcome=outcome,
            message=f"{rec.get('eventSource', '')} {rec.get('eventName', '')}".strip(),
            raw=json.dumps(rec),
        )
        events.append(ev)
    return events


# --------------------------------------------------------------------------- loading

LOG_SUFFIXES = {".json", ".jsonl", ".log", ".txt", ""}


def detect_format(text: str) -> str:
    head = text.lstrip()[:5000]
    if head.startswith(("{", "[")):
        if '"eventName"' in head or '"Records"' in head or '"CloudTrailEvent"' in head:
            return "aws"
        if '"EventID"' in head:
            return "windows"
    return "linux"


def load_file(path: Path, year: int | None = None) -> list[dict]:
    text = path.read_text(encoding="utf-8-sig", errors="replace")
    kind = detect_format(text)
    if kind == "aws":
        return parse_cloudtrail(text)
    if kind == "windows":
        return parse_windows(text)
    return parse_linux(text, year)


def load_logs(paths, year: int | None = None) -> list[dict]:
    """Load every log file under the given files/folders, sorted by time."""
    events: list[dict] = []
    for p in paths:
        p = Path(p)
        files = sorted(f for f in p.rglob("*") if f.is_file()) if p.is_dir() else [p]
        for f in files:
            if f.suffix.lower() in LOG_SUFFIXES:
                events.extend(load_file(f, year))
    events.sort(key=lambda e: e["timestamp"])
    return events
