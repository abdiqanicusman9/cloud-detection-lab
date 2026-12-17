"""Runs rules over events and produces alerts."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime

from .rules import LEVELS, Rule

DETAIL_FIELDS = [
    "CommandLine", "ImagePath", "command", "target_user",
    "requestParameters.policyArn", "requestParameters.bucketName",
    "requestParameters.groupId", "requestParameters.userName",
    "requestParameters.name", "requestParameters.detectorId", "errorCode",
]


def event_detail(ev: dict) -> str:
    for name in DETAIL_FIELDS:
        value = ev.get(name)
        if value not in (None, "", "-"):
            return str(value)
    return ev.get("message", "")


def event_summary(ev: dict) -> dict:
    return {
        "time": ev["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
        "host": ev.get("host", ""),
        "user": ev.get("user", ""),
        "src_ip": ev.get("src_ip", ""),
        "action": ev.get("action", ""),
        "detail": event_detail(ev)[:200],
    }


@dataclass
class Alert:
    rule_id: str
    title: str
    level: str
    source: str
    description: str
    techniques: list
    tactics: list
    first_seen: datetime
    last_seen: datetime
    count: int
    user: str
    src_ip: str
    host: str
    detail: str
    evidence: list = field(default_factory=list)
    response: list = field(default_factory=list)
    falsepositives: list = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return LEVELS.index(self.level)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d


def _make_alert(rule: Rule, events: list[dict]) -> Alert:
    first = events[0]
    users = sorted({e.get("user") for e in events if e.get("user")})
    return Alert(
        rule_id=rule.id, title=rule.title, level=rule.level, source=rule.product,
        description=rule.description, techniques=rule.techniques, tactics=rule.tactics,
        first_seen=first["timestamp"], last_seen=events[-1]["timestamp"], count=len(events),
        user=", ".join(users[:5]) + (" ..." if len(users) > 5 else ""),
        src_ip=first.get("src_ip", ""), host=first.get("host", ""),
        detail=event_detail(first) if len(events) == 1 else
        f"{len(events)} matching events in {int((events[-1]['timestamp'] - first['timestamp']).total_seconds())}s",
        evidence=[event_summary(e) for e in events[:8]],
        response=list(rule.response), falsepositives=list(rule.falsepositives),
    )


def _threshold_alerts(rule: Rule, hits: list[dict]) -> list[Alert]:
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for ev in hits:
        groups[tuple(str(ev.get(f, "")) for f in rule.threshold_group_by)].append(ev)

    alerts = []
    for evs in groups.values():
        i = 0
        while i < len(evs):
            j = i
            while j < len(evs) and evs[j]["timestamp"] - evs[i]["timestamp"] <= rule.threshold_window:
                j += 1
            if j - i >= rule.threshold_count:
                alerts.append(_make_alert(rule, evs[i:j]))
                i = j  # don't re-alert on the same burst
            else:
                i += 1
    return alerts


def run_rules(rules: list[Rule], events: list[dict]) -> list[Alert]:
    events = sorted(events, key=lambda e: e["timestamp"])
    alerts: list[Alert] = []
    for rule in rules:
        hits = [e for e in events if rule.matches(e)]
        if not hits:
            continue
        if rule.threshold:
            alerts.extend(_threshold_alerts(rule, hits))
        else:
            alerts.extend(_make_alert(rule, [e]) for e in hits)
    alerts.sort(key=lambda a: (a.first_seen, -a.severity_rank))
    return alerts
