import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from detlab.cli import main
from detlab.engine import run_rules
from detlab.parsers import parse_cloudtrail, parse_linux, parse_windows, load_logs
from detlab.rules import compile_condition, load_rules, rule_from_dict, DEFAULT_RULES

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "sample_logs"


@pytest.fixture(scope="module")
def rules():
    return load_rules(DEFAULT_RULES)


@pytest.fixture(scope="module")
def alerts(rules):
    return run_rules(rules, load_logs([SAMPLES], year=2026))


# --------------------------------------------------------------------------- parsers

def test_linux_parser():
    ev = parse_linux("Dec 15 02:10:07 web01 sshd[1201]: Failed password for invalid user admin "
                     "from 203.0.113.50 port 51001 ssh2", year=2026)[0]
    assert ev["action"] == "ssh_failed"
    assert ev["user"] == "admin"
    assert ev["src_ip"] == "203.0.113.50"
    assert ev["timestamp"] == datetime(2026, 12, 15, 2, 10, 7, tzinfo=timezone.utc)

    sudo = parse_linux("Dec 15 02:14:02 web01 sudo:   deploy : TTY=pts/1 ; PWD=/home/deploy ; "
                       "USER=root ; COMMAND=/bin/bash", year=2026)[0]
    assert (sudo["action"], sudo["user"], sudo["command"]) == ("sudo", "deploy", "/bin/bash")


def test_cloudtrail_parser_root_and_lookup_events():
    rec = {"eventTime": "2026-12-15T09:00:00Z", "eventName": "ConsoleLogin",
           "eventSource": "signin.amazonaws.com", "sourceIPAddress": "192.0.2.10",
           "userIdentity": {"type": "Root"}, "responseElements": {"ConsoleLogin": "Failure"}}
    ev = parse_cloudtrail(json.dumps({"Records": [rec]}))[0]
    assert ev["user"] == "root" and ev["outcome"] == "failure"
    # output of `aws cloudtrail lookup-events`
    ev2 = parse_cloudtrail(json.dumps({"Events": [{"CloudTrailEvent": json.dumps(rec)}]}))[0]
    assert ev2["action"] == "ConsoleLogin"


def test_windows_parser_handles_bom_free_jsonl_and_7_digit_fractions():
    line = json.dumps({"TimeCreated": "2026-12-15T03:00:00.1234567Z", "EventID": 4625,
                       "Computer": "WS01", "EventData": {"TargetUserName": "bob", "IpAddress": "198.51.100.9"}})
    ev = parse_windows(line)[0]
    assert ev["EventID"] == "4625" and ev["outcome"] == "failure" and ev["src_ip"] == "198.51.100.9"


# --------------------------------------------------------------------------- rule engine

def _rule(detection, **extra):
    doc = {"id": "T-1", "title": "test", "level": "low", "logsource": {"product": "linux"},
           "detection": detection, **extra}
    return rule_from_dict(doc)


def _ev(**fields):
    base = {"timestamp": datetime(2026, 1, 1, tzinfo=timezone.utc), "source": "linux"}
    base.update(fields)
    return base


def test_modifiers_and_filter():
    rule = _rule({"selection": {"command|endswith": ["/bin/bash", "/bin/sh"]},
                  "filter": {"user": "alice"}, "condition": "selection and not filter"})
    assert rule.matches(_ev(command="/BIN/BASH", user="mallory"))       # case-insensitive
    assert not rule.matches(_ev(command="/bin/bash", user="alice"))     # filtered
    assert not rule.matches(_ev(command="/usr/bin/apt update", user="mallory"))
    assert not rule.matches({**_ev(command="/bin/bash"), "source": "aws"})  # wrong log source


def test_condition_rejects_code():
    with pytest.raises(ValueError):
        compile_condition("__import__('os')", {"selection"})
    with pytest.raises(ValueError):
        compile_condition("selection and missing", {"selection"})


def test_threshold_needs_enough_events_in_window():
    rule = _rule({"selection": {"action": "ssh_failed"}},
                 threshold={"count": 3, "timeframe": "1m", "group_by": ["src_ip"]})
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    slow = [_ev(action="ssh_failed", src_ip="1.2.3.4", timestamp=t0 + timedelta(minutes=i)) for i in range(3)]
    fast = [_ev(action="ssh_failed", src_ip="5.6.7.8", timestamp=t0 + timedelta(seconds=i)) for i in range(4)]
    alerts = run_rules([rule], slow + fast)
    assert len(alerts) == 1
    assert alerts[0].src_ip == "5.6.7.8" and alerts[0].count == 4


# --------------------------------------------------------------------------- the sample attack

def test_rules_load_and_are_mapped_to_attack(rules):
    assert len(rules) == 24
    for r in rules:
        assert r.techniques, f"{r.id} has no ATT&CK technique"
        assert r.tactics, f"{r.id} has no ATT&CK tactic"
        assert r.response, f"{r.id} has no response steps"


def test_every_rule_fires_on_the_sample_attack(rules, alerts):
    assert {a.rule_id for a in alerts} == {r.id for r in rules}


def test_normal_activity_does_not_alert(alerts):
    for a in alerts:
        text = json.dumps(a.to_dict())
        assert "alice" not in text, a.title
        assert "10.0.0.8" not in text, a.title  # bob's single typo
        assert "build-artifacts" not in text, a.title


def test_brute_force_is_one_alert_not_eighteen(alerts):
    ssh = [a for a in alerts if a.rule_id == "DL-LNX-001"]
    assert len(ssh) == 1 and ssh[0].count == 18


def test_cli_writes_dashboard_and_json(tmp_path):
    out, js = tmp_path / "r.html", tmp_path / "a.json"
    assert main(["--logs", str(SAMPLES), "--year", "2026", "--out", str(out), "--json", str(js), "--no-color"]) == 0
    page = out.read_text(encoding="utf-8")
    assert "Credential dumping tool" in page and "T1562.008" in page
    assert len(json.loads(js.read_text(encoding="utf-8"))) == 24
