"""Sigma-style detection rules.

A rule looks like this (YAML):

    title: SSH brute force
    id: DL-LNX-001
    level: high                      # informational | low | medium | high | critical
    tags: [attack.credential_access, attack.t1110.001]
    logsource: {product: linux}      # windows | linux | aws
    detection:
      selection:
        action: ssh_failed
      filter:
        src_ip|startswith: ['10.', '192.168.']
      condition: selection and not filter
    threshold: {count: 10, timeframe: 5m, group_by: [src_ip, host]}   # optional

Field modifiers: |contains |startswith |endswith |re, and |all to require every
value in a list. A list of values means "any of these". A list of maps means
"any of these maps". Matching is case-insensitive.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml

LEVELS = ["informational", "low", "medium", "high", "critical"]
_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z_][A-Za-z0-9_]*")


def _match_field(actual, expected, mods: list[str]) -> bool:
    values = expected if isinstance(expected, list) else [expected]
    if actual is None or actual == "":
        return any(v is None or v == "" for v in values)
    text = str(actual).lower()

    def one(v) -> bool:
        if v is None:
            return False
        v = str(v).lower()
        if "contains" in mods:
            return v in text
        if "startswith" in mods:
            return text.startswith(v)
        if "endswith" in mods:
            return text.endswith(v)
        if "re" in mods:
            return re.search(v, str(actual), re.IGNORECASE) is not None
        return text == v

    results = [one(v) for v in values]
    return all(results) if "all" in mods else any(results)


def match_selection(selection, event: dict) -> bool:
    if isinstance(selection, list):
        return any(match_selection(s, event) for s in selection)
    for key, expected in selection.items():
        name, *mods = key.split("|")
        if not _match_field(event.get(name), expected, mods):
            return False
    return True


def compile_condition(condition: str, names: set[str]):
    """Turn 'selection and not (filter1 or filter2)' into a safe function."""
    tokens = _TOKEN_RE.findall(condition)
    if "".join(tokens) != re.sub(r"\s+", "", condition):
        raise ValueError(f"bad characters in condition: {condition!r}")
    parts = []
    for tok in tokens:
        if tok in ("and", "or", "not", "(", ")"):
            parts.append(tok)
        elif tok in names:
            parts.append(f"r[{tok!r}]")
        else:
            raise ValueError(f"unknown name {tok!r} in condition {condition!r}")
    code = compile(" ".join(parts), "<condition>", "eval")
    return lambda results: eval(code, {"__builtins__": {}}, {"r": results})


def parse_timeframe(value) -> timedelta:
    m = re.fullmatch(r"(\d+)\s*([smhd])", str(value).strip())
    if not m:
        raise ValueError(f"bad timeframe {value!r} (use e.g. 30s, 5m, 1h)")
    n, unit = int(m[1]), m[2]
    return timedelta(**{{"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}[unit]: n})


@dataclass
class Rule:
    id: str
    title: str
    level: str
    product: str
    detection: dict
    description: str = ""
    tags: list = field(default_factory=list)
    falsepositives: list = field(default_factory=list)
    response: list = field(default_factory=list)
    threshold: dict | None = None
    source_file: str = ""

    def __post_init__(self):
        if self.level not in LEVELS:
            raise ValueError(f"{self.id}: level must be one of {LEVELS}")
        det = dict(self.detection)
        condition = det.pop("condition", None)
        if not det:
            raise ValueError(f"{self.id}: detection needs at least one selection")
        if condition is None:
            condition = " and ".join(det)
        self._selections = det
        self._condition = compile_condition(condition, set(det))
        if self.threshold:
            self.threshold_count = int(self.threshold.get("count", 1))
            self.threshold_window = parse_timeframe(self.threshold.get("timeframe", "5m"))
            self.threshold_group_by = list(self.threshold.get("group_by", []))

    @property
    def techniques(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags
                if re.match(r"attack\.t\d{4}", t, re.I)]

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags
                if t.lower().startswith("attack.") and not re.match(r"attack\.t\d{4}", t, re.I)]

    def matches(self, event: dict) -> bool:
        if event.get("source") != self.product:
            return False
        results = {name: match_selection(sel, event) for name, sel in self._selections.items()}
        return bool(self._condition(results))


def rule_from_dict(doc: dict, source_file: str = "") -> Rule:
    return Rule(
        id=str(doc["id"]),
        title=doc["title"],
        level=doc.get("level", "medium"),
        product=doc["logsource"]["product"],
        detection=doc["detection"],
        description=(doc.get("description") or "").strip(),
        tags=[str(t).lower() for t in doc.get("tags", [])],
        falsepositives=doc.get("falsepositives", []),
        response=doc.get("response", []),
        threshold=doc.get("threshold"),
        source_file=source_file,
    )


def load_rules(path) -> list[Rule]:
    """Load every rule from .yml/.yaml files (several rules per file allowed, separated by ---)."""
    path = Path(path)
    files = sorted(path.rglob("*.y*ml")) if path.is_dir() else [path]
    rules, seen = [], set()
    for f in files:
        with open(f, encoding="utf-8") as fh:
            for doc in yaml.safe_load_all(fh):
                if not doc:
                    continue
                rule = rule_from_dict(doc, f.name)
                if rule.id in seen:
                    raise ValueError(f"duplicate rule id {rule.id} in {f.name}")
                seen.add(rule.id)
                rules.append(rule)
    return rules


DEFAULT_RULES = Path(__file__).resolve().parent / "rules"
