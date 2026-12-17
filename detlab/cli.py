"""Command line: python -m detlab --logs sample_logs --out report.html"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from .engine import run_rules
from .parsers import load_logs
from .report import render_html
from .rules import DEFAULT_RULES, load_rules

ANSI = {"critical": "\033[1;91m", "high": "\033[91m", "medium": "\033[93m",
        "low": "\033[96m", "informational": "\033[90m"}
RESET = "\033[0m"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="detlab", description="Run detection rules over Windows, Linux and AWS logs.")
    p.add_argument("--logs", nargs="+", default=["sample_logs"], help="log files or folders (default: sample_logs)")
    p.add_argument("--rules", default=str(DEFAULT_RULES), help="rules folder or file")
    p.add_argument("--out", default="report.html", help="HTML dashboard to write (default: report.html)")
    p.add_argument("--json", dest="json_out", help="also write alerts as JSON to this file")
    p.add_argument("--year", type=int, help="year for syslog lines that have none (default: this year)")
    p.add_argument("--no-color", action="store_true")
    args = p.parse_args(argv)

    for path in args.logs:
        if not Path(path).exists():
            print(f"error: {path} not found", file=sys.stderr)
            return 2

    rules = load_rules(args.rules)
    events = load_logs(args.logs, year=args.year)
    alerts = run_rules(rules, events)

    color = not args.no_color and sys.stdout.isatty()
    if color and os.name == "nt":
        os.system("")  # turns on ANSI colors in older Windows consoles
    c = (lambda s, lvl: f"{ANSI[lvl]}{s}{RESET}") if color else (lambda s, lvl: s)

    print(f"Loaded {len(rules)} rules and {len(events)} events "
          f"({', '.join(f'{n} {s}' for s, n in sorted(Counter(e['source'] for e in events).items()))})")
    print("-" * 100)
    for a in alerts:
        who = " ".join(x for x in [a.user, f"from {a.src_ip}" if a.src_ip else ""] if x)
        print(f"{a.first_seen:%Y-%m-%d %H:%M:%S}  {c(f'{a.level.upper():<8}', a.level)} "
              f"{a.source:<7} {a.title}  [{', '.join(a.techniques)}]  {who}")
    print("-" * 100)
    levels = Counter(a.level for a in alerts)
    print(f"{len(alerts)} alerts: " + ", ".join(f"{levels[l]} {l}" for l in
                                                 ("critical", "high", "medium", "low") if levels[l]))

    Path(args.out).write_text(render_html(alerts, events, rules), encoding="utf-8")
    print(f"Dashboard written to {args.out}")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps([a.to_dict() for a in alerts], indent=2), encoding="utf-8")
        print(f"Alerts written to {args.json_out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
