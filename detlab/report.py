"""Builds a single self-contained HTML report (no JavaScript, no internet needed).

Styled like a printed case log: paper background, ink text, one muted colour per
severity, monospace for anything that came out of a log.
"""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone

from .mitre import TACTICS, TACTIC_NAMES, technique_name, technique_url
from .rules import LEVELS

LEVEL_COLORS = {"critical": "#a4161a", "high": "#b5651d", "medium": "#7d6e1c",
                "low": "#3d6b7a", "informational": "#77736a"}
SOURCE_NAMES = {"windows": "Windows", "linux": "Linux", "aws": "AWS"}

CSS = """
:root{--paper:#f4f1ea;--ink:#23211d;--faint:#77736a;--rule:#d9d3c5;--mono:ui-monospace,"Cascadia Mono",Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.6 Charter,"Bitstream Charter","Sitka Text",Cambria,Georgia,serif}
main{max-width:1040px;margin:0 auto;padding:48px 28px 80px}
.kicker{font:12px var(--mono);letter-spacing:.12em;text-transform:uppercase;color:var(--faint)}
h1{font-size:40px;font-weight:600;margin:6px 0 4px;letter-spacing:-.01em}
.lede{color:var(--faint);margin:0 0 26px;max-width:680px}
h2{font:11px var(--mono);letter-spacing:.14em;text-transform:uppercase;color:var(--faint);font-weight:400;
   margin:44px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--ink)}
.tally{font:13px var(--mono);border-top:2px solid var(--ink);border-bottom:1px solid var(--rule);padding:10px 0;
       display:flex;flex-wrap:wrap;gap:6px 28px}
.tally b{font-weight:700}
.lv{font:11px var(--mono);text-transform:uppercase;letter-spacing:.06em;font-weight:700}
.chain{display:grid;grid-template-columns:repeat(7,1fr);border-top:1px solid var(--rule);border-left:1px solid var(--rule)}
.tac{border-right:1px solid var(--rule);border-bottom:1px solid var(--rule);padding:10px;min-height:96px;color:#aaa497}
.tac .n{font:11px var(--mono);text-transform:uppercase;letter-spacing:.04em}
.tac .c{font-size:26px;font-weight:700;line-height:1.3}
.tac .t{font:10px var(--mono);word-break:break-word}
.tac.hit{color:var(--ink);background:#fbf6f2}
.tac.hit .c{color:#a4161a}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:40px}
.bar{display:grid;grid-template-columns:90px 1fr 30px;align-items:center;gap:12px;margin:6px 0;font:13px var(--mono)}
.bar .track{height:10px;border-bottom:1px solid var(--rule)}
.bar .fill{height:10px}
.bar .v{text-align:right;font-weight:700}
table{border-collapse:collapse;width:100%}
.tl td{padding:6px 12px 6px 0;vertical-align:top;font-size:14px}
.tl tr+tr td{border-top:1px dotted var(--rule)}
.tl td.t{font:12px var(--mono);color:var(--faint);white-space:nowrap;width:70px;padding-top:8px}
.tl td.l{width:78px;padding-top:7px}
.tl td.s{font:11px var(--mono);text-transform:uppercase;color:var(--faint);width:70px;padding-top:8px}
.tl .m{font:12px var(--mono);color:var(--faint);word-break:break-all}
details{border-bottom:1px solid var(--rule);padding:10px 0}
summary{cursor:pointer;font-size:16px}
summary .lv{margin-right:10px}summary .muted{font:12px var(--mono)}
.muted{color:var(--faint)}
.body{padding:6px 0 6px 0;max-width:860px}
.raw th{font:11px var(--mono);text-transform:uppercase;color:var(--faint);border-bottom:1px solid var(--ink);text-align:left;padding:4px 8px 4px 0}
.raw td{border-bottom:1px solid var(--rule);font-size:13px;padding:5px 8px 5px 0;vertical-align:top}
code,.mono{font:12px var(--mono);word-break:break-all}
ul{margin:4px 0;padding-left:18px}
a{color:inherit;text-decoration-color:var(--faint);text-underline-offset:2px}
.ok{color:#3d6b4a;font-weight:700}
footer{margin-top:40px;font:12px var(--mono);color:var(--faint)}
@media(max-width:800px){.chain{grid-template-columns:repeat(2,1fr)}.cols{grid-template-columns:1fr;gap:0}h1{font-size:30px}}
"""


def _e(value) -> str:
    return html.escape(str(value))


def _pill(level: str) -> str:
    return f'<span class="lv" style="color:{LEVEL_COLORS[level]}">{_e(level)}</span>'


def _bars(counts: Counter, keys, colors=None, labels=None) -> str:
    top = max(counts.values(), default=0) or 1
    out = []
    for k in keys:
        n = counts.get(k, 0)
        color = (colors or {}).get(k, "#23211d")
        out.append(
            f'<div class="bar"><div>{_e((labels or {}).get(k, k))}</div>'
            f'<div class="track"><div class="fill" style="width:{n / top * 100:.0f}%;background:{color}"></div></div>'
            f'<div class="v">{n}</div></div>')
    return "".join(out)


def render_html(alerts, events, rules, title="Detection Report") -> str:
    by_level = Counter(a.level for a in alerts)
    by_source = Counter(a.source for a in alerts)
    sources = sorted({e["source"] for e in events})
    fired = {a.rule_id for a in alerts}
    start = min((e["timestamp"] for e in events), default=None)
    end = max((e["timestamp"] for e in events), default=None)
    window = f"{start:%d %b %Y %H:%M} to {end:%d %b %H:%M} UTC" if start else "no events"
    now = datetime.now(timezone.utc).strftime("%d %b %Y %H:%M UTC")
    tactics_hit = sum(1 for key, _, _ in TACTICS if any(key in a.tactics for a in alerts))

    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>"]
    parts.append(f"<div class='kicker'>Detection lab · {window}</div><h1>{_e(title)}</h1>"
                 f"<p class='lede'>{len(events)} log events from "
                 f"{_e(', '.join(SOURCE_NAMES.get(s, s) for s in sources) or 'no sources')}, checked against "
                 f"{len(rules)} detection rules. Each alert lists the ATT&amp;CK technique behind it and what to do next.</p>")

    tally = [f"<span><b>{len(alerts)}</b> alerts</span>",
             f"<span><b>{by_level.get('critical', 0)}</b> critical</span>",
             f"<span><b>{by_level.get('high', 0)}</b> high</span>",
             f"<span><b>{len(fired)}/{len(rules)}</b> rules fired</span>",
             f"<span><b>{tactics_hit}/14</b> ATT&amp;CK tactics</span>"]
    parts.append("<div class='tally'>" + "".join(tally) + "</div>")

    # MITRE ATT&CK chain
    parts.append("<h2>ATT&amp;CK tactics seen</h2><div class='chain'>")
    for key, name, tid in TACTICS:
        hits = [a for a in alerts if key in a.tactics]
        techs = sorted({t for a in hits for t in a.techniques})
        cls = "tac hit" if hits else "tac"
        parts.append(f"<div class='{cls}' title='{tid}'><div class='n'>{_e(name)}</div>"
                     f"<div class='c'>{len(hits) or '·'}</div><div class='t'>{_e(' '.join(techs))}</div></div>")
    parts.append("</div>")

    # counts
    parts.append("<div class='cols'><div><h2>By severity</h2>"
                 + _bars(by_level, list(reversed(LEVELS[1:])), LEVEL_COLORS)
                 + "</div><div><h2>By log source</h2>"
                 + _bars(by_source, ["linux", "aws", "windows"], None, SOURCE_NAMES)
                 + "</div></div>")

    # timeline
    parts.append("<h2>Timeline</h2><table class='tl'>")
    for a in alerts:
        meta = " · ".join(x for x in [
            f"user {a.user}" if a.user else "", f"from {a.src_ip}" if a.src_ip else "",
            f"on {a.host}" if a.host else "", a.detail] if x)
        parts.append(f"<tr><td class='t'>{a.first_seen:%H:%M:%S}</td><td class='l'>{_pill(a.level)}</td>"
                     f"<td class='s'>{SOURCE_NAMES.get(a.source, a.source)}</td>"
                     f"<td>{_e(a.title)}<div class='m'>{_e(meta)}</div></td></tr>")
    parts.append("</table>")
    if not alerts:
        parts.append("<p class='ok'>No alerts. Nothing matched the detection rules.</p>")

    # alert details
    parts.append("<h2>Alert details</h2>")
    for a in sorted(alerts, key=lambda x: (-x.severity_rank, x.first_seen)):
        techs = "".join(
            f"<li><a href='{technique_url(t)}' target='_blank' rel='noopener'>{_e(t)}</a> "
            f"{_e(technique_name(t))}</li>" for t in a.techniques)
        tactics = ", ".join(TACTIC_NAMES.get(t, t) for t in a.tactics)
        rows = "".join(
            f"<tr><td class='mono'>{_e(ev['time'][11:])}</td><td>{_e(ev['host'])}</td><td>{_e(ev['user'])}</td>"
            f"<td class='mono'>{_e(ev['src_ip'])}</td><td>{_e(ev['action'])}</td>"
            f"<td><code>{_e(ev['detail'])}</code></td></tr>" for ev in a.evidence)
        more = f"<p class='muted'>Showing {len(a.evidence)} of {a.count} events.</p>" if a.count > len(a.evidence) else ""
        response = "".join(f"<li>{_e(r)}</li>" for r in a.response)
        fps = ", ".join(_e(f) for f in a.falsepositives) or "none listed"
        parts.append(
            f"<details><summary>{_pill(a.level)}{_e(a.title)} "
            f"<span class='muted'>{a.first_seen:%H:%M:%S} · {_e(a.rule_id)}</span></summary><div class='body'>"
            f"<p>{_e(a.description)}</p>"
            f"<p><b>Tactic:</b> {_e(tactics)}</p><b>Techniques:</b><ul>{techs}</ul>"
            f"<table class='raw'><tr><th>Time</th><th>Host</th><th>User</th><th>Source IP</th><th>Action</th>"
            f"<th>Detail</th></tr>{rows}</table>{more}"
            f"<p><b>What to do:</b></p><ul>{response}</ul>"
            f"<p class='muted'>Could be harmless if: {fps}</p></div></details>")

    # rule coverage
    parts.append("<h2>Rules</h2><table class='raw'><tr><th>ID</th><th>Rule</th>"
                 "<th>Source</th><th>Level</th><th>ATT&amp;CK</th><th>Fired</th></tr>")
    for r in rules:
        status = f"<span class='ok'>{sum(1 for a in alerts if a.rule_id == r.id)}</span>" \
            if r.id in fired else "<span class='muted'>·</span>"
        parts.append(f"<tr><td class='mono'>{_e(r.id)}</td><td>{_e(r.title)}</td>"
                     f"<td>{SOURCE_NAMES.get(r.product, r.product)}</td><td>{_pill(r.level)}</td>"
                     f"<td class='mono'>{_e(', '.join(r.techniques))}</td><td>{status}</td></tr>")
    parts.append("</table>")
    parts.append(f"<footer>detlab 1.0 · built {now} · rules are Sigma-style YAML mapped to MITRE ATT&amp;CK</footer>"
                 "</main></body></html>")
    return "".join(parts)
