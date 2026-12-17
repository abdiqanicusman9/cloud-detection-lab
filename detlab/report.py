"""Builds a single self-contained HTML dashboard (no JavaScript, no internet needed)."""

from __future__ import annotations

import html
from collections import Counter
from datetime import datetime, timezone

from .mitre import TACTICS, TACTIC_NAMES, technique_name, technique_url
from .rules import LEVELS

LEVEL_COLORS = {"critical": "#ff4d6d", "high": "#ff8c42", "medium": "#f4c430",
                "low": "#4cc9f0", "informational": "#8d99ae"}
SOURCE_NAMES = {"windows": "Windows", "linux": "Linux", "aws": "AWS"}

CSS = """
*{box-sizing:border-box}
body{margin:0;background:#0b1220;color:#dbe4f3;font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1200px;margin:0 auto;padding:28px 20px 60px}
h1{margin:0;font-size:26px;color:#fff}
h2{font-size:16px;color:#fff;margin:34px 0 12px;letter-spacing:.3px}
.sub{color:#8a9bb8;margin-top:4px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:22px}
.kpi{background:#121b2e;border:1px solid #1f2b45;border-radius:10px;padding:14px 16px}
.kpi b{display:block;font-size:28px;color:#fff;line-height:1.2}
.kpi span{color:#8a9bb8;font-size:12px;text-transform:uppercase;letter-spacing:.6px}
.chain{display:grid;grid-template-columns:repeat(7,1fr);gap:8px}
.tac{border:1px solid #1f2b45;border-radius:8px;padding:10px;background:#0f1729;min-height:92px;opacity:.45}
.tac.hit{opacity:1;background:#2a1420;border-color:#ff4d6d}
.tac .n{font-size:12px;font-weight:600;color:#fff}
.tac .c{font-size:20px;font-weight:700;color:#ff4d6d}
.tac .t{font-size:11px;color:#c8a3b0;word-break:break-word}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.card{background:#121b2e;border:1px solid #1f2b45;border-radius:10px;padding:16px}
.bar{display:flex;align-items:center;gap:10px;margin:8px 0}
.bar .l{width:90px;color:#c4d0e4;text-transform:capitalize}
.bar .track{flex:1;background:#0b1220;border-radius:4px;height:18px;overflow:hidden}
.bar .fill{height:100%;border-radius:4px}
.bar .v{width:30px;text-align:right;color:#fff;font-weight:600}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;font-weight:700;
      text-transform:uppercase;color:#0b1220}
.src{display:inline-block;padding:1px 7px;border-radius:4px;font-size:11px;background:#1f2b45;color:#c4d0e4}
.timeline{border-left:2px solid #1f2b45;margin-left:8px;padding-left:18px}
.ev{position:relative;margin:0 0 12px}
.ev:before{content:"";position:absolute;left:-25px;top:6px;width:10px;height:10px;border-radius:50%;
           background:var(--c)}
.ev .time{color:#8a9bb8;font-family:Consolas,monospace;font-size:12px;margin-right:6px}
.ev .title{color:#fff;font-weight:600}
.ev .meta{color:#8a9bb8;font-size:12px;margin-top:2px;font-family:Consolas,monospace;word-break:break-all}
details{background:#121b2e;border:1px solid #1f2b45;border-left:4px solid var(--c);border-radius:8px;
        margin:8px 0;padding:10px 14px}
summary{cursor:pointer;color:#fff;font-weight:600}
summary .pill{margin-right:8px}
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:12px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #1f2b45;vertical-align:top}
th{color:#8a9bb8;font-weight:600}
td code,.mono{font-family:Consolas,monospace;word-break:break-all}
a{color:#7fb8ff}
ul{margin:6px 0 0;padding-left:20px}
.muted{color:#8a9bb8}
.ok{color:#5bd68a}
footer{margin-top:40px;color:#5d6d8a;font-size:12px}
@media(max-width:800px){.chain{grid-template-columns:repeat(2,1fr)}.grid2{grid-template-columns:1fr}}
"""


def _e(value) -> str:
    return html.escape(str(value))


def _pill(level: str) -> str:
    return f'<span class="pill" style="background:{LEVEL_COLORS[level]}">{_e(level)}</span>'


def _bars(counts: Counter, keys, colors=None, labels=None) -> str:
    top = max(counts.values(), default=0) or 1
    out = []
    for k in keys:
        n = counts.get(k, 0)
        color = (colors or {}).get(k, "#4c8dff")
        out.append(
            f'<div class="bar"><div class="l">{_e((labels or {}).get(k, k))}</div>'
            f'<div class="track"><div class="fill" style="width:{n / top * 100:.0f}%;background:{color}"></div></div>'
            f'<div class="v">{n}</div></div>')
    return "".join(out)


def render_html(alerts, events, rules, title="Cloud & Endpoint Detection Lab") -> str:
    by_level = Counter(a.level for a in alerts)
    by_source = Counter(a.source for a in alerts)
    sources = sorted({e["source"] for e in events})
    fired = {a.rule_id for a in alerts}
    start = min((e["timestamp"] for e in events), default=None)
    end = max((e["timestamp"] for e in events), default=None)
    window = f"{start:%Y-%m-%d %H:%M} to {end:%Y-%m-%d %H:%M} UTC" if start else "no events"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
             f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>"]
    parts.append(f"<h1>🛡️ {_e(title)}</h1><div class='sub'>Log window: {window} · "
                 f"report generated {now}</div>")

    # KPI cards
    hosts = {e.get('host') for e in events if e.get('host')}
    kpis = [(len(events), "events analyzed"), (len(alerts), "alerts"),
            (by_level.get("critical", 0), "critical"), (by_level.get("high", 0), "high"),
            (f"{len(fired)}/{len(rules)}", "rules fired"), (len(hosts), "hosts / accounts"),
            (len(sources), "sources: " + (" · ".join(SOURCE_NAMES.get(s, s) for s in sources) or "none"))]
    parts.append("<div class='kpis'>" + "".join(
        f"<div class='kpi'><b>{_e(v)}</b><span>{_e(k)}</span></div>" for v, k in kpis) + "</div>")

    # MITRE ATT&CK chain
    parts.append("<h2>MITRE ATT&amp;CK coverage: tactics seen in this attack</h2><div class='chain'>")
    for key, name, tid in TACTICS:
        hits = [a for a in alerts if key in a.tactics]
        techs = sorted({t for a in hits for t in a.techniques})
        cls = "tac hit" if hits else "tac"
        parts.append(f"<div class='{cls}' title='{tid}'><div class='n'>{_e(name)}</div>"
                     f"<div class='c'>{len(hits) or ''}</div><div class='t'>{_e(' '.join(techs))}</div></div>")
    parts.append("</div>")

    # charts
    parts.append("<div class='grid2'><div><h2>Alerts by severity</h2><div class='card'>"
                 + _bars(by_level, list(reversed(LEVELS[1:])), LEVEL_COLORS)
                 + "</div></div><div><h2>Alerts by log source</h2><div class='card'>"
                 + _bars(by_source, ["linux", "aws", "windows"],
                         {"linux": "#f4c430", "aws": "#ff9900", "windows": "#4c8dff"}, SOURCE_NAMES)
                 + "</div></div></div>")

    # timeline
    parts.append("<h2>Attack timeline</h2><div class='card'><div class='timeline'>")
    for a in alerts:
        meta = " · ".join(x for x in [
            f"user {a.user}" if a.user else "", f"from {a.src_ip}" if a.src_ip else "",
            f"on {a.host}" if a.host else "", a.detail] if x)
        parts.append(
            f"<div class='ev' style='--c:{LEVEL_COLORS[a.level]}'><span class='time'>{a.first_seen:%H:%M:%S}</span>"
            f"{_pill(a.level)} <span class='src'>{SOURCE_NAMES.get(a.source, a.source)}</span> "
            f"<span class='title'>{_e(a.title)}</span><div class='meta'>{_e(meta)}</div></div>")
    if not alerts:
        parts.append("<p class='ok'>No alerts. Nothing matched the detection rules.</p>")
    parts.append("</div></div>")

    # alert details
    parts.append("<h2>Alert details</h2>")
    for a in sorted(alerts, key=lambda x: (-x.severity_rank, x.first_seen)):
        techs = "".join(
            f"<li><a href='{technique_url(t)}' target='_blank' rel='noopener'>{_e(t)}</a> "
            f"{_e(technique_name(t))}</li>" for t in a.techniques)
        tactics = ", ".join(TACTIC_NAMES.get(t, t) for t in a.tactics)
        rows = "".join(
            f"<tr><td class='mono'>{_e(ev['time'])}</td><td>{_e(ev['host'])}</td><td>{_e(ev['user'])}</td>"
            f"<td class='mono'>{_e(ev['src_ip'])}</td><td>{_e(ev['action'])}</td>"
            f"<td><code>{_e(ev['detail'])}</code></td></tr>" for ev in a.evidence)
        more = f"<p class='muted'>Showing {len(a.evidence)} of {a.count} events.</p>" if a.count > len(a.evidence) else ""
        response = "".join(f"<li>{_e(r)}</li>" for r in a.response)
        fps = ", ".join(_e(f) for f in a.falsepositives) or "none listed"
        parts.append(
            f"<details style='--c:{LEVEL_COLORS[a.level]}'><summary>{_pill(a.level)}{_e(a.title)} "
            f"<span class='muted'>· {a.first_seen:%H:%M:%S} · {_e(a.rule_id)}</span></summary>"
            f"<p>{_e(a.description)}</p>"
            f"<p><b>Tactic:</b> {_e(tactics)}</p><b>Techniques:</b><ul>{techs}</ul>"
            f"<table><tr><th>Time (UTC)</th><th>Host</th><th>User</th><th>Source IP</th><th>Action</th>"
            f"<th>Detail</th></tr>{rows}</table>{more}"
            f"<p><b>Response steps:</b></p><ul>{response}</ul>"
            f"<p class='muted'><b>Possible false positives:</b> {fps}</p></details>")

    # rule coverage
    parts.append("<h2>Detection rules</h2><div class='card'><table><tr><th>ID</th><th>Rule</th>"
                 "<th>Source</th><th>Level</th><th>ATT&amp;CK</th><th>Fired</th></tr>")
    for r in rules:
        status = f"<span class='ok'>✔ {sum(1 for a in alerts if a.rule_id == r.id)}</span>" \
            if r.id in fired else "<span class='muted'>-</span>"
        parts.append(f"<tr><td class='mono'>{_e(r.id)}</td><td>{_e(r.title)}</td>"
                     f"<td>{SOURCE_NAMES.get(r.product, r.product)}</td><td>{_pill(r.level)}</td>"
                     f"<td class='mono'>{_e(', '.join(r.techniques))}</td><td>{status}</td></tr>")
    parts.append("</table></div>")
    parts.append("<footer>Generated by Cloud &amp; Endpoint Detection Lab · rules are Sigma-style YAML "
                 "mapped to MITRE ATT&amp;CK®</footer></main></body></html>")
    return "".join(parts)
