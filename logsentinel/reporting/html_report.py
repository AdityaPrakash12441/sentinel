"""Self-contained, offline-viewable HTML security report renderer."""

from __future__ import annotations

import html
import json
from typing import Any

from logsentinel import APP_NAME, __version__
from logsentinel.reporting.base import KNOWN_LIMITATIONS, ReportContext

_CSS = """
:root {
  --bg: #0b111e;
  --surface: #111a2c;
  --surface-alt: #162238;
  --border: #24324d;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --critical: #ef4444;
  --high: #f97316;
  --medium: #eab308;
  --low: #38bdf8;
  --clean: #22c55e;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 2rem 1.25rem 3rem;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
}
.container { max-width: 1120px; margin: 0 auto; }
header {
  border-bottom: 1px solid var(--border);
  padding-bottom: 1.25rem;
  margin-bottom: 1.75rem;
}
h1 { margin: 0 0 0.4rem; font-size: 1.75rem; letter-spacing: -0.02em; }
h2 {
  margin: 2rem 0 0.9rem;
  font-size: 1.15rem;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--muted);
}
.meta {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem 1.5rem;
  font-size: 0.9rem;
  color: var(--muted);
}
.mono { font-family: var(--mono); }
.run-banner {
  margin-top: 1rem;
  padding: 0.85rem 1rem;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
  gap: 0.5rem 1rem;
  font-size: 0.88rem;
}
.cards {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 0.9rem;
}
.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1rem 1.1rem;
}
.card-label { font-size: 0.78rem; text-transform: uppercase; color: var(--muted); }
.card-value { font-size: 1.75rem; font-weight: 700; margin-top: 0.25rem; }
.sev-critical { color: var(--critical); }
.sev-high { color: var(--high); }
.sev-medium { color: var(--medium); }
.sev-low { color: var(--low); }
.sev-clean { color: var(--clean); }
.badge {
  display: inline-block;
  padding: 0.15rem 0.55rem;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
  border: 1px solid currentColor;
}
table {
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  overflow: hidden;
  font-size: 0.9rem;
}
th, td {
  padding: 0.7rem 0.85rem;
  text-align: left;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}
th {
  background: var(--surface-alt);
  color: var(--muted);
  font-size: 0.78rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
tr:last-child td { border-bottom: none; }
details summary {
  cursor: pointer;
  color: var(--low);
  font-size: 0.85rem;
}
.evidence-box {
  margin-top: 0.6rem;
  padding: 0.7rem;
  background: #080d17;
  border: 1px solid var(--border);
  border-radius: 6px;
}
.evidence-kv {
  margin: 0 0 0.5rem;
  padding-left: 1.1rem;
  font-size: 0.82rem;
}
pre.raw-log {
  margin: 0.4rem 0 0;
  padding: 0.65rem;
  background: #050911;
  border: 1px solid var(--border);
  border-radius: 4px;
  overflow-x: auto;
  font-family: var(--mono);
  font-size: 0.78rem;
  white-space: pre-wrap;
  word-break: break-all;
}
.empty-state {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 1.25rem;
  color: var(--clean);
}
footer {
  margin-top: 2.5rem;
  padding-top: 1.25rem;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.85rem;
}
footer ul { padding-left: 1.2rem; }
@media (max-width: 768px) {
  .cards { grid-template-columns: 1fr; }
  table, thead, tbody, th, td, tr { display: block; }
  thead { display: none; }
  tr { border-bottom: 1px solid var(--border); padding: 0.5rem 0; }
  td { border-bottom: none; padding: 0.35rem 0.75rem; }
}
""".strip()


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _render_run_banner(run: dict[str, Any] | None) -> str:
    if run is None:
        return ""
    return (
        '<div class="run-banner">'
        f'<div><strong>Run ID:</strong> <span class="mono">{_esc(run["id"])}</span></div>'
        f'<div><strong>Source:</strong> <span class="mono">{_esc(run["source"])}</span></div>'
        f'<div><strong>Path:</strong> <span class="mono">{_esc(run["path"])}</span></div>'
        f'<div><strong>Lines (Total / Parsed / Skipped):</strong> '
        f'<span class="mono">{_esc(run["lines_total"])} / '
        f'{_esc(run["lines_parsed"])} / {_esc(run["lines_skipped"])}</span></div>'
        f'<div><strong>Alerts Created:</strong> '
        f'<span class="mono">{_esc(run["alerts_created"])}</span></div>'
        "</div>"
    )


def _render_mitre_section(ctx: ReportContext) -> str:
    if not ctx.mitre:
        return (
            '<div class="empty-state">'
            "No alerts detected — no MITRE ATT&amp;CK techniques triggered."
            "</div>"
        )
    rows_html = []
    for row in ctx.mitre:
        rows_html.append(
            "<tr>"
            f'<td class="mono">{_esc(row["technique_id"])}</td>'
            f'<td>{_esc(row["tactic"])}</td>'
            f'<td class="mono">{_esc(row["rule_id"])}</td>'
            f'<td class="mono">{_esc(row["alert_count"])}</td>'
            "</tr>"
        )
    return (
        "<table>"
        "<thead><tr><th>Technique</th><th>Tactic</th><th>Rule</th><th>Alerts</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
    )


def _render_alerts_section(ctx: ReportContext) -> str:
    if not ctx.alerts:
        return '<div class="empty-state">No alerts detected.</div>'

    rows_html: list[str] = []
    for idx, alert in enumerate(ctx.alerts, start=1):
        sev_cls = f"sev-{_esc(alert.severity.value)}"
        label = alert.id if alert.id is not None else idx

        kv_items = []
        for key, val in alert.evidence.items():
            val_text = (
                json.dumps(val, ensure_ascii=False)
                if isinstance(val, (list, dict))
                else str(val)
            )
            kv_items.append(
                f'<li><span class="mono">{_esc(key)}</span>: '
                f'<span class="mono">{_esc(val_text)}</span></li>'
            )

        raw_block = ""
        if alert.raw_evidence:
            joined_raw = "\n".join(alert.raw_evidence)
            raw_block = f'<pre class="raw-log">{_esc(joined_raw)}</pre>'

        evidence_html = (
            "<details>"
            "<summary>Inspect evidence &amp; raw log lines</summary>"
            '<div class="evidence-box">'
            f'<ul class="evidence-kv">{"".join(kv_items)}</ul>'
            f"{raw_block}"
            "</div>"
            "</details>"
        )

        rows_html.append(
            "<tr>"
            f'<td class="mono">#{_esc(label)}</td>'
            f'<td class="mono">{_esc(alert.timestamp.isoformat())}</td>'
            f'<td><span class="badge {sev_cls}">{_esc(alert.severity.value)}</span></td>'
            f'<td class="mono">{_esc(alert.technique_id)}<br>'
            f'<small>{_esc(alert.tactic)}</small></td>'
            f'<td class="mono">{_esc(alert.rule_id)}</td>'
            f'<td class="mono">{_esc(alert.source_ip)}</td>'
            f'<td class="mono">{_esc(alert.count)}</td>'
            f"<td>{evidence_html}</td>"
            "</tr>"
        )

    return (
        "<table>"
        "<thead><tr>"
        "<th>ID</th><th>Timestamp (UTC)</th><th>Severity</th>"
        "<th>Technique</th><th>Rule</th><th>Source IP</th><th>Count</th><th>Evidence</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table>"
    )


def render(ctx: ReportContext) -> str:
    """Render a complete, XSS-safe, self-contained HTML security report."""
    total_alerts = int(ctx.stats.get("total_alerts", len(ctx.alerts)))
    by_sev: dict[str, int] = ctx.stats.get("by_severity", {})
    total_cls = "sev-clean" if total_alerts == 0 else ""

    limitations_html = "".join(f"<li>{_esc(item)}</li>" for item in KNOWN_LIMITATIONS)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{_esc(APP_NAME)} Security Report</title>
  <style>{_CSS}</style>
</head>
<body>
  <main class="container">
    <header>
      <h1>{_esc(APP_NAME)} Security Report</h1>
      <div class="meta">
        <span>Version: <strong class="mono">v{_esc(__version__)}</strong></span>
        <span>Generated (UTC):
          <strong class="mono">{_esc(ctx.generated_at.isoformat())}</strong>
        </span>
      </div>
      {_render_run_banner(ctx.run)}
    </header>

    <section>
      <h2>Executive Summary</h2>
      <div class="cards">
        <div class="card">
          <div class="card-label">Total Alerts</div>
          <div class="card-value {total_cls}">{_esc(total_alerts)}</div>
        </div>
        <div class="card">
          <div class="card-label">Critical</div>
          <div class="card-value sev-critical">{_esc(by_sev.get('critical', 0))}</div>
        </div>
        <div class="card">
          <div class="card-label">High</div>
          <div class="card-value sev-high">{_esc(by_sev.get('high', 0))}</div>
        </div>
        <div class="card">
          <div class="card-label">Medium</div>
          <div class="card-value sev-medium">{_esc(by_sev.get('medium', 0))}</div>
        </div>
        <div class="card">
          <div class="card-label">Low</div>
          <div class="card-value sev-low">{_esc(by_sev.get('low', 0))}</div>
        </div>
      </div>
    </section>

    <section>
      <h2>MITRE ATT&amp;CK Coverage</h2>
      {_render_mitre_section(ctx)}
    </section>

    <section>
      <h2>Alerts</h2>
      {_render_alerts_section(ctx)}
    </section>

    <footer>
      <h2>Known Limitations</h2>
      <ul>{limitations_html}</ul>
    </footer>
  </main>
</body>
</html>
"""
