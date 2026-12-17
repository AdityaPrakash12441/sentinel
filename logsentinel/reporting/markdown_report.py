"""Human-readable, version-control-friendly Markdown report renderer."""

from __future__ import annotations

import json
from typing import Any

from logsentinel import APP_NAME, __version__
from logsentinel.reporting.base import KNOWN_LIMITATIONS, ReportContext


def _escape_code_fence(text: str) -> str:
    """Neutralize triple backticks so attacker payloads cannot break fenced blocks."""
    return text.replace("```", "`\u200b``")


def _escape_table_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def render(ctx: ReportContext) -> str:
    """Render a Markdown security report from a ReportContext."""
    lines: list[str] = [
        "# LogSentinel Security Report",
        "",
        f"- **Tool:** {APP_NAME} v{__version__}",
        f"- **Generated At:** `{ctx.generated_at.isoformat()}`",
    ]

    if ctx.run is not None:
        lines.extend(
            [
                f"- **Run ID:** `{ctx.run['id']}`",
                f"- **Source Type:** `{ctx.run['source']}`",
                f"- **Source Path:** `{ctx.run['path']}`",
                f"- **Lines (Total / Parsed / Skipped):** "
                f"{ctx.run['lines_total']} / {ctx.run['lines_parsed']} / "
                f"{ctx.run['lines_skipped']}",
                f"- **Alerts Created:** {ctx.run['alerts_created']}",
            ]
        )

    total_alerts = int(ctx.stats.get("total_alerts", len(ctx.alerts)))
    by_severity: dict[str, int] = ctx.stats.get("by_severity", {})
    by_technique: dict[str, int] = ctx.stats.get("by_technique", {})
    top_ips: list[dict[str, Any]] = ctx.stats.get("top_source_ips", [])

    lines.extend(
        [
            "",
            "## Executive Summary",
            "",
            f"- **Total Alerts:** {total_alerts}",
            "- **By Severity:** "
            f"critical={by_severity.get('critical', 0)}, "
            f"high={by_severity.get('high', 0)}, "
            f"medium={by_severity.get('medium', 0)}, "
            f"low={by_severity.get('low', 0)}",
        ]
    )

    if by_technique:
        tech_summary = ", ".join(f"{tech}={cnt}" for tech, cnt in by_technique.items())
        lines.append(f"- **By Technique:** {tech_summary}")
    else:
        lines.append("- **By Technique:** none")

    if top_ips:
        top_ip_str = ", ".join(f"`{row['source_ip']}` ({row['count']})" for row in top_ips)
        lines.append(f"- **Top Source IPs:** {top_ip_str}")

    lines.extend(["", "## MITRE ATT&CK Coverage", ""])
    if ctx.mitre:
        lines.extend(
            [
                "| Technique | Tactic | Rule | Alerts |",
                "| --- | --- | --- | ---: |",
            ]
        )
        for row in ctx.mitre:
            lines.append(
                f"| {_escape_table_cell(row['technique_id'])} "
                f"| {_escape_table_cell(row['tactic'])} "
                f"| `{_escape_table_cell(row['rule_id'])}` "
                f"| {int(row['alert_count'])} |"
            )
    else:
        lines.append("No alerts detected — no MITRE ATT&CK techniques triggered.")

    lines.extend(["", "## Alerts", ""])
    if not ctx.alerts:
        lines.append("No alerts detected.")
    else:
        for idx, alert in enumerate(ctx.alerts, start=1):
            label = f"#{alert.id}" if alert.id is not None else f"#{idx}"
            lines.extend(
                [
                    f"### Alert {label} — {alert.technique_id} ({alert.severity.value.upper()})",
                    "",
                    f"- **Rule ID:** `{alert.rule_id}`",
                    f"- **Technique / Tactic:** `{alert.technique_id}` / {alert.tactic}",
                    f"- **Severity:** `{alert.severity.value}`",
                    f"- **Source IP:** `{alert.source_ip}`",
                    f"- **Timestamp (UTC):** `{alert.timestamp.isoformat()}`",
                    f"- **Event Count:** {alert.count}",
                ]
            )
            if alert.owasp_ref:
                lines.append(f"- **OWASP Reference:** `{alert.owasp_ref}`")

            lines.append("- **Evidence:**")
            for key, val in alert.evidence.items():
                formatted_val = (
                    json.dumps(val, ensure_ascii=False)
                    if isinstance(val, (list, dict))
                    else str(val)
                )
                lines.append(f"  - `{key}`: `{_escape_code_fence(formatted_val)}`")

            if alert.raw_evidence:
                lines.extend(["", "**Raw Evidence:**", "", "```text"])
                for raw_line in alert.raw_evidence:
                    lines.append(_escape_code_fence(raw_line))
                lines.append("```")

            lines.append("")

    lines.extend(["## Known Limitations", ""])
    for item in KNOWN_LIMITATIONS:
        lines.append(f"- {item}")

    return "\n".join(lines).rstrip() + "\n"
