"""Machine-readable JSON report renderer."""

from __future__ import annotations

import json
from typing import Any

from logsentinel import APP_NAME, __version__
from logsentinel.models import Alert
from logsentinel.reporting.base import KNOWN_LIMITATIONS, ReportContext


def _serialize_alert(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.id,
        "rule_id": alert.rule_id,
        "technique_id": alert.technique_id,
        "tactic": alert.tactic,
        "owasp_ref": alert.owasp_ref,
        "severity": alert.severity.value,
        "source_ip": alert.source_ip,
        "timestamp": alert.timestamp.isoformat(),
        "count": alert.count,
        "status": alert.status.value,
        "run_id": alert.run_id,
        "evidence": alert.evidence,
        "raw_evidence": alert.raw_evidence,
    }


def render(ctx: ReportContext) -> str:
    """Render a deterministic, pretty-printed JSON security report."""
    payload: dict[str, Any] = {
        "report_meta": {
            "tool": APP_NAME,
            "version": __version__,
            "generated_at": ctx.generated_at.isoformat(),
            "run": ctx.run,
        },
        "summary": {
            "total_alerts": ctx.stats.get("total_alerts", len(ctx.alerts)),
            "by_severity": ctx.stats.get("by_severity", {}),
            "by_technique": ctx.stats.get("by_technique", {}),
            "top_source_ips": ctx.stats.get("top_source_ips", []),
        },
        "mitre_coverage": ctx.mitre,
        "alerts": [_serialize_alert(alert) for alert in ctx.alerts],
        "known_limitations": list(KNOWN_LIMITATIONS),
    }
    return json.dumps(payload, indent=2, default=str) + "\n"
