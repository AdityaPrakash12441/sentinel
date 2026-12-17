"""Shared report context and aggregation helpers for LogSentinel renderers."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from logsentinel.models import Alert, Severity
from logsentinel.storage import Database

KNOWN_LIMITATIONS: tuple[str, ...] = (
    "Offline batch analyzer only — not a real-time streaming monitor or distributed SIEM.",
    "SQL injection detection (T1190) uses regex signatures over normalized URIs; "
    "novel, encrypted, or heavily obfuscated payloads and POST request bodies are not inspected.",
    "Built-in v1 parsers cover Linux OpenSSH auth.log and nginx/Apache combined access logs; "
    "Windows Event Logs and cloud control-plane logs are out of scope.",
    "Single-node SQLite persistence is designed for local analyst triage, "
    "not high-concurrency multi-tenant ingestion.",
)


def compute_stats(alerts: list[Alert]) -> dict[str, Any]:
    """Compute summary statistics directly from a list of Alert objects."""
    by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}
    tech_counts: Counter[str] = Counter()
    ip_counts: Counter[str] = Counter()

    for alert in alerts:
        by_severity[alert.severity.value] = by_severity.get(alert.severity.value, 0) + 1
        tech_counts[alert.technique_id] += 1
        ip_counts[alert.source_ip] += 1

    by_technique = dict(
        sorted(tech_counts.items(), key=lambda item: (-item[1], item[0]))
    )
    top_source_ips = [
        {"source_ip": ip, "count": count}
        for ip, count in sorted(ip_counts.items(), key=lambda item: (-item[1], item[0]))[:10]
    ]

    return {
        "total_alerts": len(alerts),
        "by_severity": by_severity,
        "by_technique": by_technique,
        "top_source_ips": top_source_ips,
    }


def compute_mitre_coverage(alerts: list[Alert]) -> list[dict[str, Any]]:
    """Aggregate MITRE ATT&CK coverage directly from a list of Alert objects."""
    grouped: Counter[tuple[str, str, str]] = Counter()
    for alert in alerts:
        grouped[(alert.technique_id, alert.tactic, alert.rule_id)] += 1

    return [
        {
            "technique_id": technique_id,
            "tactic": tactic,
            "rule_id": rule_id,
            "alert_count": count,
        }
        for (technique_id, tactic, rule_id), count in sorted(
            grouped.items(),
            key=lambda item: (-item[1], item[0][0], item[0][2]),
        )
    ]


@dataclass(slots=True)
class ReportContext:
    """Immutable snapshot of stored findings consumed by all report renderers."""

    generated_at: datetime
    alerts: list[Alert]
    run: dict[str, Any] | None = None
    stats: dict[str, Any] = field(default_factory=dict)
    mitre: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.generated_at.tzinfo is None:
            self.generated_at = self.generated_at.replace(tzinfo=UTC)
        else:
            self.generated_at = self.generated_at.astimezone(UTC)

        if not self.stats:
            self.stats = compute_stats(self.alerts)
        if not self.mitre and self.alerts:
            self.mitre = compute_mitre_coverage(self.alerts)


def _fetch_all_alerts(db: Database, *, run_id: int | None = None) -> list[Alert]:
    """Fetch all matching alerts from SQLite in bounded pages."""
    page_size = 1000
    offset = 0
    collected: list[Alert] = []
    while True:
        batch, total = db.query_alerts(run_id=run_id, limit=page_size, offset=offset)
        collected.extend(batch)
        if not batch or len(collected) >= total:
            break
        offset += len(batch)
    return collected


def build_report_context(
    db: Database,
    *,
    run_id: int | None = None,
    generated_at: datetime | None = None,
) -> ReportContext:
    """Assemble a ReportContext from persisted SQLite data.

    When `run_id` is provided, alerts, summary stats, and MITRE coverage are
    scoped exclusively to that run so all sections remain internally consistent.
    """
    timestamp = generated_at or datetime.now(tz=UTC)
    run_summary: dict[str, Any] | None = None

    if run_id is not None:
        runs = db.list_runs(limit=10_000, offset=0)
        run_summary = next((r for r in runs if r["id"] == run_id), None)
        if run_summary is None:
            raise ValueError(f"Run id {run_id} not found in database")
        alerts = _fetch_all_alerts(db, run_id=run_id)
        stats = compute_stats(alerts)
        mitre = compute_mitre_coverage(alerts)
    else:
        alerts = _fetch_all_alerts(db, run_id=None)
        stats = db.stats()
        mitre = db.mitre_coverage()

    return ReportContext(
        generated_at=timestamp,
        run=run_summary,
        alerts=alerts,
        stats=stats,
        mitre=mitre,
    )
