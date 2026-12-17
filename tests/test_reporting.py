"""Phase 4d tests: JSON, Markdown, and self-contained HTML security reports."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from logsentinel.models import Alert, Severity
from logsentinel.reporting import (
    ReportContext,
    build_report_context,
    render_html,
    render_json,
    render_markdown,
)
from logsentinel.storage import Database


def _seed_mixed_db(db: Database) -> tuple[int, int]:
    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)
    run_a = db.insert_run("auth", "auth_bruteforce.log", started_at=t0)
    run_b = db.insert_run("web", "access_sqli.log", started_at=t0 + timedelta(minutes=5))

    a1 = Alert(
        rule_id="T1110-bruteforce",
        technique_id="T1110",
        tactic="Credential Access",
        severity=Severity.CRITICAL,
        source_ip="185.220.101.42",
        timestamp=t0 + timedelta(minutes=1),
        count=15,
        evidence={"failure_count": 15, "escalation": True, "usernames": ["deploy"]},
        raw_evidence=["Dec 17 02:13:49 host sshd[1]: Failed password for deploy"],
    )
    a2 = Alert(
        rule_id="T1190-sqli",
        technique_id="T1190",
        tactic="Initial Access",
        owasp_ref="A03:2021",
        severity=Severity.HIGH,
        source_ip="45.155.205.91",
        timestamp=t0 + timedelta(minutes=6),
        count=1,
        evidence={"signatures": ["union\\s+(all\\s+)?select"], "raw_uri": "/?id=-1 UNION SELECT"},
        raw_evidence=['45.155.205.91 - - "GET /?id=-1 UNION SELECT HTTP/1.1" 500 512'],
    )
    a3 = Alert(
        rule_id="T1190-sqli",
        technique_id="T1190",
        tactic="Initial Access",
        owasp_ref="A03:2021",
        severity=Severity.MEDIUM,
        source_ip="91.240.118.172",
        timestamp=t0 + timedelta(minutes=7),
        count=1,
        evidence={
            "signatures": ["(--|/\\*).*"],
            "raw_uri": "/q?x=<script>alert(1)</script>--",
        },
        raw_evidence=[
            '91.240.118.172 - - "GET /q?x=<script>alert(1)</script>-- HTTP/1.1" 403 200',
            "```malicious-fence-break",
        ],
    )

    db.insert_alert(a1, run_id=run_a)
    db.update_run(
        run_a,
        finished_at=t0 + timedelta(seconds=2),
        lines_total=21,
        lines_parsed=20,
        lines_skipped=1,
        alerts_created=1,
    )
    db.insert_alerts([a2, a3], run_id=run_b)
    db.update_run(
        run_b,
        finished_at=t0 + timedelta(minutes=5, seconds=2),
        lines_total=8,
        lines_parsed=8,
        lines_skipped=0,
        alerts_created=2,
    )
    return run_a, run_b


def test_json_report_round_trip_and_counts(tmp_path: Path) -> None:
    with Database(tmp_path / "rep.db") as db:
        _seed_mixed_db(db)
        ctx = build_report_context(db, generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC))

    raw = render_json(ctx)
    parsed = json.loads(raw)

    assert parsed["report_meta"]["tool"] == "LogSentinel"
    assert parsed["report_meta"]["run"] is None
    assert parsed["summary"]["total_alerts"] == 3
    assert parsed["summary"]["by_severity"] == {
        "low": 0,
        "medium": 1,
        "high": 1,
        "critical": 1,
    }
    assert parsed["summary"]["by_technique"] == {"T1190": 2, "T1110": 1}
    assert len(parsed["alerts"]) == 3
    assert parsed["mitre_coverage"] == [
        {
            "technique_id": "T1190",
            "tactic": "Initial Access",
            "rule_id": "T1190-sqli",
            "alert_count": 2,
        },
        {
            "technique_id": "T1110",
            "tactic": "Credential Access",
            "rule_id": "T1110-bruteforce",
            "alert_count": 1,
        },
    ]


def test_markdown_report_headers_counts_and_fence_escaping(tmp_path: Path) -> None:
    with Database(tmp_path / "rep_md.db") as db:
        _seed_mixed_db(db)
        ctx = build_report_context(db, generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC))

    md = render_markdown(ctx)
    for header in (
        "# LogSentinel Security Report",
        "## Executive Summary",
        "## MITRE ATT&CK Coverage",
        "## Alerts",
        "## Known Limitations",
    ):
        assert header in md

    assert "**Total Alerts:** 3" in md
    assert "T1190=2, T1110=1" in md
    assert "185.220.101.42" in md
    assert "45.155.205.91" in md
    assert "91.240.118.172" in md
    # Triple backticks inside raw evidence are neutralized so fenced blocks stay intact
    assert "```malicious-fence-break" not in md
    assert "`\u200b``malicious-fence-break" in md


def test_html_report_xss_guard_and_structure(tmp_path: Path) -> None:
    with Database(tmp_path / "rep_html.db") as db:
        _seed_mixed_db(db)
        ctx = build_report_context(db, generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC))

    doc = render_html(ctx)
    assert doc.startswith("<!DOCTYPE html>")
    assert "<script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "185.220.101.42" in doc
    assert "T1110" in doc
    assert "T1190" in doc
    assert "Known Limitations" in doc


def test_empty_state_all_formats(tmp_path: Path) -> None:
    with Database(tmp_path / "empty.db") as db:
        ctx = build_report_context(db, generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC))

    parsed_json = json.loads(render_json(ctx))
    assert parsed_json["summary"]["total_alerts"] == 0
    assert parsed_json["alerts"] == []
    assert parsed_json["mitre_coverage"] == []

    md = render_markdown(ctx)
    assert "No alerts detected." in md
    assert "**Total Alerts:** 0" in md

    html_doc = render_html(ctx)
    assert html_doc.startswith("<!DOCTYPE html>")
    assert "No alerts detected." in html_doc


def test_run_scoped_report_filters_to_single_run(tmp_path: Path) -> None:
    with Database(tmp_path / "scoped.db") as db:
        run_a, _run_b = _seed_mixed_db(db)
        ctx_a = build_report_context(
            db,
            run_id=run_a,
            generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC),
        )

    parsed = json.loads(render_json(ctx_a))
    assert parsed["report_meta"]["run"]["id"] == run_a
    assert parsed["summary"]["total_alerts"] == 1
    assert len(parsed["alerts"]) == 1
    assert parsed["alerts"][0]["source_ip"] == "185.220.101.42"
    assert parsed["summary"]["by_technique"] == {"T1110": 1}

    md_a = render_markdown(ctx_a)
    assert "185.220.101.42" in md_a
    assert "45.155.205.91" not in md_a

    html_a = render_html(ctx_a)
    assert "185.220.101.42" in html_a
    assert "45.155.205.91" not in html_a


def test_report_determinism_and_derived_metrics(tmp_path: Path) -> None:
    with Database(tmp_path / "det.db") as db:
        _seed_mixed_db(db)
        ctx = build_report_context(db, generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC))

    assert render_json(ctx) == render_json(ctx)
    assert render_markdown(ctx) == render_markdown(ctx)
    assert render_html(ctx) == render_html(ctx)

    # Metrics derive directly from the alerts list, never constants
    direct_ctx = ReportContext(
        generated_at=datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC),
        alerts=ctx.alerts[:2],
    )
    direct_parsed = json.loads(render_json(direct_ctx))
    assert direct_parsed["summary"]["total_alerts"] == 2
    assert len(direct_parsed["alerts"]) == 2
