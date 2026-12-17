"""Phase 6 security & untrusted-input tests across every ingestion and output path."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from typer.testing import CliRunner

from logsentinel.api import create_app
from logsentinel.cli import app
from logsentinel.config import ApiConfig, Settings
from logsentinel.detection import DetectionEngine, RuleLoadError
from logsentinel.parsers import ParseStats, get_parser, iter_parse
from logsentinel.pipeline import run_analysis
from logsentinel.reporting import build_report_context, render_html
from logsentinel.storage import Database
from tests.test_api import _CompatTestClient

FIXTURES_DIR = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_security_xss_script_payload_escaped_end_to_end(tmp_path: Path) -> None:
    malicious_log = tmp_path / "xss.log"
    malicious_log.write_text(
        '45.155.205.91 - - [17/Dec/2026:12:00:00 +0000] '
        '"GET /search?q=<script>alert(1)</script>%20UNION%20SELECT%201-- HTTP/1.1" '
        '403 214 "-" "<script>alert(2)</script>"\n',
        encoding="utf-8",
    )

    db_path = tmp_path / "xss.db"
    cfg = Settings()
    with Database(db_path) as db:
        summary = run_analysis(malicious_log, source="web", config=cfg, db=db)
        assert summary.alerts_created == 1
        ctx = build_report_context(db)

    html_doc = render_html(ctx)
    assert "<script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc


def test_security_sqli_drop_table_stored_as_literal_data(tmp_path: Path) -> None:
    sqli_log = tmp_path / "drop_table.log"
    sqli_log.write_text(
        '91.240.118.172 - - [17/Dec/2026:12:05:00 +0000] '
        '"POST /users?id=1%27;%20DROP%20TABLE%20alerts;%20-- HTTP/1.1" '
        '400 128 "-" "curl/8.7.1"\n',
        encoding="utf-8",
    )

    db_path = tmp_path / "sqli_literal.db"
    cfg = Settings()
    with Database(db_path) as db:
        summary = run_analysis(sqli_log, source="web", config=cfg, db=db)
        assert summary.alerts_created == 1

        rows, total = db.query_alerts(source_ip="91.240.118.172")
        assert total == 1
        assert "DROP%20TABLE%20alerts" in rows[0].evidence["raw_uri"]
        assert "drop table alerts" in rows[0].evidence["normalized_uri"]

        # Ensure alerts table remains queryable and intact
        all_rows, all_total = db.query_alerts()
        assert all_total == 1
        assert len(all_rows) == 1


def test_security_oversized_auth_username_and_line_bounded_time(tmp_path: Path) -> None:
    # 10KB username exceeds max_line_length guardrail and must not trigger ReDoS
    huge_user = "a" * 10_240
    auth_log = tmp_path / "huge_auth.log"
    auth_log.write_text(
        f"Dec 17 12:00:00 host sshd[1]: Failed password for {huge_user} "
        "from 198.51.100.5 port 1234 ssh2\n"
        "Dec 17 12:00:01 host sshd[2]: Failed password for deploy "
        "from 198.51.100.5 port 1235 ssh2\n",
        encoding="utf-8",
    )

    # Also check direct parse_line on a 5000-char auth line (within default 16KB cap)
    medium_user = "u" * 4_800
    line_5k = (
        f"Dec 17 12:00:02 host sshd[3]: Failed password for {medium_user} "
        "from 198.51.100.5 port 1236 ssh2"
    )

    t0 = time.perf_counter()
    summary = ParseStats(source_file=str(auth_log), source_type="auth")
    events = list(iter_parse(auth_log, "auth", summary=summary, max_line_length=4096))
    parser = get_parser("auth")
    ev_5k = parser.parse_line(line_5k)
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    assert summary.lines_malformed == 1
    assert len(events) == 1
    assert ev_5k is not None
    assert ev_5k.fields["username"] == medium_user


def test_security_path_traversal_rejected_in_api_and_cli(tmp_path: Path) -> None:
    db = Database(tmp_path / "trav.db")
    settings = Settings(api=ApiConfig(allowed_roots=[FIXTURES_DIR.resolve()]))
    client = _CompatTestClient(create_app(settings=settings, db=db, web_dir=tmp_path / "empty"))
    try:
        resp = client.post(
            "/run",
            json={"path": str(FIXTURES_DIR / ".." / ".." / "etc" / "passwd"), "source": "auth"},
        )
        assert resp.status_code == 403
    finally:
        db.close()

    cli_res = runner.invoke(
        app,
        [
            "analyze",
            str(tmp_path / ".." / "nonexistent_traversal_target.log"),
            "--db",
            str(tmp_path / "cli_trav.db"),
        ],
    )
    assert cli_res.exit_code != 0
    assert "Traceback" not in (cli_res.stdout + cli_res.stderr)


def test_security_malformed_utf8_bytes_skipped_without_crash(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "bad_bytes.log"
    bad_utf8.write_bytes(
        b"\xff\xfe\xfd\x80\x81broken-utf8-line\n"
        b'192.0.2.50 - - [17/Dec/2026:12:10:00 +0000] "GET /ok HTTP/1.1" 200 10 "-" "curl/8"\n'
    )

    stats = ParseStats(source_file=str(bad_utf8), source_type="web")
    events = list(iter_parse(bad_utf8, "web", summary=stats))
    assert stats.lines_total == 2
    assert stats.lines_malformed == 1
    assert stats.lines_parsed == 1
    assert len(events) == 1
    assert events[0].source_ip == "192.0.2.50"


def test_security_100kb_web_uri_bounded_time(tmp_path: Path) -> None:
    huge_uri_log = tmp_path / "100kb_uri.log"
    huge_query = "a" * 102_400
    huge_uri_log.write_text(
        f'198.51.100.8 - - [17/Dec/2026:12:15:00 +0000] "GET /search?q={huge_query} '
        'HTTP/1.1" 414 0 "-" "curl/8"\n',
        encoding="utf-8",
    )

    t0 = time.perf_counter()
    stats = ParseStats(source_file=str(huge_uri_log), source_type="web")
    events = list(iter_parse(huge_uri_log, "web", summary=stats))
    elapsed = time.perf_counter() - t0

    assert elapsed < 0.5
    assert stats.lines_malformed == 1
    assert events == []


def test_security_shipped_signatures_no_catastrophic_backtracking_and_invalid_regex(
    tmp_path: Path,
) -> None:
    # Verify shipped T1190 signatures stay linear on adversarial near-match strings
    engine = DetectionEngine()
    parser = get_parser("web")
    adversarial_inputs = [
        "union" + (" " * 8000) + "x",
        "or" + (" " * 8000) + "1=2",
        "sleep(" + (" " * 8000) + "x",
        ("a" * 8000) + "'; dropx",
    ]

    t0 = time.perf_counter()
    for payload in adversarial_inputs:
        line = (
            f'198.51.100.9 - - [17/Dec/2026:12:20:00 +0000] '
            f'"GET /q?x={payload} HTTP/1.1" 200 10 "-" "curl/8"'
        )
        ev = parser.parse_line(line)
        assert ev is not None
        list(engine.process([ev]))
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5

    # Verify invalid regex syntax in custom rule fails loudly at rule load time
    bad_rule = tmp_path / "bad_regex.toml"
    bad_rule.write_text(
        """
id = "bad-regex"
technique_id = "T1190"
tactic = "Initial Access"
severity = "high"
source_types = ["web"]

[params]
signatures = ["(unclosed[group"]
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(RuleLoadError, match="Invalid regex"):
        DetectionEngine(rules_dir=tmp_path)
