"""Phase 5 tests: end-to-end pipeline, CLI, CLI-to-API consistency, and streaming sanity."""

from __future__ import annotations

import json
import tracemalloc
from datetime import UTC, datetime, timedelta
from pathlib import Path

from typer.testing import CliRunner

from logsentinel.api import create_app
from logsentinel.cli import app
from logsentinel.config import ApiConfig, Settings
from logsentinel.models import Severity
from logsentinel.pipeline import run_analysis
from logsentinel.storage import Database
from tests.test_api import _CompatTestClient

FIXTURES_DIR = Path(__file__).parent / "fixtures"
runner = CliRunner()


def _test_settings(db_path: Path) -> Settings:
    settings = Settings()
    settings.general.year_hint = 2026
    settings.storage.db_path = db_path
    return settings


def test_pipeline_auth_bruteforce_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "bf.db"
    cfg = _test_settings(db_path)

    with Database(db_path) as db:
        summary = run_analysis(
            FIXTURES_DIR / "auth_bruteforce.log",
            source="auth",
            config=cfg,
            db=db,
        )
        assert summary.alerts_created == 1
        assert summary.per_technique == {"T1110": 1}

        runs = db.list_runs()
        assert len(runs) == 1
        assert runs[0]["id"] == summary.run_id
        assert runs[0]["lines_total"] == 21
        assert runs[0]["lines_parsed"] == 20
        assert runs[0]["lines_skipped"] == 1
        assert runs[0]["alerts_created"] == 1

        stored, total = db.query_alerts()
        assert total == 1
        assert stored[0].technique_id == "T1110"
        assert stored[0].severity == Severity.CRITICAL
        assert stored[0].source_ip == "185.220.101.42"
        assert stored[0].evidence["escalation"] is True


def test_pipeline_access_sqli_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "sqli.db"
    cfg = _test_settings(db_path)

    with Database(db_path) as db:
        summary = run_analysis(
            FIXTURES_DIR / "access_sqli.log",
            source="web",
            config=cfg,
            db=db,
        )
        assert summary.alerts_created >= 4
        assert summary.alerts_created == 6
        assert summary.per_technique == {"T1190": 6}

        stored, total = db.query_alerts()
        assert total == 6
        for alert in stored:
            assert alert.technique_id == "T1190"
            assert alert.evidence["signatures"]
            assert alert.evidence["raw_uri"]
            assert len(alert.raw_evidence) == 1


def test_cli_analyze_smoke_creates_db_and_reports(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_smoke.db"
    report_dir = tmp_path / "reports"
    cfg_file = tmp_path / "test_config.toml"
    cfg_file.write_text("[general]\nyear_hint = 2026\n", encoding="utf-8")

    res = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES_DIR / "auth_bruteforce.log"),
            "--source",
            "auth",
            "--config",
            str(cfg_file),
            "--db",
            str(db_path),
            "--report-dir",
            str(report_dir),
        ],
    )
    assert res.exit_code == 0, res.stdout
    assert "LogSentinel Analysis Complete" in res.stdout
    assert "Alerts   : 1 (T1110=1)" in res.stdout

    json_file = report_dir / "report.json"
    md_file = report_dir / "report.md"
    html_file = report_dir / "report.html"
    assert json_file.is_file()
    assert md_file.is_file()
    assert html_file.is_file()

    parsed = json.loads(json_file.read_text(encoding="utf-8"))
    assert parsed["summary"]["total_alerts"] == 1
    assert "# LogSentinel Security Report" in md_file.read_text(encoding="utf-8")
    assert html_file.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_cli_analyze_missing_or_unknown_source_returns_nonzero_without_traceback(
    tmp_path: Path,
) -> None:
    missing_res = runner.invoke(
        app,
        [
            "analyze",
            str(tmp_path / "does_not_exist.log"),
            "--db",
            str(tmp_path / "err.db"),
        ],
    )
    assert missing_res.exit_code != 0
    combined = missing_res.stdout + missing_res.stderr
    assert "Input file error" in combined or "not found" in combined.lower()
    assert "Traceback" not in combined

    bad_source_res = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES_DIR / "access_clean.log"),
            "--source",
            "windows_evtx",
            "--db",
            str(tmp_path / "err.db"),
        ],
    )
    assert bad_source_res.exit_code != 0
    combined_bad = bad_source_res.stdout + bad_source_res.stderr
    assert "Analysis error" in combined_bad
    assert "Traceback" not in combined_bad


def test_cli_and_api_share_database_consistency(tmp_path: Path) -> None:
    db_path = tmp_path / "shared.db"
    report_dir = tmp_path / "reports"
    cfg_file = tmp_path / "cfg.toml"
    cfg_file.write_text("[general]\nyear_hint = 2026\n", encoding="utf-8")

    res_auth = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES_DIR / "auth_bruteforce.log"),
            "--source",
            "auth",
            "--config",
            str(cfg_file),
            "--db",
            str(db_path),
            "--report-dir",
            str(report_dir),
        ],
    )
    assert res_auth.exit_code == 0

    res_web = runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES_DIR / "access_sqli.log"),
            "--source",
            "web",
            "--config",
            str(cfg_file),
            "--db",
            str(db_path),
            "--report-dir",
            str(report_dir),
        ],
    )
    assert res_web.exit_code == 0

    # Start API against the exact same SQLite DB
    with Database(db_path) as db:
        api_app = create_app(
            settings=Settings(api=ApiConfig(allowed_roots=[FIXTURES_DIR.resolve()])),
            db=db,
        )
        client = _CompatTestClient(api_app)

        stats_json = client.get("/stats").json()
        assert stats_json["total_alerts"] == 7
        assert stats_json["by_technique"] == {"T1190": 6, "T1110": 1}
        assert len(stats_json["runs"]) == 2

        mitre_json = client.get("/mitre").json()
        assert mitre_json["total_techniques"] == 2
        counts_by_tech = {item["technique_id"]: item["alert_count"] for item in mitre_json["items"]}
        assert counts_by_tech == {"T1190": 6, "T1110": 1}


def test_cli_report_command_matches_stats_and_writes_formats(tmp_path: Path) -> None:
    db_path = tmp_path / "rep_cli.db"
    cfg_file = tmp_path / "cfg.toml"
    cfg_file.write_text("[general]\nyear_hint = 2026\n", encoding="utf-8")

    runner.invoke(
        app,
        [
            "analyze",
            str(FIXTURES_DIR / "access_sqli.log"),
            "--source",
            "web",
            "--config",
            str(cfg_file),
            "--db",
            str(db_path),
            "--report-dir",
            str(tmp_path / "reports"),
        ],
    )

    rep_json_res = runner.invoke(
        app,
        ["report", "--db", str(db_path), "--format", "json"],
    )
    assert rep_json_res.exit_code == 0
    payload = json.loads(rep_json_res.stdout)
    assert payload["summary"]["total_alerts"] == 6
    assert payload["summary"]["by_technique"] == {"T1190": 6}

    md_out = tmp_path / "out.md"
    rep_md_res = runner.invoke(
        app,
        ["report", "--db", str(db_path), "--format", "md", "--out", str(md_out)],
    )
    assert rep_md_res.exit_code == 0
    assert "# LogSentinel Security Report" in md_out.read_text(encoding="utf-8")


def test_analyze_determinism_across_two_fresh_dbs(tmp_path: Path) -> None:
    db1 = tmp_path / "det1.db"
    db2 = tmp_path / "det2.db"
    rep1 = tmp_path / "rep1"
    rep2 = tmp_path / "rep2"
    cfg_file = tmp_path / "cfg.toml"
    cfg_file.write_text("[general]\nyear_hint = 2026\n", encoding="utf-8")

    for db_p, rep_p in ((db1, rep1), (db2, rep2)):
        res = runner.invoke(
            app,
            [
                "analyze",
                str(FIXTURES_DIR / "access_sqli.log"),
                "--source",
                "web",
                "--config",
                str(cfg_file),
                "--db",
                str(db_p),
                "--report-dir",
                str(rep_p),
            ],
        )
        assert res.exit_code == 0

    j1 = json.loads((rep1 / "report.json").read_text(encoding="utf-8"))
    j2 = json.loads((rep2 / "report.json").read_text(encoding="utf-8"))
    j1["report_meta"]["generated_at"] = "NORMALIZED"
    j2["report_meta"]["generated_at"] = "NORMALIZED"
    j1["report_meta"]["run"] = None
    j2["report_meta"]["run"] = None
    assert j1 == j2


def test_streaming_pipeline_memory_stays_bounded(tmp_path: Path) -> None:
    # Generate a ~4.8 MB access log (45,000 lines) with 5 SQLi injections
    large_log = tmp_path / "large_access.log"
    base_ts = datetime(2026, 12, 17, 0, 0, 0, tzinfo=UTC)
    with large_log.open("w", encoding="utf-8") as handle:
        for i in range(45_000):
            ts_str = (base_ts + timedelta(seconds=i % 86400)).strftime("%d/%b/%Y:%H:%M:%S +0000")
            if i in {1000, 5000, 10000, 15000, 20000}:
                uri = "/products?id=-1%20UNION%20SELECT%201,2--"
            else:
                uri = f"/api/v1/items?page={i % 50}"
            handle.write(
                f'10.20.1.{(i % 200) + 1} - - [{ts_str}] "GET {uri} HTTP/1.1" '
                '200 1024 "-" "Mozilla/5.0"\n'
            )

    file_size = large_log.stat().st_size
    assert file_size > 4_000_000

    db_path = tmp_path / "stream.db"
    cfg = _test_settings(db_path)

    tracemalloc.start()
    try:
        with Database(db_path) as db:
            summary = run_analysis(large_log, source="web", config=cfg, db=db)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert summary.lines_total == 45_000
    assert summary.alerts_created == 5
    # Streaming peak Python heap must remain well below the file size
    assert peak < file_size
