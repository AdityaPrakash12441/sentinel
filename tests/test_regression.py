"""Phase 6 regression suite locking in Phase 4-5 ground-truth behavior."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from logsentinel.api import create_app
from logsentinel.cli import app
from logsentinel.config import ApiConfig, Settings
from logsentinel.detection import DetectionEngine
from logsentinel.models import Severity
from logsentinel.parsers import iter_parse
from logsentinel.pipeline import run_analysis
from logsentinel.storage import Database
from tests.test_api import _CompatTestClient

FIXTURES_DIR = Path(__file__).parent / "fixtures"
runner = CliRunner()


def test_regression_fixture_ground_truths() -> None:
    engine = DetectionEngine()

    bf_alerts = list(
        engine.process(iter_parse(FIXTURES_DIR / "auth_bruteforce.log", "auth", year_hint=2026))
    )
    assert len(bf_alerts) == 1
    assert bf_alerts[0].technique_id == "T1110"
    assert bf_alerts[0].severity == Severity.CRITICAL
    assert bf_alerts[0].evidence["escalation"] is True

    noisy_alerts = list(
        engine.process(iter_parse(FIXTURES_DIR / "auth_noisy.log", "auth", year_hint=2026))
    )
    assert noisy_alerts == []

    sqli_alerts = list(engine.process(iter_parse(FIXTURES_DIR / "access_sqli.log", "web")))
    assert len(sqli_alerts) >= 4
    assert all(a.technique_id == "T1190" for a in sqli_alerts)
    assert all(a.evidence["raw_uri"] for a in sqli_alerts)

    clean_web_alerts = list(engine.process(iter_parse(FIXTURES_DIR / "access_clean.log", "web")))
    assert clean_web_alerts == []


def test_regression_cli_api_report_full_consistency(tmp_path: Path) -> None:
    db_path = tmp_path / "reg.db"
    rep_dir = tmp_path / "reports"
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
            str(rep_dir),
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
            str(rep_dir),
        ],
    )
    assert res_web.exit_code == 0

    with Database(db_path) as db:
        runs = db.list_runs()
        assert sum(r["alerts_created"] for r in runs) == 7

        api_app = create_app(
            settings=Settings(api=ApiConfig(allowed_roots=[FIXTURES_DIR.resolve()])),
            db=db,
        )
        client = _CompatTestClient(api_app)
        stats_payload = client.get("/stats").json()
        assert stats_payload["total_alerts"] == 7

    rep_res = runner.invoke(app, ["report", "--db", str(db_path), "--format", "json"])
    assert rep_res.exit_code == 0
    rep_payload = json.loads(rep_res.stdout)
    assert rep_payload["summary"]["total_alerts"] == stats_payload["total_alerts"]
    assert rep_payload["summary"]["by_technique"] == stats_payload["by_technique"]


def test_regression_runs_from_non_repo_cwd_and_validates_query_bounds(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sqli_fixture = (FIXTURES_DIR / "access_sqli.log").resolve()
    monkeypatch.chdir(tmp_path)

    # Simulate relative rules_dir loaded from a config file while running outside repo root
    engine = DetectionEngine(rules_dir="logsentinel/detection/rules")
    assert len(engine.rules) == 2

    db_path = tmp_path / "cwd_test.db"
    cfg = Settings()
    with Database(db_path) as db:
        summary = run_analysis(sqli_fixture, source="web", config=cfg, db=db)
        assert summary.alerts_created == 6
        with pytest.raises(ValueError, match="limit"):
            db.query_alerts(limit=0)
        with pytest.raises(ValueError, match="offset"):
            db.query_alerts(offset=-1)
