"""Phase 3 foundation tests: config, domain models, logging, and CLI stubs."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from logsentinel import __version__
from logsentinel.cli import app
from logsentinel.config import ConfigError, Settings, load_config
from logsentinel.logging_config import configure_logging
from logsentinel.models import (
    Alert,
    AlertStatus,
    EventOutcome,
    Incident,
    IngestionRun,
    LogEvent,
    Severity,
)

runner = CliRunner()


def test_load_default_repo_config() -> None:
    settings = load_config(config_path=Path("config.toml"), environ={})
    assert isinstance(settings, Settings)
    assert settings.detection.brute_force.threshold == 10
    assert settings.detection.brute_force.window_seconds == 300
    assert settings.detection.brute_force.escalate_on_success is True
    assert settings.detection.sqli.enabled is True
    assert settings.api.host == "127.0.0.1"
    assert settings.api.port == 8000


def test_load_config_env_overrides(tmp_path: Path) -> None:
    cfg_file = tmp_path / "custom.toml"
    cfg_file.write_text(
        """
[storage]
db_path = "initial.db"

[detection.brute_force]
threshold = 10
escalate_on_success = true
""".strip(),
        encoding="utf-8",
    )

    env = {
        "LOGSENTINEL_STORAGE__DB_PATH": str(tmp_path / "override.db"),
        "LOGSENTINEL_DETECTION__BRUTE_FORCE__THRESHOLD": "5",
        "LOGSENTINEL_DETECTION__BRUTE_FORCE__ESCALATE_ON_SUCCESS": "false",
        "LOGSENTINEL_REPORTING__DEFAULT_FORMATS": "json,html",
        "LOGSENTINEL_API__PORT": "9090",
    }
    settings = load_config(config_path=cfg_file, environ=env)
    assert settings.storage.db_path == tmp_path / "override.db"
    assert settings.detection.brute_force.threshold == 5
    assert settings.detection.brute_force.escalate_on_success is False
    assert settings.reporting.default_formats == ["json", "html"]
    assert settings.api.port == 9090


def test_load_config_missing_explicit_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(config_path=tmp_path / "does_not_exist.toml", environ={})


def test_load_config_invalid_toml_raises(tmp_path: Path) -> None:
    bad_toml = tmp_path / "bad.toml"
    bad_toml.write_text("[general\nbroken = true", encoding="utf-8")
    with pytest.raises(ConfigError, match="Failed to parse TOML"):
        load_config(config_path=bad_toml, environ={})


def test_load_config_unknown_env_override_raises() -> None:
    with pytest.raises(ConfigError, match="Unknown configuration override"):
        load_config(environ={"LOGSENTINEL_GENERAL__NO_SUCH_KEY": "1"})


def test_load_config_invalid_int_env_override_raises() -> None:
    with pytest.raises(ConfigError, match="Invalid integer"):
        load_config(environ={"LOGSENTINEL_API__PORT": "not-a-number"})


def test_log_event_normalizes_utc_and_ip() -> None:
    plus_two = timezone(timedelta(hours=2))
    event = LogEvent(
        timestamp=datetime(2026, 3, 1, 12, 0, 0, tzinfo=plus_two),
        source_type="AUTH",
        source_file="/var/log/auth.log",
        line_number=42,
        source_ip="[2001:0db8::1]",
        event_type="AUTH_FAILURE",
        outcome=EventOutcome.FAILURE,
        username="admin",
        raw_line="Mar  1 12:00:00 host sshd[1]: Failed password for admin",
    )
    assert event.timestamp.tzinfo == UTC
    assert event.timestamp.hour == 10
    assert event.source_type == "auth"
    assert event.event_type == "auth_failure"
    assert event.source_ip == "2001:db8::1"

    dash_ip_event = LogEvent(
        timestamp=datetime(2026, 3, 1, 12, 0, 0),
        source_type="web",
        source_file="/var/log/access.log",
        line_number=1,
        source_ip="-",
        event_type="http_request",
        raw_line="-",
    )
    assert dash_ip_event.source_ip is None
    assert dash_ip_event.timestamp.tzinfo == UTC


def test_alert_deterministic_id_and_severity_rank() -> None:
    ts = datetime(2026, 3, 1, 10, 0, 0, tzinfo=UTC)
    kwargs = {
        "rule_id": "t1110_ssh_bruteforce",
        "rule_name": "SSH Brute Force",
        "technique_id": "t1110",
        "tactic": "Credential Access",
        "severity": Severity.HIGH,
        "source_ip": "192.0.2.50",
        "timestamp": ts,
        "title": "SSH brute force detected from 192.0.2.50",
        "description": "12 failed logins in 180s",
        "evidence": {"failure_count": 12, "window_seconds": 300},
        "source_type": "auth",
        "source_file": "auth.log",
    }
    alert_a = Alert(**kwargs)
    alert_b = Alert(**kwargs)

    assert alert_a.technique_id == "T1110"
    assert alert_a.status == AlertStatus.OPEN
    assert alert_a.alert_id.startswith("alt_")
    assert alert_a.fingerprint == alert_b.fingerprint
    assert alert_a.alert_id == alert_b.alert_id
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank > Severity.LOW.rank


def test_incident_and_ingestion_run_validation() -> None:
    t0 = datetime(2026, 3, 1, 10, 0, 0, tzinfo=UTC)
    t1 = datetime(2026, 3, 1, 10, 5, 0, tzinfo=UTC)

    with pytest.raises(ValidationError, match="last_seen"):
        Incident(
            incident_id="inc_1",
            source_ip="192.0.2.10",
            severity=Severity.CRITICAL,
            alert_ids=["alt_1"],
            techniques=["T1110"],
            tactics=["Credential Access"],
            first_seen=t1,
            last_seen=t0,
            summary="Invalid interval",
        )

    with pytest.raises(ValidationError, match="lines_parsed \\+ lines_malformed"):
        IngestionRun(
            run_id="run_1",
            source_file="auth.log",
            source_type="auth",
            file_sha256="abc123",
            lines_total=10,
            lines_parsed=8,
            lines_malformed=3,
            alerts_generated=1,
            started_at=t0,
            completed_at=t1,
            duration_ms=12.5,
        )


def test_configure_logging_json_format() -> None:
    logger = configure_logging(level="INFO", log_format="json")
    assert logger.level == logging.INFO
    formatter = logger.handlers[0].formatter
    assert formatter is not None
    record = logger.makeRecord(
        name="logsentinel.test",
        level=logging.INFO,
        fn="test_foundation.py",
        lno=1,
        msg="pipeline started",
        args=(),
        exc_info=None,
    )
    rendered = json.loads(formatter.format(record))
    assert rendered["level"] == "INFO"
    assert rendered["message"] == "pipeline started"


def test_cli_version_and_help(tmp_path: Path) -> None:
    version_res = runner.invoke(app, ["--version"])
    assert version_res.exit_code == 0
    assert __version__ in version_res.stdout

    help_res = runner.invoke(app, ["--help"])
    assert help_res.exit_code == 0
    assert "analyze" in help_res.stdout
    assert "serve" in help_res.stdout
    assert "report" in help_res.stdout

    for cmd in ("analyze", "serve", "report"):
        sub_res = runner.invoke(app, [cmd, "--help"])
        assert sub_res.exit_code == 0

    bad_cfg = runner.invoke(app, ["report", "--config", str(tmp_path / "missing.toml")])
    assert bad_cfg.exit_code == 2
