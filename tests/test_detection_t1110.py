"""Phase 4b tests: T1110 SSH Brute Force sliding-window detection."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from logsentinel.detection import DetectionEngine
from logsentinel.models import EventOutcome, LogEvent, Severity
from logsentinel.parsers import iter_parse

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _make_auth_event(
    *,
    ip: str,
    ts: datetime,
    event_kind: str = "failed_password",
    username: str = "deploy",
    line_number: int = 1,
) -> LogEvent:
    outcome = (
        EventOutcome.SUCCESS
        if event_kind.startswith("accepted")
        else EventOutcome.FAILURE
    )
    return LogEvent(
        timestamp=ts,
        source_type="auth",
        source_ip=ip,
        raw_line=f"{ts.isoformat()} host sshd[1]: {event_kind} for {username} from {ip}",
        line_number=line_number,
        event_type=event_kind,
        outcome=outcome,
        username=username,
        fields={"event_kind": event_kind, "username": username},
    )


def test_t1110_auth_bruteforce_fixture_escalates_to_critical() -> None:
    engine = DetectionEngine()
    events = iter_parse(FIXTURES_DIR / "auth_bruteforce.log", "auth", year_hint=2026)
    alerts = list(engine.process(events))

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.rule_id == "T1110-bruteforce"
    assert alert.technique_id == "T1110"
    assert alert.tactic == "Credential Access"
    assert alert.source_ip == "185.220.101.42"
    assert alert.count == 15
    assert alert.evidence["failure_count"] == 15
    assert alert.evidence["escalation"] is True
    assert alert.evidence["compromised_user"] == "deploy"
    assert alert.severity == Severity.CRITICAL
    assert len(alert.raw_evidence) >= 15


def test_t1110_auth_noisy_fixture_produces_zero_alerts() -> None:
    engine = DetectionEngine()
    events = iter_parse(FIXTURES_DIR / "auth_noisy.log", "auth", year_hint=2026)
    alerts = list(engine.process(events))
    assert alerts == []


def test_t1110_auth_clean_fixture_produces_zero_alerts() -> None:
    engine = DetectionEngine()
    events = iter_parse(FIXTURES_DIR / "auth_clean.log", "auth", year_hint=2026)
    alerts = list(engine.process(events))
    assert alerts == []


def test_t1110_sliding_window_aging() -> None:
    engine = DetectionEngine()
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)

    # 10 failures within 4 minutes (24s apart -> 216s total span <= 300s) -> 1 alert
    burst_events = [
        _make_auth_event(ip="203.0.113.5", ts=base + timedelta(seconds=i * 24), line_number=i + 1)
        for i in range(10)
    ]
    burst_alerts = list(engine.process(burst_events))
    assert len(burst_alerts) == 1
    assert burst_alerts[0].count == 10

    # Same 10 failures spread evenly across 30 minutes (3m apart -> max 2 in 5m) -> 0 alerts
    spread_events = [
        _make_auth_event(ip="203.0.113.5", ts=base + timedelta(minutes=i * 3), line_number=i + 1)
        for i in range(10)
    ]
    assert list(engine.process(spread_events)) == []


def test_t1110_interleaved_ips_have_independent_windows() -> None:
    engine = DetectionEngine()
    base = datetime(2026, 12, 17, 11, 0, 0, tzinfo=UTC)

    events: list[LogEvent] = []
    for i in range(10):
        ts = base + timedelta(seconds=i * 10)
        events.append(_make_auth_event(ip="198.51.100.1", ts=ts, line_number=i * 2 + 1))
        events.append(
            _make_auth_event(
                ip="198.51.100.2",
                ts=ts + timedelta(seconds=1),
                line_number=i * 2 + 2,
            )
        )

    alerts = list(engine.process(events))
    assert len(alerts) == 2
    assert {a.source_ip for a in alerts} == {"198.51.100.1", "198.51.100.2"}
    assert all(a.count == 10 for a in alerts)


def test_t1110_without_success_stays_high_and_un_escalated() -> None:
    engine = DetectionEngine()
    base = datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)

    events = [
        _make_auth_event(ip="203.0.113.77", ts=base + timedelta(seconds=i * 10), line_number=i + 1)
        for i in range(10)
    ]
    alerts = list(engine.process(events))
    assert len(alerts) == 1
    assert alerts[0].evidence["escalation"] is False
    assert alerts[0].severity == Severity.HIGH


def test_t1110_custom_toml_rule_threshold_and_ipv4_mapped_normalization(tmp_path: Path) -> None:
    (tmp_path / "custom_bf.toml").write_text(
        """
id = "T1110-custom"
technique_id = "T1110"
tactic = "Credential Access"
severity = "medium"
source_types = ["auth"]

[params]
threshold = 3
window_seconds = 120
event_kinds = ["failed_password"]
""".strip(),
        encoding="utf-8",
    )

    engine = DetectionEngine(rules_dir=tmp_path)
    base = datetime(2026, 12, 17, 13, 0, 0, tzinfo=UTC)
    events = [
        _make_auth_event(ip="::ffff:203.0.113.88", ts=base, line_number=1),
        _make_auth_event(ip="203.0.113.88", ts=base + timedelta(seconds=5), line_number=2),
        _make_auth_event(ip="203.0.113.88", ts=base + timedelta(seconds=10), line_number=3),
    ]
    alerts = list(engine.process(events))
    assert len(alerts) == 1
    assert alerts[0].source_ip == "203.0.113.88"
    assert alerts[0].count == 3
    assert alerts[0].severity == Severity.MEDIUM
