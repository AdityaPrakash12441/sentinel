"""Phase 4b tests: T1190 Web SQL Injection signature detection."""

from __future__ import annotations

import inspect
from datetime import UTC, datetime
from pathlib import Path

import pytest

from logsentinel.detection import DetectionEngine, RuleLoadError, normalize_uri
from logsentinel.models import EventOutcome, LogEvent
from logsentinel.parsers import iter_parse

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _make_web_event(
    *,
    uri: str,
    ip: str = "198.51.100.55",
    method: str = "GET",
    status: int = 200,
    line_number: int = 1,
) -> LogEvent:
    ts = datetime(2026, 12, 17, 14, 0, 0, tzinfo=UTC)
    return LogEvent(
        timestamp=ts,
        source_type="web",
        source_ip=ip,
        raw_line=f'{ip} - - [17/Dec/2026:14:00:00 +0000] "{method} {uri} HTTP/1.1" {status} 100',
        line_number=line_number,
        event_type="http_request",
        outcome=EventOutcome.SUCCESS if status < 400 else EventOutcome.FAILURE,
        http_method=method,
        request_uri=uri,
        status_code=status,
        fields={
            "method": method,
            "uri": uri,
            "status": status,
            "bytes": 100,
        },
    )


def test_t1190_access_sqli_fixture() -> None:
    engine = DetectionEngine()
    events = iter_parse(FIXTURES_DIR / "access_sqli.log", "web")
    alerts = list(engine.process(events))

    assert len(alerts) >= 4
    assert len(alerts) == 6
    raw_uris = {a.evidence["raw_uri"] for a in alerts}
    assert "/login?user=admin%27%20OR%201%3D1%20--&pass=test" in raw_uris
    assert (
        "/api/v1/products?id=-1%20UNION%20SELECT%20username,password_hash%20FROM%20users--"
        in raw_uris
    )
    assert "/api/v1/orders?order_id=1042%20AND%20SLEEP(5)--" in raw_uris
    assert "/api/v1/users?id=1;%20DROP%20TABLE%20audit_logs;--" in raw_uris

    for alert in alerts:
        assert alert.technique_id == "T1190"
        assert alert.tactic == "Initial Access"
        assert alert.owasp_ref == "A03:2021"
        assert isinstance(alert.evidence["signatures"], list)
        assert len(alert.evidence["signatures"]) >= 1
        assert alert.evidence["normalized_uri"]
        assert alert.evidence["raw_uri"]
        assert alert.count == 1
        assert len(alert.raw_evidence) == 1


def test_t1190_access_clean_fixture_zero_alerts() -> None:
    engine = DetectionEngine()
    events = iter_parse(FIXTURES_DIR / "access_clean.log", "web")
    assert list(engine.process(events)) == []


def test_t1190_url_encoded_payload_matches_and_preserves_raw_uri() -> None:
    engine = DetectionEngine()
    raw_uri = "/login?user=%27%20OR%201%3D1"
    ev = _make_web_event(uri=raw_uri, status=403)
    alerts = list(engine.process([ev]))

    assert len(alerts) == 1
    assert alerts[0].evidence["raw_uri"] == raw_uri
    assert alerts[0].evidence["normalized_uri"] == "/login?user=' or 1=1"
    assert len(alerts[0].evidence["signatures"]) == 1


def test_t1190_multiple_signatures_emit_single_alert_listing_all() -> None:
    engine = DetectionEngine()
    raw_uri = "/search?q=1%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables--"
    ev = _make_web_event(uri=raw_uri, status=500)
    alerts = list(engine.process([ev]))

    assert len(alerts) == 1
    sigs = alerts[0].evidence["signatures"]
    assert len(sigs) >= 2
    assert any("union" in s for s in sigs)
    assert any("information_schema" in s for s in sigs)


def test_t1190_benign_query_produces_zero_alerts() -> None:
    engine = DetectionEngine()
    ev = _make_web_event(uri="/items?id=5&sort=name")
    assert list(engine.process([ev])) == []


def test_t1190_malformed_rule_missing_technique_id_raises(tmp_path: Path) -> None:
    bad_rule = tmp_path / "broken.toml"
    bad_rule.write_text(
        """
id = "broken-rule"
tactic = "Initial Access"
severity = "high"
source_types = ["web"]

[params]
signatures = ["union\\\\s+select"]
""".strip(),
        encoding="utf-8",
    )

    with pytest.raises(RuleLoadError, match="technique_id"):
        DetectionEngine(rules_dir=tmp_path)


def test_t1190_double_encoded_normalization_and_streaming_generator() -> None:
    assert normalize_uri("/q?x=%2527%2520OR%25201%253D1") == "/q?x=' or 1=1"

    engine = DetectionEngine()
    stream = engine.process([_make_web_event(uri="/q?x=%2527%2520OR%25201%253D1")])
    assert inspect.isgenerator(stream)
    alerts = list(stream)
    assert len(alerts) == 1
