"""Unit tests for Security-Gym alert-to-truth matching and recall/precision math."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from logsentinel.models import Alert, Severity
from scripts.eval_security_gym import TruthEvent, evaluate_alerts


def _alert(ip: str, ts: datetime) -> Alert:
    return Alert(
        rule_id="T1110-bruteforce",
        technique_id="T1110",
        tactic="Credential Access",
        severity=Severity.HIGH,
        source_ip=ip,
        timestamp=ts,
        count=10,
        evidence={"failure_count": 10},
        raw_evidence=["Failed password"],
    )


def test_matching_within_window_is_true_positive() -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    truth = [TruthEvent(timestamp=t0, src_ip="198.51.100.10")]
    alerts = [_alert("198.51.100.10", t0 + timedelta(seconds=120))]

    res = evaluate_alerts(alerts, truth, window_seconds=300)
    assert res["alerts_tp"] == 1
    assert res["alerts_fp"] == 0
    assert res["recall"] == 1.0
    assert res["precision"] == 1.0


def test_matching_outside_window_is_false_positive() -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    truth = [TruthEvent(timestamp=t0, src_ip="198.51.100.10")]
    alerts = [_alert("198.51.100.10", t0 + timedelta(seconds=301))]

    res = evaluate_alerts(alerts, truth, window_seconds=300)
    assert res["alerts_tp"] == 0
    assert res["alerts_fp"] == 1
    assert res["recall"] == 0.0
    assert res["precision"] == 0.0


def test_matching_wrong_src_ip_is_false_positive() -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    truth = [TruthEvent(timestamp=t0, src_ip="198.51.100.10")]
    alerts = [_alert("203.0.113.99", t0)]

    res = evaluate_alerts(alerts, truth, window_seconds=300)
    assert res["alerts_tp"] == 0
    assert res["alerts_fp"] == 1
    assert res["recall"] == 0.0
    assert res["precision"] == 0.0


def test_two_alerts_covering_same_truth_event() -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    truth = [
        TruthEvent(timestamp=t0, src_ip="198.51.100.10"),
        TruthEvent(timestamp=t0 + timedelta(hours=2), src_ip="198.51.100.20"),
    ]
    alerts = [
        _alert("198.51.100.10", t0 + timedelta(seconds=30)),
        _alert("198.51.100.10", t0 + timedelta(seconds=60)),
    ]

    res = evaluate_alerts(alerts, truth, window_seconds=300)
    assert res["alerts_total"] == 2
    assert res["alerts_tp"] == 2
    assert res["alerts_fp"] == 0
    assert res["truth_events_covered"] == 1
    assert res["recall"] == 0.5
    assert res["precision"] == 1.0


def test_recall_and_precision_mixed_fixture() -> None:
    t0 = datetime(2026, 5, 1, 10, 0, 0, tzinfo=UTC)
    truth = [
        TruthEvent(timestamp=t0, src_ip="198.51.100.1"),
        TruthEvent(timestamp=t0 + timedelta(seconds=20), src_ip="198.51.100.1"),
        TruthEvent(timestamp=t0 + timedelta(hours=1), src_ip="198.51.100.2"),
        TruthEvent(timestamp=t0 + timedelta(hours=2), src_ip="198.51.100.3"),
    ]
    alerts = [
        _alert("198.51.100.1", t0 + timedelta(seconds=10)),  # TP covering 2 truth events
        _alert("198.51.100.2", t0 + timedelta(hours=1)),      # TP covering 1 truth event
        _alert("192.0.2.50", t0),                             # FP
    ]

    res = evaluate_alerts(alerts, truth, window_seconds=300)
    assert res["alerts_tp"] == 2
    assert res["alerts_fp"] == 1
    assert res["truth_events_covered"] == 3
    assert res["recall"] == 0.75
    assert round(res["precision"], 4) == round(2 / 3, 4)
