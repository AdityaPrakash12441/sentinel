"""Phase 4c tests: SQLite persistence, schema/indexes, parameterized queries, and limits."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from logsentinel.models import Alert, Severity
from logsentinel.storage import (
    DEFAULT_SQLITE_LIMIT_LENGTH,
    DEFAULT_SQLITE_LIMIT_SQL_LENGTH,
    Database,
)


def _make_alert(
    *,
    rule_id: str = "T1190-sqli",
    technique_id: str = "T1190",
    tactic: str = "Initial Access",
    severity: Severity = Severity.HIGH,
    source_ip: str = "198.51.100.10",
    timestamp: datetime | None = None,
    count: int = 1,
    evidence: dict | None = None,
    raw_evidence: list[str] | None = None,
    owasp_ref: str | None = "A03:2021",
) -> Alert:
    return Alert(
        rule_id=rule_id,
        technique_id=technique_id,
        tactic=tactic,
        owasp_ref=owasp_ref,
        severity=severity,
        source_ip=source_ip,
        timestamp=timestamp or datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC),
        evidence=evidence or {"signatures": ["union\\s+select"], "raw_uri": "/?id=1"},
        raw_evidence=raw_evidence or ['198.51.100.10 - - "GET /?id=1 HTTP/1.1" 500 0'],
        count=count,
    )


def test_init_creates_tables_and_indexes_idempotently(tmp_path: Path) -> None:
    db_path = tmp_path / "nested" / "test.db"
    db1 = Database(db_path)
    db2 = Database(db_path)  # idempotent second init

    with db2.connect() as conn:
        tables = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        indexes = {
            row["name"]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            ).fetchall()
        }

    assert {"runs", "alerts"}.issubset(tables)
    assert {
        "idx_alerts_technique",
        "idx_alerts_severity",
        "idx_alerts_source_ip",
        "idx_alerts_timestamp",
        "idx_alerts_run",
    }.issubset(indexes)
    db1.close()
    db2.close()


def test_insert_and_get_alert_round_trip(tmp_path: Path) -> None:
    with Database(tmp_path / "roundtrip.db") as db:
        run_id = db.insert_run("auth", "/var/log/auth.log")
        ts = datetime(2026, 12, 17, 15, 30, 45, tzinfo=UTC)
        original = _make_alert(
            rule_id="T1110-bruteforce",
            technique_id="T1110",
            tactic="Credential Access",
            severity=Severity.CRITICAL,
            source_ip="185.220.101.42",
            timestamp=ts,
            count=15,
            evidence={"failure_count": 15, "escalation": True, "usernames": ["deploy", "root"]},
            raw_evidence=["line 1", "line 2"],
            owasp_ref=None,
        )
        alert_id = db.insert_alert(original, run_id=run_id)
        db.update_run(
            run_id,
            lines_total=21,
            lines_parsed=20,
            lines_skipped=1,
            alerts_created=1,
        )

        loaded = db.get_alert(alert_id)
        assert loaded is not None
        assert loaded.id == alert_id
        assert loaded.run_id == run_id
        assert loaded.rule_id == "T1110-bruteforce"
        assert loaded.technique_id == "T1110"
        assert loaded.tactic == "Credential Access"
        assert loaded.severity == Severity.CRITICAL
        assert loaded.source_ip == "185.220.101.42"
        assert loaded.timestamp == ts
        assert loaded.timestamp.tzinfo == UTC
        assert loaded.count == 15
        assert loaded.evidence == original.evidence
        assert loaded.raw_evidence == ["line 1", "line 2"]
        assert db.get_alert(999999) is None

        runs = db.list_runs()
        assert len(runs) == 1
        assert runs[0]["lines_total"] == 21
        assert runs[0]["alerts_created"] == 1


def test_insert_alerts_batch_100_single_transaction(tmp_path: Path) -> None:
    base = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)
    batch = [
        _make_alert(
            source_ip=f"198.51.100.{(i % 50) + 1}",
            timestamp=base + timedelta(seconds=i),
        )
        for i in range(100)
    ]

    with Database(tmp_path / "batch.db") as db:
        run_id = db.insert_run("web", "access.log")
        ids = db.insert_alerts(batch, run_id=run_id)
        assert len(ids) == 100
        rows, total = db.query_alerts(limit=10)
        assert total == 100
        assert len(rows) == 10


def test_query_alerts_filtering_and_pagination(tmp_path: Path) -> None:
    base = datetime(2026, 12, 17, 9, 0, 0, tzinfo=UTC)
    alerts = [
        _make_alert(
            rule_id="T1110-bruteforce",
            technique_id="T1110",
            tactic="Credential Access",
            severity=Severity.CRITICAL,
            source_ip="185.220.101.42",
            timestamp=base + timedelta(minutes=1),
        ),
        _make_alert(
            rule_id="T1110-bruteforce",
            technique_id="T1110",
            tactic="Credential Access",
            severity=Severity.HIGH,
            source_ip="203.0.113.9",
            timestamp=base + timedelta(minutes=2),
        ),
        _make_alert(
            rule_id="T1190-sqli",
            technique_id="T1190",
            tactic="Initial Access",
            severity=Severity.HIGH,
            source_ip="45.155.205.91",
            timestamp=base + timedelta(minutes=3),
        ),
        _make_alert(
            rule_id="T1190-sqli",
            technique_id="T1190",
            tactic="Initial Access",
            severity=Severity.MEDIUM,
            source_ip="45.155.205.91",
            timestamp=base + timedelta(minutes=4),
        ),
        _make_alert(
            rule_id="T1190-sqli",
            technique_id="T1190",
            tactic="Initial Access",
            severity=Severity.HIGH,
            source_ip="91.240.118.172",
            timestamp=base + timedelta(minutes=5),
        ),
    ]

    with Database(tmp_path / "query.db") as db:
        db.insert_alerts(alerts)

        t1190_rows, t1190_total = db.query_alerts(technique="T1190")
        assert t1190_total == 3
        assert len(t1190_rows) == 3

        high_rows, high_total = db.query_alerts(severity="high")
        assert high_total == 3
        assert all(r.severity == Severity.HIGH for r in high_rows)

        ip_rows, ip_total = db.query_alerts(source_ip="45.155.205.91")
        assert ip_total == 2
        assert all(r.source_ip == "45.155.205.91" for r in ip_rows)

        page1, total1 = db.query_alerts(limit=2, offset=0)
        page2, total2 = db.query_alerts(limit=2, offset=2)
        assert total1 == total2 == 5
        assert len(page1) == 2
        assert len(page2) == 2
        assert {a.id for a in page1}.isdisjoint({a.id for a in page2})


def test_stats_and_mitre_coverage_match_seeded_data(tmp_path: Path) -> None:
    base = datetime(2026, 12, 17, 8, 0, 0, tzinfo=UTC)
    seeded: list[Alert] = []
    # Create 12 distinct IPs so top_source_ips limit=10 is exercised too
    for idx in range(12):
        repeats = 3 if idx == 0 else (2 if idx == 1 else 1)
        for rep in range(repeats):
            seeded.append(
                _make_alert(
                    rule_id="T1190-sqli",
                    technique_id="T1190",
                    tactic="Initial Access",
                    severity=Severity.HIGH,
                    source_ip=f"198.51.100.{idx + 1}",
                    timestamp=base + timedelta(seconds=idx * 10 + rep),
                )
            )
    seeded.append(
        _make_alert(
            rule_id="T1110-bruteforce",
            technique_id="T1110",
            tactic="Credential Access",
            severity=Severity.CRITICAL,
            source_ip="185.220.101.42",
            timestamp=base + timedelta(minutes=5),
            owasp_ref=None,
        )
    )

    with Database(tmp_path / "stats.db") as db:
        db.insert_alerts(seeded)
        summary = db.stats()
        assert summary["total_alerts"] == 16
        assert summary["by_severity"]["high"] == 15
        assert summary["by_severity"]["critical"] == 1
        assert summary["by_severity"]["low"] == 0
        assert summary["by_technique"] == {"T1190": 15, "T1110": 1}
        assert len(summary["top_source_ips"]) == 10
        assert summary["top_source_ips"][0] == {"source_ip": "198.51.100.1", "count": 3}
        assert summary["top_source_ips"][1] == {"source_ip": "198.51.100.2", "count": 2}

        coverage = db.mitre_coverage()
        assert coverage == [
            {
                "technique_id": "T1190",
                "tactic": "Initial Access",
                "rule_id": "T1190-sqli",
                "alert_count": 15,
            },
            {
                "technique_id": "T1110",
                "tactic": "Credential Access",
                "rule_id": "T1110-bruteforce",
                "alert_count": 1,
            },
        ]


def test_foreign_key_rejects_missing_run_id(tmp_path: Path) -> None:
    with Database(tmp_path / "fk.db") as db:
        alert = _make_alert()
        with pytest.raises(sqlite3.IntegrityError):
            db.insert_alert(alert, run_id=99999)


def test_parameterized_query_sql_injection_safety(tmp_path: Path) -> None:
    malicious_ip = "'; DROP TABLE alerts; --"
    alert = _make_alert(source_ip=malicious_ip)

    with Database(tmp_path / "sqli_safe.db") as db:
        inserted_id = db.insert_alert(alert)
        rows, total = db.query_alerts(source_ip=malicious_ip)
        assert total == 1
        assert len(rows) == 1
        assert rows[0].id == inserted_id
        assert rows[0].source_ip == malicious_ip

        # Verify alerts table still intact
        all_rows, all_total = db.query_alerts()
        assert all_total == 1
        assert len(all_rows) == 1


def test_connection_sqlite_limits_configured(tmp_path: Path) -> None:
    with Database(tmp_path / "limits.db", max_length=524_288, max_sql_length=32_768) as db:
        conn = db.connect()
        try:
            assert conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == 524_288
            assert conn.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH) == 32_768
        finally:
            conn.close()

    with Database(":memory:") as mem_db:
        conn = mem_db.connect()
        try:
            assert conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH) == DEFAULT_SQLITE_LIMIT_LENGTH
            assert (
                conn.getlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH)
                == DEFAULT_SQLITE_LIMIT_SQL_LENGTH
            )
        finally:
            conn.close()
