"""SQLite persistence layer for LogSentinel alerts and analysis runs."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from logsentinel.models import Alert, AlertStatus, Severity

DEFAULT_SQLITE_LIMIT_LENGTH = 1_000_000
DEFAULT_SQLITE_LIMIT_SQL_LENGTH = 100_000

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at     TEXT NOT NULL,
    finished_at    TEXT,
    source         TEXT NOT NULL,
    path           TEXT NOT NULL,
    lines_total    INTEGER NOT NULL DEFAULT 0,
    lines_parsed   INTEGER NOT NULL DEFAULT 0,
    lines_skipped  INTEGER NOT NULL DEFAULT 0,
    alerts_created INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id      TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    tactic       TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    source_ip    TEXT NOT NULL,
    timestamp    TEXT NOT NULL,
    evidence     TEXT NOT NULL,
    raw_evidence TEXT NOT NULL,
    count        INTEGER NOT NULL DEFAULT 1,
    run_id       INTEGER REFERENCES runs(id),
    owasp_ref    TEXT,
    status       TEXT NOT NULL DEFAULT 'open'
                 CHECK(status IN ('open', 'acknowledged', 'resolved', 'false_positive'))
);

CREATE INDEX IF NOT EXISTS idx_alerts_technique ON alerts(technique_id);
CREATE INDEX IF NOT EXISTS idx_alerts_severity  ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_run       ON alerts(run_id);
"""


def _to_utc_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC).isoformat()
    return dt.astimezone(UTC).isoformat()


def _from_utc_iso(raw: str) -> datetime:
    parsed = datetime.fromisoformat(raw)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _row_to_alert(row: sqlite3.Row) -> Alert:
    evidence = json.loads(row["evidence"])
    raw_evidence = json.loads(row["raw_evidence"])
    return Alert(
        id=row["id"],
        rule_id=row["rule_id"],
        technique_id=row["technique_id"],
        tactic=row["tactic"],
        owasp_ref=row["owasp_ref"],
        severity=Severity(row["severity"]),
        source_ip=row["source_ip"],
        timestamp=_from_utc_iso(row["timestamp"]),
        evidence=evidence,
        raw_evidence=raw_evidence,
        count=row["count"],
        status=AlertStatus(row["status"]),
        run_id=row["run_id"],
    )


class Database:
    """Parameterized SQLite storage for LogSentinel alerts and ingestion runs.

    Concurrency model: file-backed databases open one configured connection per
    operation/request (safe across FastAPI worker threads without cross-thread
    connection sharing). In-memory (`:memory:`) databases retain a single
    connection guarded by an RLock.
    """

    def __init__(
        self,
        path: str | Path = "logsentinel.db",
        *,
        max_length: int = DEFAULT_SQLITE_LIMIT_LENGTH,
        max_sql_length: int = DEFAULT_SQLITE_LIMIT_SQL_LENGTH,
    ) -> None:
        self.path = str(path)
        self.max_length = max_length
        self.max_sql_length = max_sql_length
        self._is_memory = self.path == ":memory:" or self.path.startswith("file::memory:")
        self._lock = threading.RLock()
        self._memory_conn: sqlite3.Connection | None = None

        if not self._is_memory:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)

        self._init_schema()

    def __enter__(self) -> Database:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def connect(self) -> sqlite3.Connection:
        """Create and configure a new SQLite connection with defense-in-depth limits."""
        conn = sqlite3.connect(
            self.path,
            timeout=30.0,
            check_same_thread=not self._is_memory,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        if not self._is_memory:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
        conn.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, self.max_length)
        conn.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, self.max_sql_length)
        return conn

    @contextmanager
    def _session(self) -> Iterator[sqlite3.Connection]:
        if self._is_memory:
            with self._lock:
                if self._memory_conn is None:
                    self._memory_conn = self.connect()
                try:
                    yield self._memory_conn
                    self._memory_conn.commit()
                except Exception:
                    self._memory_conn.rollback()
                    raise
        else:
            conn = self.connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def _init_schema(self) -> None:
        with self._session() as conn:
            conn.executescript(_SCHEMA_SQL)

    def close(self) -> None:
        """Close any held connection (relevant for in-memory databases)."""
        with self._lock:
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    def insert_run(
        self,
        source: str,
        path: str | Path,
        *,
        started_at: datetime | None = None,
    ) -> int:
        """Insert a new ingestion run row and return its integer primary key."""
        ts = started_at or datetime.now(tz=UTC)
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO runs (started_at, source, path)
                VALUES (?, ?, ?)
                """,
                (_to_utc_iso(ts), source.strip().lower(), str(path)),
            )
            if cur.lastrowid is None:
                raise RuntimeError("Failed to obtain inserted run id")
            return int(cur.lastrowid)

    def update_run(
        self,
        run_id: int,
        *,
        finished_at: datetime | None = None,
        lines_total: int = 0,
        lines_parsed: int = 0,
        lines_skipped: int = 0,
        alerts_created: int = 0,
    ) -> None:
        """Update an existing ingestion run with completion timestamp and counters."""
        done_ts = finished_at or datetime.now(tz=UTC)
        with self._session() as conn:
            cur = conn.execute(
                """
                UPDATE runs
                SET finished_at = ?,
                    lines_total = ?,
                    lines_parsed = ?,
                    lines_skipped = ?,
                    alerts_created = ?
                WHERE id = ?
                """,
                (
                    _to_utc_iso(done_ts),
                    lines_total,
                    lines_parsed,
                    lines_skipped,
                    alerts_created,
                    run_id,
                ),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Run id {run_id} not found")

    def list_runs(self, *, limit: int = 50, offset: int = 0) -> list[dict[str, Any]]:
        """Return recent ingestion runs ordered newest-first."""
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT id, started_at, finished_at, source, path,
                       lines_total, lines_parsed, lines_skipped, alerts_created
                FROM runs
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _alert_params(alert: Alert, run_id: int | None) -> tuple[Any, ...]:
        effective_run_id = (
            run_id
            if run_id is not None
            else (alert.run_id if isinstance(alert.run_id, int) else None)
        )
        return (
            alert.rule_id,
            alert.technique_id,
            alert.tactic,
            alert.severity.value,
            alert.source_ip,
            _to_utc_iso(alert.timestamp),
            json.dumps(alert.evidence, default=str),
            json.dumps(alert.raw_evidence),
            alert.count,
            effective_run_id,
            alert.owasp_ref,
            alert.status.value,
        )

    def insert_alert(self, alert: Alert, run_id: int | None = None) -> int:
        """Insert a single Alert and return its persisted integer id."""
        with self._session() as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    rule_id, technique_id, tactic, severity, source_ip,
                    timestamp, evidence, raw_evidence, count, run_id,
                    owasp_ref, status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                self._alert_params(alert, run_id),
            )
            if cur.lastrowid is None:
                raise RuntimeError("Failed to obtain inserted alert id")
            return int(cur.lastrowid)

    def insert_alerts(
        self,
        alerts: Iterable[Alert],
        run_id: int | None = None,
    ) -> list[int]:
        """Batch-insert alerts in a single transaction and return their ids."""
        inserted_ids: list[int] = []
        sql = """
            INSERT INTO alerts (
                rule_id, technique_id, tactic, severity, source_ip,
                timestamp, evidence, raw_evidence, count, run_id,
                owasp_ref, status
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            RETURNING id
        """
        with self._session() as conn:
            for alert in alerts:
                row = conn.execute(sql, self._alert_params(alert, run_id)).fetchone()
                if row is None:
                    raise RuntimeError("Failed to obtain inserted alert id")
                inserted_ids.append(int(row["id"]))
        return inserted_ids

    def get_alert(self, alert_id: int) -> Alert | None:
        """Fetch one persisted Alert by integer primary key, or None."""
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT id, rule_id, technique_id, tactic, severity, source_ip,
                       timestamp, evidence, raw_evidence, count, run_id,
                       owasp_ref, status
                FROM alerts
                WHERE id = ?
                """,
                (alert_id,),
            ).fetchone()
        if row is None:
            return None
        return _row_to_alert(row)

    def query_alerts(
        self,
        *,
        technique: str | None = None,
        severity: str | Severity | None = None,
        source_ip: str | None = None,
        run_id: int | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> tuple[list[Alert], int]:
        """Query persisted alerts with optional filters and pagination."""
        if limit < 1:
            raise ValueError("limit must be >= 1")
        if offset < 0:
            raise ValueError("offset must be >= 0")

        clauses: list[str] = []
        params: list[Any] = []

        if technique is not None and technique.strip():
            clauses.append("technique_id = ?")
            params.append(technique.strip().upper())

        if severity is not None:
            sev_val = severity.value if isinstance(severity, Severity) else severity.strip().lower()
            if sev_val:
                clauses.append("severity = ?")
                params.append(sev_val)

        if source_ip is not None and source_ip.strip():
            clauses.append("source_ip = ?")
            params.append(source_ip.strip())

        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self._session() as conn:
            total_row = conn.execute(
                f"SELECT COUNT(*) AS total FROM alerts {where_sql}",  # noqa: S608
                params,
            ).fetchone()
            total = int(total_row["total"]) if total_row is not None else 0

            rows = conn.execute(
                f"""
                SELECT id, rule_id, technique_id, tactic, severity, source_ip,
                       timestamp, evidence, raw_evidence, count, run_id,
                       owasp_ref, status
                FROM alerts
                {where_sql}
                ORDER BY timestamp DESC, id DESC
                LIMIT ? OFFSET ?
                """,  # noqa: S608
                [*params, limit, offset],
            ).fetchall()

        return [_row_to_alert(row) for row in rows], total

    def stats(self) -> dict[str, Any]:
        """Compute aggregate alert statistics directly from persisted rows."""
        by_severity: dict[str, int] = {sev.value: 0 for sev in Severity}
        by_technique: dict[str, int] = {}
        top_ips: list[dict[str, Any]] = []

        with self._session() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS total FROM alerts").fetchone()
            total = int(total_row["total"]) if total_row is not None else 0

            for row in conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ):
                by_severity[row["severity"]] = int(row["cnt"])

            for row in conn.execute(
                """
                SELECT technique_id, COUNT(*) AS cnt
                FROM alerts
                GROUP BY technique_id
                ORDER BY cnt DESC, technique_id ASC
                """
            ):
                by_technique[row["technique_id"]] = int(row["cnt"])

            for row in conn.execute(
                """
                SELECT source_ip, COUNT(*) AS cnt
                FROM alerts
                GROUP BY source_ip
                ORDER BY cnt DESC, source_ip ASC
                LIMIT 10
                """
            ):
                top_ips.append({"source_ip": row["source_ip"], "count": int(row["cnt"])})

        return {
            "total_alerts": total,
            "by_severity": by_severity,
            "by_technique": by_technique,
            "top_source_ips": top_ips,
        }

    def mitre_coverage(self) -> list[dict[str, Any]]:
        """Aggregate MITRE ATT&CK coverage summary directly from stored alerts."""
        with self._session() as conn:
            rows = conn.execute(
                """
                SELECT technique_id, tactic, rule_id, COUNT(*) AS alert_count
                FROM alerts
                GROUP BY technique_id, tactic, rule_id
                ORDER BY alert_count DESC, technique_id ASC, rule_id ASC
                """
            ).fetchall()
        return [
            {
                "technique_id": row["technique_id"],
                "tactic": row["tactic"],
                "rule_id": row["rule_id"],
                "alert_count": int(row["alert_count"]),
            }
            for row in rows
        ]
