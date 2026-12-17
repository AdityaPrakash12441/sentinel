"""FastAPI routes and typed Pydantic response models for LogSentinel."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import AsyncIterator
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException, Path as FastAPIPath, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from logsentinel.config import Settings
from logsentinel.models import Alert, AlertStatus, Severity
from logsentinel.parsers import ParserError
from logsentinel.pipeline import analyze_log_file
from logsentinel.storage import Database

logger = logging.getLogger("logsentinel.api")

router = APIRouter()


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"


class AlertResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    rule_id: str
    technique_id: str
    tactic: str
    owasp_ref: str | None = None
    severity: Severity
    source_ip: str
    timestamp: datetime
    count: int
    status: AlertStatus
    run_id: int | None = None
    evidence: dict[str, Any]
    raw_evidence: list[str]

    @classmethod
    def from_alert(cls, alert: Alert) -> AlertResponse:
        return cls(
            id=alert.id,
            rule_id=alert.rule_id,
            technique_id=alert.technique_id,
            tactic=alert.tactic,
            owasp_ref=alert.owasp_ref,
            severity=alert.severity,
            source_ip=alert.source_ip,
            timestamp=alert.timestamp,
            count=alert.count,
            status=alert.status,
            run_id=alert.run_id if isinstance(alert.run_id, int) else None,
            evidence=alert.evidence,
            raw_evidence=alert.raw_evidence,
        )


class AlertListResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[AlertResponse]
    total: int
    next_offset: int | None


class TopIpResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_ip: str
    count: int


class RunSummaryResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: int
    started_at: str
    finished_at: str | None
    source: str
    path: str
    lines_total: int
    lines_parsed: int
    lines_skipped: int
    alerts_created: int


class StatsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_alerts: int
    by_severity: dict[str, int]
    by_technique: dict[str, int]
    top_source_ips: list[TopIpResponse]
    runs: list[RunSummaryResponse]


class MitreCoverageItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    technique_id: str
    tactic: str
    rule_id: str
    alert_count: int


class MitreCoverageResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[MitreCoverageItem]
    total_techniques: int


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=4096)
    source: Literal["auth", "web"] | None = None

    @field_validator("path")
    @classmethod
    def _reject_null_bytes(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or "\x00" in cleaned:
            raise ValueError("path must be a non-empty valid file path")
        return cleaned


class RunExecutionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: int
    source: str
    path: str
    started_at: datetime
    finished_at: datetime
    lines_total: int
    lines_parsed: int
    lines_skipped: int
    lines_malformed: int
    alerts_created: int


def _get_db(request: Request) -> Database:
    return request.app.state.db


def _get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _get_max_alert_id(db: Database) -> int:
    with db.connect() as conn:
        row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM alerts").fetchone()
    return int(row["max_id"]) if row is not None else 0


def _fetch_alerts_after(db: Database, last_id: int) -> list[Alert]:
    with db.connect() as conn:
        rows = conn.execute(
            """
            SELECT id, rule_id, technique_id, tactic, severity, source_ip,
                   timestamp, evidence, raw_evidence, count, run_id,
                   owasp_ref, status
            FROM alerts
            WHERE id > ?
            ORDER BY id ASC
            LIMIT 100
            """,
            (last_id,),
        ).fetchall()
    alerts: list[Alert] = []
    for row in rows:
        alerts.append(
            Alert(
                id=row["id"],
                rule_id=row["rule_id"],
                technique_id=row["technique_id"],
                tactic=row["tactic"],
                owasp_ref=row["owasp_ref"],
                severity=Severity(row["severity"]),
                source_ip=row["source_ip"],
                timestamp=datetime.fromisoformat(row["timestamp"]),
                evidence=json.loads(row["evidence"]),
                raw_evidence=json.loads(row["raw_evidence"]),
                count=row["count"],
                status=AlertStatus(row["status"]),
                run_id=row["run_id"],
            )
        )
    return alerts


@router.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    """Liveness probe."""
    return HealthResponse(status="ok")


@router.get("/alerts/stream", tags=["alerts"])
async def stream_alerts(
    request: Request,
    last_id: int | None = Query(default=None, ge=0),
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    poll_interval: float = Query(default=0.25, ge=0.05, le=10.0),
    timeout_seconds: float | None = Query(default=None, gt=0.0, le=300.0),
    max_events: int | None = Query(default=None, ge=1, le=1000),
) -> StreamingResponse:
    """Server-Sent Events stream pushing newly persisted alerts as JSON."""
    db = _get_db(request)

    cursor_id = last_id
    if cursor_id is None and last_event_id and last_event_id.isdigit():
        cursor_id = int(last_event_id)
    if cursor_id is None:
        cursor_id = await asyncio.to_thread(_get_max_alert_id, db)

    async def _event_stream() -> AsyncIterator[str]:
        nonlocal cursor_id
        yield ": heartbeat\n\n"

        started = time.monotonic()
        last_heartbeat = started
        sent_events = 0

        while True:
            if await request.is_disconnected():
                break

            new_alerts = await asyncio.to_thread(_fetch_alerts_after, db, cursor_id)
            for alert in new_alerts:
                if alert.id is not None:
                    cursor_id = alert.id
                payload = AlertResponse.from_alert(alert).model_dump_json()
                yield f"id: {cursor_id}\nevent: alert\ndata: {payload}\n\n"
                sent_events += 1
                if max_events is not None and sent_events >= max_events:
                    return

            now = time.monotonic()
            if timeout_seconds is not None and (now - started) >= timeout_seconds:
                return

            if (now - last_heartbeat) >= 15.0:
                yield ": heartbeat\n\n"
                last_heartbeat = now

            await asyncio.sleep(poll_interval)

    return StreamingResponse(
        _event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/alerts", response_model=AlertListResponse, tags=["alerts"])
def list_alerts(
    request: Request,
    technique: str | None = Query(default=None),
    severity: Severity | None = Query(default=None),
    source_ip: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> AlertListResponse:
    """List persisted alerts with optional filters and bounded pagination (limit <= 500)."""
    db = _get_db(request)
    rows, total = db.query_alerts(
        technique=technique,
        severity=severity,
        source_ip=source_ip,
        limit=limit,
        offset=offset,
    )
    items = [AlertResponse.from_alert(a) for a in rows]
    next_offset = offset + len(items) if (offset + len(items)) < total else None
    return AlertListResponse(items=items, total=total, next_offset=next_offset)


@router.get("/alerts/{alert_id}", response_model=AlertResponse, tags=["alerts"])
def get_alert(
    request: Request,
    alert_id: int = FastAPIPath(ge=1),
) -> AlertResponse:
    """Fetch a single persisted alert with full evidence and raw log lines."""
    db = _get_db(request)
    alert = db.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    return AlertResponse.from_alert(alert)


@router.get("/stats", response_model=StatsResponse, tags=["analytics"])
def get_stats(request: Request) -> StatsResponse:
    """Return aggregate alert counts, top source IPs, and recent ingestion runs."""
    db = _get_db(request)
    agg = db.stats()
    runs = db.list_runs(limit=25, offset=0)
    return StatsResponse(
        total_alerts=agg["total_alerts"],
        by_severity=agg["by_severity"],
        by_technique=agg["by_technique"],
        top_source_ips=[TopIpResponse(**item) for item in agg["top_source_ips"]],
        runs=[RunSummaryResponse(**run) for run in runs],
    )


@router.get("/mitre", response_model=MitreCoverageResponse, tags=["analytics"])
def get_mitre_coverage(request: Request) -> MitreCoverageResponse:
    """Return MITRE ATT&CK technique coverage aggregated directly from stored alerts."""
    db = _get_db(request)
    rows = db.mitre_coverage()
    items = [MitreCoverageItem(**row) for row in rows]
    return MitreCoverageResponse(items=items, total_techniques=len(items))


@router.post("/run", response_model=RunExecutionResponse, tags=["ingestion"])
def trigger_run(request: Request, body: RunRequest) -> RunExecutionResponse:
    """Validate path against allowed_roots and execute parse -> detect -> store."""
    settings = _get_settings(request)
    db = _get_db(request)

    candidate = Path(body.path).resolve()
    allowed_roots = [root.resolve() for root in settings.api.allowed_roots]
    if not any(candidate.is_relative_to(root) for root in allowed_roots):
        logger.warning("Rejected /run path outside allowed_roots: %s", candidate)
        raise HTTPException(
            status_code=403,
            detail="Target path is outside configured allowed_roots",
        )

    if not candidate.is_file():
        raise HTTPException(
            status_code=400,
            detail="Target path does not exist or is not a regular file",
        )

    try:
        result = analyze_log_file(
            candidate,
            db=db,
            settings=settings,
            source_type=body.source,
        )
    except ParserError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return RunExecutionResponse(
        run_id=result.run_id,
        source=result.source,
        path=result.path,
        started_at=result.started_at,
        finished_at=result.finished_at,
        lines_total=result.lines_total,
        lines_parsed=result.lines_parsed,
        lines_skipped=result.lines_skipped,
        lines_malformed=result.lines_malformed,
        alerts_created=result.alerts_created,
    )
