"""Domain models for LogSentinel events, alerts, incidents, and ingestion runs."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _ensure_utc(value: datetime) -> datetime:
    """Normalize datetimes to timezone-aware UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _normalize_ip_value(value: str) -> str:
    """Validate and canonicalize an IPv4 or IPv6 address."""
    cleaned = value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return str(ipaddress.ip_address(cleaned))


class Severity(StrEnum):
    """Alert and incident severity levels aligned with triage priority."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        """Numeric severity rank for comparison and escalation."""
        ranks = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return ranks[self]


class EventOutcome(StrEnum):
    """Normalized outcome of a parsed log event."""

    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class AlertStatus(StrEnum):
    """Analyst triage state for persisted alerts."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class LogEvent(BaseModel):
    """Normalized event emitted by any pluggable LogSentinel parser."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timestamp: datetime
    source_type: str = Field(min_length=1, max_length=64)
    source_ip: str | None = None
    raw_line: str
    fields: dict[str, Any] = Field(default_factory=dict)
    source_file: str = Field(default="<stream>", min_length=1)
    line_number: int = Field(default=1, ge=1)
    event_type: str = Field(default="log_event", min_length=1, max_length=64)
    outcome: EventOutcome = EventOutcome.UNKNOWN
    username: str | None = None
    http_method: str | None = None
    request_uri: str | None = None
    status_code: int | None = Field(default=None, ge=100, le=599)
    user_agent: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("source_type", "event_type")
    @classmethod
    def _normalize_slug(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("source_ip")
    @classmethod
    def _validate_optional_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or cleaned == "-":
            return None
        return _normalize_ip_value(cleaned)


class Alert(BaseModel):
    """First-class security detection alert with MITRE ATT&CK attribution."""

    model_config = ConfigDict(extra="forbid")

    id: int | None = None
    alert_id: str = ""
    fingerprint: str = ""
    rule_id: str = Field(min_length=1)
    rule_name: str = ""
    technique_id: str = Field(min_length=1)
    tactic: str = Field(min_length=1)
    owasp_ref: str | None = None
    severity: Severity
    source_ip: str = Field(min_length=1)
    timestamp: datetime
    title: str = ""
    description: str = ""
    evidence: dict[str, Any] = Field(default_factory=dict)
    raw_evidence: list[str] = Field(default_factory=list)
    count: int = Field(default=1, ge=1)
    source_type: str = ""
    source_file: str = "<stream>"
    status: AlertStatus = AlertStatus.OPEN
    run_id: int | str | None = None

    @field_validator("timestamp")
    @classmethod
    def _validate_timestamp(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("source_ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        try:
            return _normalize_ip_value(value)
        except ValueError:
            cleaned = value.strip()
            if not cleaned:
                raise ValueError("source_ip cannot be empty") from None
            return cleaned

    @field_validator("technique_id")
    @classmethod
    def _normalize_technique(cls, value: str) -> str:
        return value.strip().upper()

    @field_validator("source_type")
    @classmethod
    def _normalize_source_type(cls, value: str) -> str:
        return value.strip().lower()

    @model_validator(mode="after")
    def _populate_deterministic_ids(self) -> Alert:
        if not self.rule_name:
            self.rule_name = self.rule_id
        if not self.title:
            self.title = f"{self.technique_id} ({self.rule_id}) from {self.source_ip}"
        if not self.description:
            self.description = f"{self.tactic}: {self.rule_name} triggered for {self.source_ip}"
        if not self.fingerprint:
            canonical = json.dumps(
                {
                    "rule_id": self.rule_id,
                    "technique_id": self.technique_id,
                    "source_ip": self.source_ip,
                    "timestamp": self.timestamp.isoformat(),
                    "source_file": self.source_file,
                    "evidence": self.evidence,
                },
                sort_keys=True,
                default=str,
            )
            self.fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if not self.alert_id:
            self.alert_id = f"alt_{self.fingerprint[:16]}"
        return self


class Incident(BaseModel):
    """Correlated group of alerts sharing a source IP or attack sequence."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(min_length=1)
    source_ip: str
    severity: Severity
    alert_ids: list[str] = Field(min_length=1)
    techniques: list[str] = Field(min_length=1)
    tactics: list[str] = Field(min_length=1)
    first_seen: datetime
    last_seen: datetime
    summary: str = Field(min_length=1)

    @field_validator("source_ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return _normalize_ip_value(value)

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @model_validator(mode="after")
    def _validate_time_order(self) -> Incident:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must be greater than or equal to first_seen")
        return self


class IngestionRun(BaseModel):
    """Audit record of a single batch log ingestion and detection pass."""

    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(min_length=1)
    source_file: str = Field(min_length=1)
    source_type: str = Field(min_length=1)
    file_sha256: str = Field(min_length=1)
    lines_total: int = Field(ge=0)
    lines_parsed: int = Field(ge=0)
    lines_malformed: int = Field(ge=0)
    alerts_generated: int = Field(ge=0)
    started_at: datetime
    completed_at: datetime
    duration_ms: float = Field(ge=0.0)

    @field_validator("started_at", "completed_at")
    @classmethod
    def _validate_timestamps(cls, value: datetime) -> datetime:
        return _ensure_utc(value)

    @field_validator("source_type")
    @classmethod
    def _normalize_source_type(cls, value: str) -> str:
        return value.strip().lower()

    @model_validator(mode="after")
    def _validate_counts(self) -> IngestionRun:
        if self.lines_parsed + self.lines_malformed > self.lines_total:
            raise ValueError("lines_parsed + lines_malformed cannot exceed lines_total")
        if self.completed_at < self.started_at:
            raise ValueError("completed_at must be greater than or equal to started_at")
        return self
