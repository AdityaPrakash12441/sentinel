"""Declarative TOML rule engine for streaming security detection."""

from __future__ import annotations

import logging
import re
import tomllib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from logsentinel.detection.utils import (
    SlidingWindowTracker,
    WindowEntry,
    normalize_ip,
    normalize_uri,
)
from logsentinel.models import Alert, LogEvent, Severity

logger = logging.getLogger("logsentinel.detection")

MAX_RAW_EVIDENCE_LINES = 25
PRUNE_INTERVAL_EVENTS = 5_000


class RuleLoadError(RuntimeError):
    """Raised when a TOML detection rule file is missing, invalid, or malformed."""


class RuleDefinition(BaseModel):
    """Validated declarative TOML rule schema."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(min_length=1)
    name: str = ""
    technique_id: str = Field(min_length=1)
    tactic: str = Field(min_length=1)
    severity: Severity
    owasp: str | None = None
    source_types: list[str] = Field(min_length=1)
    description: str = ""
    params: dict[str, Any]

    @field_validator("source_types")
    @classmethod
    def _normalize_sources(cls, values: list[str]) -> list[str]:
        normalized = [v.strip().lower() for v in values if v.strip()]
        if not normalized:
            raise ValueError("source_types must contain at least one non-empty source")
        return normalized


@dataclass(slots=True)
class _CompiledSqliRule:
    definition: RuleDefinition
    patterns: list[tuple[str, re.Pattern[str]]]


@dataclass(slots=True)
class _CompiledBruteForceRule:
    definition: RuleDefinition
    threshold: int
    window_seconds: int
    event_kinds: set[str]
    success_kinds: set[str]
    escalation_severity: Severity


@dataclass(slots=True)
class _BurstState:
    rule: _CompiledBruteForceRule
    source_ip: str
    source_file: str
    first_seen: datetime
    last_seen: datetime
    count: int
    usernames: set[str] = field(default_factory=set)
    raw_evidence: list[str] = field(default_factory=list)
    escalation: bool = False
    severity: Severity = Severity.HIGH
    compromised_user: str | None = None
    compromise_ip: str | None = None
    compromise_timestamp: datetime | None = None

    def to_alert(self) -> Alert:
        rule_def = self.rule.definition
        usernames_sorted = sorted(self.usernames)
        evidence: dict[str, Any] = {
            "failure_count": self.count,
            "window_seconds": self.rule.window_seconds,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "usernames": usernames_sorted,
            "escalation": self.escalation,
        }
        if self.escalation:
            evidence["compromised_user"] = self.compromised_user
            evidence["compromise_ip"] = self.compromise_ip
            if self.compromise_timestamp is not None:
                evidence["compromise_timestamp"] = self.compromise_timestamp.isoformat()

        title = (
            f"Credential compromise following brute force from {self.source_ip}"
            if self.escalation
            else f"SSH brute force detected from {self.source_ip}"
        )
        description = (
            f"{self.count} failed auth attempts from {self.source_ip} "
            f"between {self.first_seen.isoformat()} and {self.last_seen.isoformat()}"
        )
        if self.escalation:
            description += f", followed by successful login for user '{self.compromised_user}'"

        return Alert(
            rule_id=rule_def.id,
            rule_name=rule_def.name or rule_def.id,
            technique_id=rule_def.technique_id,
            tactic=rule_def.tactic,
            owasp_ref=rule_def.owasp,
            severity=self.severity,
            source_ip=self.source_ip,
            timestamp=self.last_seen,
            title=title,
            description=description,
            evidence=evidence,
            raw_evidence=list(self.raw_evidence),
            count=self.count,
            source_type=rule_def.source_types[0],
            source_file=self.source_file,
        )


class DetectionEngine:
    """Loads declarative TOML rules and evaluates streaming LogEvent iterables."""

    def __init__(
        self,
        rules_dir: Path | str | None = None,
        *,
        brute_force_enabled: bool = True,
        brute_force_threshold: int | None = None,
        brute_force_window_seconds: int | None = None,
        escalate_on_success: bool = True,
        sqli_enabled: bool = True,
    ) -> None:
        default_dir = Path(__file__).resolve().parent / "rules"
        if rules_dir is None:
            self.rules_dir = default_dir
        else:
            candidate_dir = Path(rules_dir)
            if not candidate_dir.is_dir() and not candidate_dir.is_absolute():
                repo_relative = Path(__file__).resolve().parent.parent.parent / candidate_dir
                if repo_relative.is_dir():
                    candidate_dir = repo_relative
            self.rules_dir = candidate_dir
        self._brute_force_enabled = brute_force_enabled
        self._brute_force_threshold = brute_force_threshold
        self._brute_force_window_seconds = brute_force_window_seconds
        self._escalate_on_success = escalate_on_success
        self._sqli_enabled = sqli_enabled

        self._bf_rules: list[_CompiledBruteForceRule] = []
        self._sqli_rules: list[_CompiledSqliRule] = []
        self._load_rules()

    @property
    def rules(self) -> list[RuleDefinition]:
        """Return loaded rule definitions in deterministic order."""
        return [
            *[r.definition for r in self._bf_rules],
            *[r.definition for r in self._sqli_rules],
        ]

    def _load_rules(self) -> None:
        if not self.rules_dir.is_dir():
            raise RuleLoadError(f"Detection rules directory not found: {self.rules_dir}")

        rule_files = sorted(self.rules_dir.glob("*.toml"))
        if not rule_files:
            raise RuleLoadError(f"No .toml rule files found in {self.rules_dir}")

        for path in rule_files:
            try:
                with path.open("rb") as handle:
                    raw = tomllib.load(handle)
            except (OSError, tomllib.TOMLDecodeError) as exc:
                raise RuleLoadError(f"Failed to parse rule file {path}: {exc}") from exc

            try:
                rule_def = RuleDefinition.model_validate(raw)
            except ValidationError as exc:
                raise RuleLoadError(f"Invalid rule schema in {path}: {exc}") from exc

            params = rule_def.params
            if "signatures" in params:
                if not self._sqli_enabled:
                    continue
                raw_sigs = params.get("signatures")
                if not isinstance(raw_sigs, list) or not raw_sigs:
                    raise RuleLoadError(
                        f"Rule {path} must define a non-empty list in params.signatures"
                    )
                compiled_patterns: list[tuple[str, re.Pattern[str]]] = []
                for sig in raw_sigs:
                    if not isinstance(sig, str) or not sig:
                        raise RuleLoadError(f"Invalid signature entry in {path}: {sig!r}")
                    try:
                        compiled_patterns.append((sig, re.compile(sig, re.IGNORECASE)))
                    except re.error as exc:
                        raise RuleLoadError(
                            f"Invalid regex signature {sig!r} in {path}: {exc}"
                        ) from exc
                self._sqli_rules.append(
                    _CompiledSqliRule(definition=rule_def, patterns=compiled_patterns)
                )
            elif "threshold" in params and "window_seconds" in params:
                if not self._brute_force_enabled:
                    continue
                threshold = (
                    self._brute_force_threshold
                    if self._brute_force_threshold is not None
                    else params.get("threshold")
                )
                window_seconds = (
                    self._brute_force_window_seconds
                    if self._brute_force_window_seconds is not None
                    else params.get("window_seconds")
                )
                if not isinstance(threshold, int) or threshold < 1:
                    raise RuleLoadError(f"Invalid params.threshold in {path}: {threshold!r}")
                if not isinstance(window_seconds, int) or window_seconds < 1:
                    raise RuleLoadError(
                        f"Invalid params.window_seconds in {path}: {window_seconds!r}"
                    )

                raw_kinds = params.get("event_kinds")
                if not isinstance(raw_kinds, list) or not raw_kinds:
                    raise RuleLoadError(
                        f"Rule {path} must define a non-empty params.event_kinds list"
                    )
                event_kinds = {str(k).strip().lower() for k in raw_kinds if str(k).strip()}
                success_kinds = {
                    str(k).strip().lower()
                    for k in params.get(
                        "success_kinds", ["accepted_password", "accepted_publickey"]
                    )
                }
                esc_sev_raw = str(params.get("escalation_severity", "critical")).lower()
                try:
                    esc_severity = Severity(esc_sev_raw)
                except ValueError as exc:
                    raise RuleLoadError(
                        f"Invalid escalation_severity {esc_sev_raw!r} in {path}"
                    ) from exc

                self._bf_rules.append(
                    _CompiledBruteForceRule(
                        definition=rule_def,
                        threshold=threshold,
                        window_seconds=window_seconds,
                        event_kinds=event_kinds,
                        success_kinds=success_kinds,
                        escalation_severity=esc_severity,
                    )
                )
            else:
                raise RuleLoadError(
                    f"Rule {path} params must define either 'signatures' or "
                    "'threshold' + 'window_seconds'"
                )

    def _evaluate_sqli(self, event: LogEvent, rule: _CompiledSqliRule) -> Alert | None:
        raw_uri = event.fields.get("uri") or event.request_uri
        if not isinstance(raw_uri, str) or not raw_uri or not event.source_ip:
            return None

        normalized = normalize_uri(raw_uri)
        matched_signatures = [
            pattern_str
            for pattern_str, regex in rule.patterns
            if regex.search(normalized) is not None
        ]
        if not matched_signatures:
            return None

        method = event.fields.get("method") or event.http_method or "UNKNOWN"
        status = event.fields.get("status") or event.status_code
        rule_def = rule.definition
        norm_ip = normalize_ip(event.source_ip)

        evidence: dict[str, Any] = {
            "signatures": matched_signatures,
            "normalized_uri": normalized,
            "raw_uri": raw_uri,
            "method": method,
            "status": status,
        }
        return Alert(
            rule_id=rule_def.id,
            rule_name=rule_def.name or rule_def.id,
            technique_id=rule_def.technique_id,
            tactic=rule_def.tactic,
            owasp_ref=rule_def.owasp,
            severity=rule_def.severity,
            source_ip=norm_ip,
            timestamp=event.timestamp,
            title=f"SQL injection attempt ({method}) from {norm_ip}",
            description=(
                f"Matched {len(matched_signatures)} SQLi signature(s) in URI "
                f"from {norm_ip}"
            ),
            evidence=evidence,
            raw_evidence=[event.raw_line],
            count=1,
            source_type=event.source_type,
            source_file=event.source_file,
        )

    def process(self, events: Iterable[LogEvent]) -> Iterator[Alert]:
        """Stream events through loaded rules and yield Alerts deterministically."""
        trackers: dict[str, SlidingWindowTracker] = {
            rule.definition.id: SlidingWindowTracker(rule.window_seconds)
            for rule in self._bf_rules
        }
        # Keyed by (rule_id, source_ip)
        active_bursts: dict[tuple[str, str], _BurstState] = {}
        seen_events = 0

        def _flush_expired(reference_ts: datetime) -> list[Alert]:
            expired_keys = [
                key
                for key, burst in active_bursts.items()
                if (reference_ts - burst.last_seen).total_seconds()
                > burst.rule.window_seconds
            ]
            alerts = [active_bursts.pop(key).to_alert() for key in expired_keys]
            alerts.sort(key=lambda a: (a.timestamp, a.source_ip, a.rule_id))
            return alerts

        for event in events:
            seen_events += 1
            for expired_alert in _flush_expired(event.timestamp):
                yield expired_alert

            if seen_events % PRUNE_INTERVAL_EVENTS == 0:
                for tracker in trackers.values():
                    tracker.prune_stale(event.timestamp)

            # Dispatch brute-force rules matching event.source_type
            for bf_rule in self._bf_rules:
                if event.source_type not in bf_rule.definition.source_types:
                    continue
                if not event.source_ip:
                    continue

                rule_id = bf_rule.definition.id
                norm_ip = normalize_ip(event.source_ip)
                event_kind = str(
                    event.fields.get("event_kind") or event.event_type or ""
                ).lower()
                username = event.fields.get("username") or event.username
                burst_key = (rule_id, norm_ip)

                if event_kind in bf_rule.event_kinds:
                    entry = WindowEntry(
                        timestamp=event.timestamp,
                        username=str(username) if username else None,
                        raw_line=event.raw_line,
                        event_kind=event_kind,
                        pid=event.fields.get("pid"),
                        port=event.fields.get("port"),
                        invalid_user_flag=bool(event.fields.get("invalid_user")),
                    )
                    window_entries, deduplicated = trackers[rule_id].add_failure(
                        norm_ip, entry
                    )

                    if burst_key in active_bursts:
                        burst = active_bursts[burst_key]
                        if not deduplicated:
                            burst.count += 1
                            if len(burst.raw_evidence) < MAX_RAW_EVIDENCE_LINES:
                                burst.raw_evidence.append(event.raw_line)
                        if event.timestamp > burst.last_seen:
                            burst.last_seen = event.timestamp
                        if username:
                            burst.usernames.add(str(username))
                    elif len(window_entries) >= bf_rule.threshold:
                        usernames = {
                            item.username for item in window_entries if item.username
                        }
                        active_bursts[burst_key] = _BurstState(
                            rule=bf_rule,
                            source_ip=norm_ip,
                            source_file=event.source_file,
                            first_seen=window_entries[0].timestamp,
                            last_seen=window_entries[-1].timestamp,
                            count=len(window_entries),
                            usernames=usernames,
                            raw_evidence=[
                                item.raw_line
                                for item in window_entries[:MAX_RAW_EVIDENCE_LINES]
                            ],
                            severity=bf_rule.definition.severity,
                        )

                elif (
                    self._escalate_on_success
                    and event_kind in bf_rule.success_kinds
                ):
                    for (b_rule_id, _b_ip), burst in active_bursts.items():
                        if b_rule_id != rule_id:
                            continue
                        if (
                            event.timestamp - burst.last_seen
                        ).total_seconds() > bf_rule.window_seconds:
                            continue
                        same_ip = norm_ip == burst.source_ip
                        same_user = bool(username) and str(username) in burst.usernames
                        if same_ip or same_user:
                            burst.escalation = True
                            burst.severity = bf_rule.escalation_severity
                            burst.compromised_user = str(username) if username else None
                            burst.compromise_ip = norm_ip
                            burst.compromise_timestamp = event.timestamp
                            if len(burst.raw_evidence) < MAX_RAW_EVIDENCE_LINES:
                                burst.raw_evidence.append(event.raw_line)

            # Dispatch SQLi / signature rules matching event.source_type
            for sqli_rule in self._sqli_rules:
                if event.source_type not in sqli_rule.definition.source_types:
                    continue
                alert = self._evaluate_sqli(event, sqli_rule)
                if alert is not None:
                    yield alert

        # Flush remaining open bursts deterministically at end-of-stream
        remaining_alerts = [burst.to_alert() for burst in active_bursts.values()]
        remaining_alerts.sort(key=lambda a: (a.timestamp, a.source_ip, a.rule_id))
        yield from remaining_alerts
