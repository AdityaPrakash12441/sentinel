"""OpenSSH / Linux auth.log parser (BSD syslog and RFC 3339 timestamps)."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from datetime import UTC, datetime

from logsentinel.models import EventOutcome, LogEvent
from logsentinel.parsers.base import BaseParser, MalformedLineError, register_parser

# BSD syslog header: "Dec 17 10:01:02 web-01 sshd[4120]: message"
_BSD_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[A-Za-z0-9_.-]+?)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.+)$"
)

# RFC 3339 / ISO-8601 syslog header (Ubuntu 24.04+ / rsyslog):
# "2026-12-17T10:01:02.123456+00:00 web-01 sshd[4120]: message"
_ISO_SYSLOG_RE = re.compile(
    r"^(?P<iso_ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[A-Za-z0-9_.-]+?)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.+)$"
)

_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# OpenSSH message patterns (anchored, linear-time)
_FAILED_AUTH_RE = re.compile(
    r"^Failed\s+(?P<method>password|publickey|keyboard-interactive(?:/pam)?|none)\s+"
    r"for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_ACCEPTED_AUTH_RE = re.compile(
    r"^Accepted\s+(?P<method>password|publickey|keyboard-interactive(?:/pam)?)\s+"
    r"for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?"
)

_INVALID_USER_RE = re.compile(
    r"^Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
    r"(?:\s+port\s+(?P<port>\d+))?"
)

_DISCONNECT_AUTH_RE = re.compile(
    r"^(?:Connection\s+(?:closed|reset)\s+by\s+(?:authenticating|invalid)\s+user\s+"
    r"(?P<user>\S+)\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?|"
    r"Disconnected\s+from\s+(?:authenticating|invalid)\s+user\s+"
    r"(?P<duser>\S+)\s+(?P<dip>\S+)(?:\s+port\s+(?P<dport>\d+))?)"
)

_PAM_FAILURE_RE = re.compile(
    r"^pam_unix\(sshd:auth\):\s+authentication\s+failure;[^\n]*?"
    r"rhost=(?P<ip>\S+)(?:\s+user=(?P<user>\S+))?"
)

_SSHD_PROCESSES = {"sshd", "sshd-session"}
_STRICT_AUTH_PREFIXES = (
    "Failed password",
    "Failed publickey",
    "Accepted password",
    "Accepted publickey",
    "Invalid user",
    "Connection closed by authenticating user",
    "Connection closed by invalid user",
)


def _validate_ip(raw_ip: str) -> str:
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise MalformedLineError(f"Invalid IP address in auth log: {raw_ip!r}") from exc


@register_parser("auth")
class AuthLogParser(BaseParser):
    """Parser for OpenSSH entries in Linux `/var/log/auth.log`."""

    name = "auth"
    source_type = "auth"
    description = "OpenSSH authentication logs (BSD syslog and RFC 3339)"

    def _parse_timestamp(self, match: re.Match[str]) -> datetime:
        groups = match.groupdict()
        if "iso_ts" in groups and groups["iso_ts"] is not None:
            raw_iso = groups["iso_ts"].replace("Z", "+00:00")
            try:
                parsed = datetime.fromisoformat(raw_iso)
            except ValueError as exc:
                raise MalformedLineError(f"Invalid ISO timestamp: {raw_iso!r}") from exc
            return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)

        month = _MONTHS.get(groups["month"])
        if month is None:
            raise MalformedLineError(f"Unknown syslog month: {groups['month']!r}")
        day = int(groups["day"])
        hour, minute, second = (int(part) for part in groups["time"].split(":"))
        year = self.year_hint if self.year_hint is not None else datetime.now(tz=UTC).year
        try:
            return datetime(year, month, day, hour, minute, second, tzinfo=UTC)
        except ValueError as exc:
            snippet = match.group(0)[:32]
            raise MalformedLineError(f"Invalid calendar timestamp: {snippet!r}") from exc

    def _match_header(self, line: str) -> re.Match[str] | None:
        return _BSD_SYSLOG_RE.match(line) or _ISO_SYSLOG_RE.match(line)

    def can_parse(self, sample_lines: Sequence[str]) -> float:
        if not sample_lines:
            return 0.0
        syslog_hits = 0
        sshd_hits = 0
        for line in sample_lines:
            match = self._match_header(line)
            if match:
                syslog_hits += 1
                proc = match.group("process").lower()
                if proc in _SSHD_PROCESSES or "sshd" in line.lower():
                    sshd_hits += 1
        if sshd_hits > 0:
            return min(1.0, (syslog_hits / len(sample_lines)) * 0.7 + 0.3)
        if syslog_hits > 0:
            return (syslog_hits / len(sample_lines)) * 0.4
        return 0.0

    def parse_line(
        self,
        line: str,
        *,
        source_file: str = "<stream>",
        line_number: int = 1,
    ) -> LogEvent | None:
        if not line.strip():
            return None

        header = self._match_header(line)
        if header is None:
            raise MalformedLineError("Line does not match syslog auth.log header")

        timestamp = self._parse_timestamp(header)
        host = header.group("host")
        process = header.group("process").lower()
        pid = header.group("pid")
        message = header.group("message").strip()

        if process not in _SSHD_PROCESSES:
            # Valid syslog entry from another local service (CRON, sudo, systemd, kernel, etc.)
            return None

        base_fields: dict[str, object] = {"host": host, "process": process}
        if pid is not None:
            base_fields["pid"] = int(pid)

        if match := _FAILED_AUTH_RE.match(message):
            method = match.group("method")
            event_kind = (
                f"failed_{method}" if method in {"password", "publickey"} else "failed_auth"
            )
            fields: dict[str, object] = {
                **base_fields,
                "event_kind": event_kind,
                "username": match.group("user"),
                "auth_method": method,
                "invalid_user": bool(match.group("invalid")),
            }
            if match.group("port"):
                fields["port"] = int(match.group("port"))
            return LogEvent(
                timestamp=timestamp,
                source_type=self.source_type,
                source_file=source_file,
                line_number=line_number,
                source_ip=_validate_ip(match.group("ip")),
                event_type="auth_failure",
                outcome=EventOutcome.FAILURE,
                username=match.group("user"),
                raw_line=line,
                fields=fields,
                metadata=fields,
            )

        if match := _ACCEPTED_AUTH_RE.match(message):
            method = match.group("method")
            event_kind = (
                f"accepted_{method}" if method in {"password", "publickey"} else "accepted_auth"
            )
            fields = {
                **base_fields,
                "event_kind": event_kind,
                "username": match.group("user"),
                "auth_method": method,
            }
            if match.group("port"):
                fields["port"] = int(match.group("port"))
            return LogEvent(
                timestamp=timestamp,
                source_type=self.source_type,
                source_file=source_file,
                line_number=line_number,
                source_ip=_validate_ip(match.group("ip")),
                event_type="auth_success",
                outcome=EventOutcome.SUCCESS,
                username=match.group("user"),
                raw_line=line,
                fields=fields,
                metadata=fields,
            )

        if match := _INVALID_USER_RE.match(message):
            # Recorded with event_kind="invalid_user" so paired
            # "Invalid user X" + "Failed password for invalid user X" never double-counts.
            fields = {
                **base_fields,
                "event_kind": "invalid_user",
                "username": match.group("user"),
            }
            if match.group("port"):
                fields["port"] = int(match.group("port"))
            return LogEvent(
                timestamp=timestamp,
                source_type=self.source_type,
                source_file=source_file,
                line_number=line_number,
                source_ip=_validate_ip(match.group("ip")),
                event_type="invalid_user",
                outcome=EventOutcome.FAILURE,
                username=match.group("user"),
                raw_line=line,
                fields=fields,
                metadata=fields,
            )

        if match := _DISCONNECT_AUTH_RE.match(message):
            user = match.group("user") or match.group("duser")
            ip_raw = match.group("ip") or match.group("dip")
            port_raw = match.group("port") or match.group("dport")
            fields = {
                **base_fields,
                "event_kind": "connection_closed",
                "username": user,
            }
            if port_raw:
                fields["port"] = int(port_raw)
            return LogEvent(
                timestamp=timestamp,
                source_type=self.source_type,
                source_file=source_file,
                line_number=line_number,
                source_ip=_validate_ip(ip_raw),
                event_type="auth_disconnect",
                outcome=EventOutcome.UNKNOWN,
                username=user,
                raw_line=line,
                fields=fields,
                metadata=fields,
            )

        if match := _PAM_FAILURE_RE.match(message):
            fields = {
                **base_fields,
                "event_kind": "pam_auth_failure",
                "username": match.group("user"),
            }
            return LogEvent(
                timestamp=timestamp,
                source_type=self.source_type,
                source_file=source_file,
                line_number=line_number,
                source_ip=_validate_ip(match.group("ip")),
                event_type="pam_auth_failure",
                outcome=EventOutcome.FAILURE,
                username=match.group("user"),
                raw_line=line,
                fields=fields,
                metadata=fields,
            )

        if message.startswith(_STRICT_AUTH_PREFIXES):
            raise MalformedLineError(f"Malformed sshd auth message: {message[:80]!r}")

        # Other valid sshd informational lines (e.g. "Server listening", "session opened")
        return None
