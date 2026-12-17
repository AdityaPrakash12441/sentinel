"""Nginx / Apache combined and common access log parser."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Sequence
from datetime import UTC, datetime

from logsentinel.models import EventOutcome, LogEvent
from logsentinel.parsers.base import BaseParser, MalformedLineError, register_parser

# ReDoS-safe pattern for Combined and Common Log Formats:
# <ip> <ident> <user> [<timestamp>] "<request>" <status> <bytes> ["<referer>" "<user_agent>"]
_ACCESS_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+"
    r"(?P<ident>\S+)\s+"
    r"(?P<user>\S+)\s+"
    r"\[(?P<timestamp>[^\]]+)\]\s+"
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'
    r"(?P<status>\d{3})\s+"
    r"(?P<bytes>\d+|-)"
    r'(?:\s+"(?P<referer>(?:[^"\\]|\\.)*)"\s+"(?P<user_agent>(?:[^"\\]|\\.)*)")?'
    r"(?:\s+.*)?$"
)

_HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "PATCH",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "CONNECT",
}

_CLF_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_clf_timestamp(raw_ts: str) -> datetime:
    try:
        parsed = datetime.strptime(raw_ts.strip(), _CLF_TIME_FORMAT)
    except ValueError as exc:
        raise MalformedLineError(f"Invalid access log timestamp: {raw_ts!r}") from exc
    return parsed.astimezone(UTC)


def _split_http_request(raw_request: str) -> tuple[str | None, str | None, str | None]:
    """Split an HTTP request line safely, preserving unencoded spaces inside SQLi URIs."""
    cleaned = raw_request.strip()
    if not cleaned or cleaned == "-":
        return None, None, None

    parts = cleaned.split(" ", 1)
    if len(parts) == 1:
        raise MalformedLineError(f"Missing HTTP method or URI in request: {raw_request!r}")

    method_candidate, remainder = parts[0].upper(), parts[1]
    if method_candidate not in _HTTP_METHODS:
        raise MalformedLineError(f"Unrecognized HTTP method: {parts[0]!r}")

    http_version: str | None = None
    uri = remainder
    if " " in remainder:
        head, tail = remainder.rsplit(" ", 1)
        if tail.upper().startswith("HTTP/"):
            uri = head
            http_version = tail

    if not uri:
        raise MalformedLineError(f"Missing request URI in HTTP request: {raw_request!r}")

    return method_candidate, uri, http_version


@register_parser("web")
class WebAccessLogParser(BaseParser):
    """Parser for nginx / Apache combined and common web server access logs."""

    name = "web"
    source_type = "web"
    description = "Nginx / Apache combined and common HTTP access logs"

    def can_parse(self, sample_lines: Sequence[str]) -> float:
        if not sample_lines:
            return 0.0
        matches = 0
        for line in sample_lines:
            match = _ACCESS_LOG_RE.match(line)
            if match:
                try:
                    _parse_clf_timestamp(match.group("timestamp"))
                    matches += 1
                except MalformedLineError:
                    continue
        return matches / len(sample_lines)

    def parse_line(
        self,
        line: str,
        *,
        source_file: str = "<stream>",
        line_number: int = 1,
    ) -> LogEvent | None:
        if not line.strip():
            return None

        match = _ACCESS_LOG_RE.match(line)
        if match is None:
            raise MalformedLineError("Line does not match combined/common access log format")

        raw_ip = match.group("ip").strip()
        if raw_ip.startswith("[") and raw_ip.endswith("]"):
            raw_ip = raw_ip[1:-1]
        try:
            normalized_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            raise MalformedLineError(f"Invalid client IP: {raw_ip!r}") from exc

        timestamp = _parse_clf_timestamp(match.group("timestamp"))

        status_code = int(match.group("status"))
        if status_code < 100 or status_code > 599:
            raise MalformedLineError(f"Invalid HTTP status code: {status_code}")

        method, uri, http_version = _split_http_request(match.group("request"))
        if uri is None:
            raise MalformedLineError("Missing HTTP request URI")

        raw_bytes = match.group("bytes")
        bytes_sent = 0 if raw_bytes == "-" else int(raw_bytes)

        raw_user = match.group("user")
        username = None if raw_user == "-" else raw_user

        raw_referer = match.group("referer")
        referer = None if not raw_referer or raw_referer == "-" else raw_referer

        raw_ua = match.group("user_agent")
        user_agent = None if not raw_ua or raw_ua == "-" else raw_ua

        outcome = EventOutcome.FAILURE if status_code >= 400 else EventOutcome.SUCCESS
        fields: dict[str, object] = {
            "method": method,
            "uri": uri,
            "proto": http_version,
            "status": status_code,
            "bytes": bytes_sent,
            "referer": referer,
            "user_agent": user_agent,
            "username": username,
            "raw_request": match.group("request"),
        }

        return LogEvent(
            timestamp=timestamp,
            source_type=self.source_type,
            source_file=source_file,
            line_number=line_number,
            source_ip=normalized_ip,
            event_type="http_request",
            outcome=outcome,
            username=username,
            http_method=method,
            request_uri=uri,
            status_code=status_code,
            user_agent=user_agent,
            raw_line=line,
            fields=fields,
            metadata=fields,
        )
