"""Phase 4a tests: pluggable parser registry, streaming iter_parse, and realistic fixtures."""

from __future__ import annotations

import inspect
import logging
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest

from logsentinel.models import EventOutcome, LogEvent
from logsentinel.parsers import (
    AuthLogParser,
    BaseParser,
    MalformedLineError,
    ParseStats,
    ParserError,
    ParserRegistry,
    UnknownLogFormatError,
    WebAccessLogParser,
    detect_parser,
    get_parser,
    iter_parse,
    register_parser,
    registry,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def test_registry_has_builtin_parsers() -> None:
    registered = registry.list_types()
    assert "auth" in registered
    assert "web" in registered
    assert isinstance(get_parser("auth"), AuthLogParser)
    assert isinstance(get_parser("web"), WebAccessLogParser)


def test_dummy_parser_registration_and_lookup() -> None:
    @register_parser("dummy_test_source")
    class DummyParser(BaseParser):
        name = "dummy_test_source"

        def can_parse(self, sample_lines: list[str]) -> float:
            return 0.0

        def parse_line(
            self,
            line: str,
            *,
            source_file: str = "<stream>",
            line_number: int = 1,
        ) -> LogEvent:
            return LogEvent(
                timestamp=datetime(2026, 12, 17, 0, 0, 0, tzinfo=UTC),
                source_type=self.name,
                source_ip="127.0.0.1",
                raw_line=line,
                fields={"raw": line},
            )

    try:
        parser = get_parser("dummy_test_source")
        assert isinstance(parser, DummyParser)
        ev = parser.parse_line("hello")
        assert ev.source_type == "dummy_test_source"
        assert ev.fields["raw"] == "hello"
    finally:
        registry._parsers.pop("dummy_test_source", None)


def test_registry_rejects_unknown_and_duplicate() -> None:
    with pytest.raises(ParserError, match="Unknown parser"):
        registry.get("windows_evtx")

    local_reg = ParserRegistry()
    local_reg.register(AuthLogParser)
    with pytest.raises(ValueError, match="Duplicate parser"):

        class DuplicateAuth(BaseParser):
            name = "auth"

            def can_parse(self, sample_lines: list[str]) -> float:
                return 0.0

            def parse_line(
                self,
                line: str,
                *,
                source_file: str = "<stream>",
                line_number: int = 1,
            ) -> LogEvent | None:
                return None

        local_reg.register(DuplicateAuth)


def test_auto_detect_fixtures() -> None:
    assert isinstance(detect_parser(FIXTURES_DIR / "auth_clean.log"), AuthLogParser)
    assert isinstance(detect_parser(FIXTURES_DIR / "auth_bruteforce.log"), AuthLogParser)
    assert isinstance(detect_parser(FIXTURES_DIR / "auth_noisy.log"), AuthLogParser)
    assert isinstance(detect_parser(FIXTURES_DIR / "access_clean.log"), WebAccessLogParser)
    assert isinstance(detect_parser(FIXTURES_DIR / "access_sqli.log"), WebAccessLogParser)


def test_auto_detect_unknown_and_empty_raise(tmp_path: Path) -> None:
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    with pytest.raises(UnknownLogFormatError, match="empty file"):
        detect_parser(empty)

    gibberish = tmp_path / "unknown.log"
    gibberish.write_text("completely unknown log format line\nanother random line\n")
    with pytest.raises(UnknownLogFormatError, match="Could not detect"):
        detect_parser(gibberish)


def test_auth_clean_fixture_parsing() -> None:
    summary = ParseStats(source_file="auth_clean.log", source_type="auth")
    events = list(
        iter_parse(FIXTURES_DIR / "auth_clean.log", "auth", summary=summary, year_hint=2026)
    )

    assert summary.lines_malformed == 0
    assert summary.lines_ignored >= 3  # systemd-logind, CRON, pam_unix session lines
    assert summary.lines_parsed == len(events)
    assert len(summary.file_sha256) == 64

    kinds = Counter(e.fields["event_kind"] for e in events)
    assert kinds["accepted_publickey"] == 2
    assert kinds["accepted_password"] == 1
    assert kinds["failed_password"] == 1
    assert events[0].fields["username"] == "ops"
    assert events[0].source_ip == "10.10.4.22"
    assert events[0].timestamp.tzinfo == UTC


def test_auth_bruteforce_fixture_parsing() -> None:
    summary = ParseStats(source_file="auth_bruteforce.log", source_type="auth")
    events = list(
        iter_parse(FIXTURES_DIR / "auth_bruteforce.log", "auth", summary=summary, year_hint=2026)
    )

    assert summary.lines_malformed == 0
    failed = [
        e
        for e in events
        if e.fields.get("event_kind") == "failed_password"
        and e.source_ip == "185.220.101.42"
    ]
    trailing_success = [
        e
        for e in events
        if e.fields.get("event_kind") == "accepted_password"
        and e.source_ip == "185.220.101.42"
    ]
    invalid_users = [
        e
        for e in events
        if e.fields.get("event_kind") == "invalid_user"
        and e.source_ip == "185.220.101.42"
    ]

    assert len(failed) == 15
    assert len(trailing_success) == 1
    assert trailing_success[0].fields["username"] == "deploy"
    assert len(invalid_users) == 3


def test_auth_noisy_fixture_per_ip_distribution() -> None:
    summary = ParseStats(source_file="auth_noisy.log", source_type="auth")
    events = list(
        iter_parse(FIXTURES_DIR / "auth_noisy.log", "auth", summary=summary, year_hint=2026)
    )

    assert summary.lines_malformed == 0
    failures = [e for e in events if e.fields.get("event_kind") == "failed_password"]
    counts = Counter(e.source_ip for e in failures)
    assert len(counts) == 5
    assert all(count == 3 for count in counts.values())


def test_access_clean_fixture_parsing() -> None:
    summary = ParseStats(source_file="access_clean.log", source_type="web")
    events = list(iter_parse(FIXTURES_DIR / "access_clean.log", "web", summary=summary))

    assert summary.lines_malformed == 0
    assert summary.lines_parsed == 9
    assert len(events) == 9
    for ev in events:
        assert isinstance(ev.fields["status"], int)
        assert isinstance(ev.fields["bytes"], int)
        assert ev.timestamp.tzinfo == UTC
    assert events[0].fields["method"] == "GET"
    assert events[0].fields["uri"] == "/"
    assert events[0].fields["status"] == 200
    assert events[3].fields["username"] == "alice"
    assert events[3].fields["method"] == "POST"
    assert events[-1].fields["status"] == 404
    assert events[-1].outcome == EventOutcome.FAILURE


def test_access_sqli_fixture_preserves_payloads_verbatim() -> None:
    summary = ParseStats(source_file="access_sqli.log", source_type="web")
    events = list(iter_parse(FIXTURES_DIR / "access_sqli.log", "web", summary=summary))

    assert summary.lines_malformed == 0
    assert len(events) == 8
    uris = [e.fields["uri"] for e in events]
    assert "/login?user=admin%27%20OR%201%3D1%20--&pass=test" in uris
    assert (
        "/api/v1/products?id=-1%20UNION%20SELECT%20username,password_hash%20FROM%20users--" in uris
    )
    assert "/api/v1/orders?order_id=1042%20AND%20SLEEP(5)--" in uris
    assert (
        "/search?q=x%27%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables%20--"
        in uris
    )
    assert "/api/v1/users?id=1;%20DROP%20TABLE%20audit_logs;--" in uris
    assert "/api/v1/profile?id=1/**/OR/**/1=1/*bypass*/" in uris


def test_access_malformed_fixture_recovers_and_logs_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    summary = ParseStats(source_file="access_malformed.log", source_type="web")
    with caplog.at_level(logging.WARNING, logger="logsentinel.parsers"):
        events = list(iter_parse(FIXTURES_DIR / "access_malformed.log", "web", summary=summary))

    assert summary.lines_total == 11
    assert summary.lines_parsed == 2
    assert summary.lines_malformed == 9
    assert summary.lines_skipped == 9
    assert len(summary.malformed_samples) == 5
    assert [e.source_ip for e in events] == ["192.0.2.10", "192.0.2.20"]
    assert any("access_malformed.log:" in rec.message for rec in caplog.records)


def test_iter_parse_is_generator_and_enforces_max_line_length(tmp_path: Path) -> None:
    log_file = tmp_path / "oversized.log"
    valid_line = (
        '192.0.2.5 - - [17/Dec/2026:12:00:00 +0000] "GET /ok HTTP/1.1" 200 10 "-" "curl/8.7.1"\n'
    )
    huge_line = "192.0.2.6 - - [17/Dec/2026:12:00:01 +0000] " + ("A" * 600) + "\n"
    log_file.write_text(huge_line + valid_line, encoding="utf-8")

    gen = iter_parse(log_file, "web", max_line_length=300)
    assert inspect.isgenerator(gen)

    summary = ParseStats(source_file=str(log_file), source_type="web")
    events = list(iter_parse(log_file, "web", summary=summary, max_line_length=300))
    assert summary.lines_malformed == 1
    assert summary.lines_parsed == 1
    assert events[0].fields["uri"] == "/ok"


def test_auth_ipv6_connection_closed_and_malformed_ip() -> None:
    parser = get_parser("auth", year_hint=2026)

    ipv6_line = (
        "Dec 17 14:22:10 edge-01 sshd[9001]: "
        "Failed password for root from 2001:0db8::99 port 60123 ssh2"
    )
    ev1 = parser.parse_line(ipv6_line)
    assert ev1 is not None
    assert ev1.source_ip == "2001:db8::99"
    assert ev1.fields["event_kind"] == "failed_password"
    assert ev1.fields["username"] == "root"

    closed_line = (
        "Dec 17 14:22:15 edge-01 sshd[9001]: "
        "Connection closed by authenticating user deploy 2001:db8::99 port 60123 [preauth]"
    )
    ev2 = parser.parse_line(closed_line)
    assert ev2 is not None
    assert ev2.fields["event_kind"] == "connection_closed"
    assert ev2.fields["username"] == "deploy"
    assert ev2.source_ip == "2001:db8::99"

    # Non-SSH daemon lines return None
    cron_line = "Dec 17 14:25:01 edge-01 CRON[1234]: pam_unix(cron:session): session opened"
    assert parser.parse_line(cron_line) is None

    # Failed password with unparseable IP raises MalformedLineError
    bad_ip_line = (
        "Dec 17 14:26:00 edge-01 sshd[9002]: "
        "Failed password for root from not-an-ip port 22 ssh2"
    )
    with pytest.raises(MalformedLineError):
        parser.parse_line(bad_ip_line)

    # Failed password missing IP altogether raises MalformedLineError
    missing_ip_line = "Dec 17 14:26:05 edge-01 sshd[9003]: Failed password for root"
    with pytest.raises(MalformedLineError):
        parser.parse_line(missing_ip_line)


def test_web_clf_ipv6_and_unencoded_spaces_in_uri() -> None:
    parser = get_parser("web")
    line = (
        "[2001:db8::42] - - [17/Dec/2026:15:00:00 +0000] "
        '"GET /search?q=\' OR 1=1 -- HTTP/1.1" 400 -'
    )
    event = parser.parse_line(line)
    assert event is not None
    assert event.source_ip == "2001:db8::42"
    assert event.fields["method"] == "GET"
    assert event.fields["uri"] == "/search?q=' OR 1=1 --"
    assert event.fields["bytes"] == 0
    assert event.fields["status"] == 400
    assert event.fields["referer"] is None
    assert event.fields["user_agent"] is None

    with pytest.raises(MalformedLineError):
        parser.parse_line("garbage line")
