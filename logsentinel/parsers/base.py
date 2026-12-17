"""Base parser interface, registry, and memory-safe streaming ingestion."""

from __future__ import annotations

import hashlib
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from logsentinel.models import LogEvent

logger = logging.getLogger("logsentinel.parsers")

DEFAULT_MAX_LINE_LENGTH = 16_384
AUTO_DETECT_SAMPLE_LINES = 25
AUTO_DETECT_MIN_CONFIDENCE = 0.25


class ParserError(RuntimeError):
    """Base exception for parser and format detection errors."""


class MalformedLineError(ParserError):
    """Raised by a parser when a relevant line is structurally broken."""


class UnknownLogFormatError(ParserError):
    """Raised when no registered parser can confidently parse a log file."""


@dataclass(slots=True)
class ParseStats:
    """Line-level telemetry accumulated during streaming ingestion."""

    source_file: str
    source_type: str
    file_sha256: str = ""
    lines_total: int = 0
    lines_parsed: int = 0
    lines_malformed: int = 0
    lines_ignored: int = 0
    malformed_samples: list[tuple[int, str]] = field(default_factory=list)

    @property
    def lines_skipped(self) -> int:
        """Total non-parsed lines (malformed + ignored/irrelevant)."""
        return self.lines_malformed + self.lines_ignored


class BaseParser(ABC):
    """Abstract base class for pluggable LogSentinel log parsers."""

    name: str = ""
    source_type: str = ""
    description: str = ""

    def __init__(
        self,
        *,
        year_hint: int | None = None,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    ) -> None:
        self.year_hint = year_hint
        self.max_line_length = max_line_length

    @abstractmethod
    def can_parse(self, sample_lines: Sequence[str]) -> float:
        """Return confidence in [0.0, 1.0] that this parser handles the sample."""

    @abstractmethod
    def parse_line(
        self,
        line: str,
        *,
        source_file: str = "<stream>",
        line_number: int = 1,
    ) -> LogEvent | None:
        """Parse one stripped log line.

        Returns:
            LogEvent when the line represents a relevant event.
            None when the line is valid but irrelevant (e.g. blank or non-SSH daemon).
        Raises:
            MalformedLineError: when the line is corrupted or structurally broken.
        """

    def stream_file(
        self,
        path: Path | str,
        *,
        stats: ParseStats | None = None,
        compute_sha256: bool = True,
    ) -> Iterator[LogEvent]:
        """Yield LogEvent objects line-by-line without loading the file into memory."""
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Log file not found: {file_path}")

        parser_key = self.name or self.source_type
        active_stats = (
            stats
            if stats is not None
            else ParseStats(
                source_file=str(file_path),
                source_type=parser_key,
            )
        )
        hasher = hashlib.sha256() if compute_sha256 else None
        source_label = str(file_path)

        # Read in binary mode so invalid byte sequences never crash decoding and
        # we can enforce max_line_length before regex evaluation.
        with file_path.open("rb") as handle:
            for line_number, raw_bytes in enumerate(handle, start=1):
                if hasher is not None:
                    hasher.update(raw_bytes)

                active_stats.lines_total += 1
                stripped_bytes = raw_bytes.rstrip(b"\r\n")

                if not stripped_bytes.strip():
                    active_stats.lines_ignored += 1
                    continue

                if len(stripped_bytes) > self.max_line_length:
                    active_stats.lines_malformed += 1
                    if len(active_stats.malformed_samples) < 5:
                        preview = stripped_bytes[:120].decode("utf-8", errors="replace")
                        active_stats.malformed_samples.append((line_number, preview))
                    logger.warning(
                        "%s:%d: skipping oversized line (%d > %d bytes)",
                        source_label,
                        line_number,
                        len(stripped_bytes),
                        self.max_line_length,
                    )
                    continue

                line = stripped_bytes.decode("utf-8", errors="replace")
                if "\ufffd" in line:
                    active_stats.lines_malformed += 1
                    if len(active_stats.malformed_samples) < 5:
                        active_stats.malformed_samples.append((line_number, line[:120]))
                    logger.warning(
                        "%s:%d: malformed UTF-8 byte sequence",
                        source_label,
                        line_number,
                    )
                    continue

                try:
                    event = self.parse_line(
                        line,
                        source_file=source_label,
                        line_number=line_number,
                    )
                except MalformedLineError as exc:
                    active_stats.lines_malformed += 1
                    if len(active_stats.malformed_samples) < 5:
                        active_stats.malformed_samples.append((line_number, line[:120]))
                    logger.warning(
                        "%s:%d: malformed line (%s)",
                        source_label,
                        line_number,
                        exc,
                    )
                    continue

                if event is None:
                    active_stats.lines_ignored += 1
                else:
                    active_stats.lines_parsed += 1
                    yield event

        if hasher is not None:
            active_stats.file_sha256 = hasher.hexdigest()


class ParserRegistry:
    """Registry mapping parser names to BaseParser subclasses."""

    def __init__(self) -> None:
        self._parsers: dict[str, type[BaseParser]] = {}

    def register(
        self,
        parser_cls: type[BaseParser],
        *,
        name: str | None = None,
    ) -> type[BaseParser]:
        """Register a BaseParser subclass by its normalized name."""
        if not issubclass(parser_cls, BaseParser):
            raise TypeError(f"{parser_cls!r} must inherit from BaseParser")

        raw_name = name if name is not None else (parser_cls.name or parser_cls.source_type)
        key = raw_name.strip().lower()
        if not key:
            raise ValueError(f"{parser_cls.__name__} must define a non-empty parser name")
        if key in self._parsers and self._parsers[key] is not parser_cls:
            raise ValueError(f"Duplicate parser registration for name={key!r}")

        parser_cls.name = key
        if not parser_cls.source_type:
            parser_cls.source_type = key
        self._parsers[key] = parser_cls
        return parser_cls

    def get(
        self,
        name: str,
        *,
        year_hint: int | None = None,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    ) -> BaseParser:
        """Instantiate a registered parser by name."""
        key = name.strip().lower()
        if key not in self._parsers:
            available = ", ".join(sorted(self._parsers)) or "<none>"
            raise ParserError(f"Unknown parser {name!r}. Registered: {available}")
        return self._parsers[key](year_hint=year_hint, max_line_length=max_line_length)

    def list_types(self) -> list[str]:
        """Return sorted list of registered parser names."""
        return sorted(self._parsers)

    def detect(
        self,
        path: Path | str,
        *,
        year_hint: int | None = None,
        max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
        sample_size: int = AUTO_DETECT_SAMPLE_LINES,
    ) -> BaseParser:
        """Auto-detect the best matching parser from the leading lines of a log file."""
        file_path = Path(path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Log file not found: {file_path}")

        samples: list[str] = []
        with file_path.open("rb") as handle:
            for raw_bytes in handle:
                stripped = raw_bytes.rstrip(b"\r\n")
                if not stripped.strip():
                    continue
                if len(stripped) > max_line_length:
                    stripped = stripped[:max_line_length]
                samples.append(stripped.decode("utf-8", errors="replace"))
                if len(samples) >= sample_size:
                    break

        if not samples:
            raise UnknownLogFormatError(f"Cannot auto-detect format of empty file: {file_path}")

        best_parser: BaseParser | None = None
        best_score = 0.0
        for parser_name in self.list_types():
            candidate = self.get(
                parser_name,
                year_hint=year_hint,
                max_line_length=max_line_length,
            )
            score = candidate.can_parse(samples)
            if score > best_score:
                best_score = score
                best_parser = candidate

        if best_parser is None or best_score < AUTO_DETECT_MIN_CONFIDENCE:
            raise UnknownLogFormatError(
                f"Could not detect log format for {file_path} "
                f"(best confidence={best_score:.2f})"
            )
        return best_parser


registry = ParserRegistry()


def register_parser(
    arg: str | type[BaseParser],
) -> Callable[[type[BaseParser]], type[BaseParser]] | type[BaseParser]:
    """Decorator registering a parser class, supporting `@register_parser('name')`."""
    if isinstance(arg, str):

        def _decorator(parser_cls: type[BaseParser]) -> type[BaseParser]:
            return registry.register(parser_cls, name=arg)

        return _decorator
    return registry.register(arg)


def get_parser(
    name: str,
    *,
    year_hint: int | None = None,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
) -> BaseParser:
    """Resolve and instantiate a parser from the global registry."""
    return registry.get(
        name,
        year_hint=year_hint,
        max_line_length=max_line_length,
    )


def detect_parser(
    path: Path | str,
    *,
    year_hint: int | None = None,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
) -> BaseParser:
    """Auto-detect and instantiate the appropriate parser for `path`."""
    return registry.detect(
        path,
        year_hint=year_hint,
        max_line_length=max_line_length,
    )


def iter_parse(
    path: str | Path,
    parser_name: str,
    *,
    summary: ParseStats | None = None,
    year_hint: int | None = None,
    max_line_length: int = DEFAULT_MAX_LINE_LENGTH,
    compute_sha256: bool = True,
) -> Iterator[LogEvent]:
    """Stream-parse a log file line-by-line using a named registered parser."""
    parser = get_parser(
        parser_name,
        year_hint=year_hint,
        max_line_length=max_line_length,
    )
    yield from parser.stream_file(
        Path(path),
        stats=summary,
        compute_sha256=compute_sha256,
    )
