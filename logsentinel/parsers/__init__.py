"""Pluggable parser registry and built-in log parsers."""

from logsentinel.parsers.auth import AuthLogParser
from logsentinel.parsers.base import (
    BaseParser,
    MalformedLineError,
    ParserError,
    ParserRegistry,
    ParseStats,
    UnknownLogFormatError,
    detect_parser,
    get_parser,
    iter_parse,
    register_parser,
    registry,
)
from logsentinel.parsers.web import WebAccessLogParser

__all__ = [
    "AuthLogParser",
    "BaseParser",
    "MalformedLineError",
    "ParseStats",
    "ParserError",
    "ParserRegistry",
    "UnknownLogFormatError",
    "WebAccessLogParser",
    "detect_parser",
    "get_parser",
    "iter_parse",
    "register_parser",
    "registry",
]
