"""Report context and JSON / Markdown / HTML renderers for LogSentinel."""

from logsentinel.reporting.base import (
    KNOWN_LIMITATIONS,
    ReportContext,
    build_report_context,
    compute_mitre_coverage,
    compute_stats,
)
from logsentinel.reporting.html_report import render as render_html
from logsentinel.reporting.json_report import render as render_json
from logsentinel.reporting.markdown_report import render as render_markdown

__all__ = [
    "KNOWN_LIMITATIONS",
    "ReportContext",
    "build_report_context",
    "compute_mitre_coverage",
    "compute_stats",
    "render_html",
    "render_json",
    "render_markdown",
]
