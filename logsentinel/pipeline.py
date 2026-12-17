"""End-to-end batch analysis pipeline: parse -> detect -> persist -> report."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from logsentinel.config import Settings
from logsentinel.detection import DetectionEngine
from logsentinel.models import Alert
from logsentinel.parsers import ParseStats, detect_parser, get_parser, iter_parse
from logsentinel.reporting import (
    build_report_context,
    render_html,
    render_json,
    render_markdown,
)
from logsentinel.storage import Database

_FORMAT_EXTENSIONS: dict[str, str] = {
    "json": "json",
    "md": "md",
    "markdown": "md",
    "html": "html",
}


@dataclass(slots=True)
class AnalysisResult:
    """Result summary produced by a single parse -> detect -> store pass."""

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
    alerts: list[Alert]
    per_technique: dict[str, int] = field(default_factory=dict)


RunSummary = AnalysisResult


def analyze_log_file(
    log_path: Path | str,
    *,
    db: Database,
    settings: Settings | None = None,
    source_type: str | None = None,
    engine: DetectionEngine | None = None,
) -> AnalysisResult:
    """Stream-parse `log_path`, run detection rules, and persist run + alerts to SQLite."""
    cfg = settings or Settings()
    candidate = Path(log_path)
    if not candidate.is_file():
        raise FileNotFoundError(f"Log file not found or not a regular file: {candidate}")

    resolved_path = candidate.resolve()

    if source_type is None:
        parser = detect_parser(
            resolved_path,
            year_hint=cfg.general.year_hint,
            max_line_length=cfg.general.max_line_length,
        )
        effective_source = parser.name or parser.source_type
    else:
        effective_source = source_type.strip().lower()
        # Validate parser exists before creating a run row
        get_parser(
            effective_source,
            year_hint=cfg.general.year_hint,
            max_line_length=cfg.general.max_line_length,
        )

    active_engine = engine or DetectionEngine(
        rules_dir=cfg.detection.rules_dir,
        brute_force_enabled=cfg.detection.brute_force.enabled,
        brute_force_threshold=cfg.detection.brute_force.threshold,
        brute_force_window_seconds=cfg.detection.brute_force.window_seconds,
        escalate_on_success=cfg.detection.brute_force.escalate_on_success,
        sqli_enabled=cfg.detection.sqli.enabled,
    )

    started_at = datetime.now(tz=UTC)
    run_id = db.insert_run(effective_source, str(resolved_path), started_at=started_at)

    stats = ParseStats(source_file=str(resolved_path), source_type=effective_source)
    events = iter_parse(
        resolved_path,
        effective_source,
        summary=stats,
        year_hint=cfg.general.year_hint,
        max_line_length=cfg.general.max_line_length,
        compute_sha256=False,
    )

    alerts = list(active_engine.process(events))
    if alerts:
        inserted_ids = db.insert_alerts(alerts, run_id=run_id)
        for alert, db_id in zip(alerts, inserted_ids, strict=True):
            alert.id = db_id
            alert.run_id = run_id

    finished_at = datetime.now(tz=UTC)
    db.update_run(
        run_id,
        finished_at=finished_at,
        lines_total=stats.lines_total,
        lines_parsed=stats.lines_parsed,
        lines_skipped=stats.lines_skipped,
        alerts_created=len(alerts),
    )

    per_technique = dict(sorted(Counter(a.technique_id for a in alerts).items()))

    return AnalysisResult(
        run_id=run_id,
        source=effective_source,
        path=str(resolved_path),
        started_at=started_at,
        finished_at=finished_at,
        lines_total=stats.lines_total,
        lines_parsed=stats.lines_parsed,
        lines_skipped=stats.lines_skipped,
        lines_malformed=stats.lines_malformed,
        alerts_created=len(alerts),
        alerts=alerts,
        per_technique=per_technique,
    )


def run_analysis(
    path: Path | str,
    source: str | None = None,
    config: Settings | None = None,
    db: Database | None = None,
) -> RunSummary:
    """Orchestrate parse -> detect -> store using an existing or configured Database."""
    cfg = config or Settings()
    if db is not None:
        return analyze_log_file(
            path,
            db=db,
            settings=cfg,
            source_type=source,
        )

    with Database(cfg.storage.db_path) as owned_db:
        return analyze_log_file(
            path,
            db=owned_db,
            settings=cfg,
            source_type=source,
        )


def render_report_text(
    db: Database,
    fmt: str,
    *,
    run_id: int | None = None,
    generated_at: datetime | None = None,
) -> str:
    """Render a single report format ('json', 'md'/'markdown', or 'html')."""
    normalized = fmt.strip().lower()
    if normalized not in _FORMAT_EXTENSIONS:
        raise ValueError(f"Unsupported report format: {fmt!r}")

    ctx = build_report_context(db, run_id=run_id, generated_at=generated_at)
    if normalized == "json":
        return render_json(ctx)
    if normalized in {"md", "markdown"}:
        return render_markdown(ctx)
    return render_html(ctx)


def write_reports(
    db: Database,
    output_dir: Path | str,
    *,
    run_id: int | None = None,
    formats: Sequence[str] = ("json", "markdown", "html"),
    generated_at: datetime | None = None,
) -> dict[str, Path]:
    """Write selected report formats into `output_dir` using one shared ReportContext."""
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ctx = build_report_context(db, run_id=run_id, generated_at=generated_at)

    written: dict[str, Path] = {}
    for fmt in formats:
        normalized = fmt.strip().lower()
        ext = _FORMAT_EXTENSIONS.get(normalized)
        if ext is None:
            raise ValueError(f"Unsupported report format: {fmt!r}")

        if normalized == "json":
            content = render_json(ctx)
        elif normalized in {"md", "markdown"}:
            content = render_markdown(ctx)
        else:
            content = render_html(ctx)

        target = out_dir / f"report.{ext}"
        target.write_text(content, encoding="utf-8")
        written[ext] = target

    return written
