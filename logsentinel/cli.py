"""Typer CLI entrypoint for LogSentinel."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
import uvicorn

from logsentinel import APP_NAME, __version__
from logsentinel.api import create_app
from logsentinel.config import ConfigError, Settings, load_config
from logsentinel.detection import RuleLoadError
from logsentinel.logging_config import configure_logging
from logsentinel.parsers import ParserError
from logsentinel.pipeline import render_report_text, run_analysis, write_reports
from logsentinel.storage import Database

app = typer.Typer(
    name="logsentinel",
    help="Offline batch security log analyzer for Linux auth and web server access logs.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"{APP_NAME} v{__version__}")
        raise typer.Exit()


def _load_validated_settings(config_path: Path | None) -> Settings:
    try:
        settings = load_config(config_path=config_path)
    except ConfigError as exc:
        typer.secho(f"Configuration error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    configure_logging(
        level=settings.general.log_level,
        log_format=settings.general.log_format,
    )
    return settings


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version information and exit.",
        ),
    ] = False,
) -> None:
    """LogSentinel CLI root callback."""
    _ = version


@app.command()
def analyze(
    log_path: Annotated[
        Path,
        typer.Argument(help="Path to log file to analyze."),
    ],
    source: Annotated[
        str | None,
        typer.Option(
            "--source",
            "--source-type",
            "-s",
            help="Parser type ('auth' or 'web'). Auto-detected when omitted.",
        ),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to TOML configuration file."),
    ] = None,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Path to SQLite database file."),
    ] = None,
    report_dir: Annotated[
        Path | None,
        typer.Option(
            "--report-dir",
            "--output-dir",
            "-o",
            help="Directory for generated reports (json, md, html).",
        ),
    ] = None,
) -> None:
    """Parse a log file, run detection rules, persist alerts, and write reports."""
    settings = _load_validated_settings(config)
    if db is not None:
        settings.storage.db_path = db
    target_report_dir = report_dir or settings.reporting.output_dir

    try:
        with Database(settings.storage.db_path) as database:
            summary = run_analysis(
                log_path,
                source=source,
                config=settings,
                db=database,
            )
            written = write_reports(
                database,
                target_report_dir,
                run_id=summary.run_id,
                formats=settings.reporting.default_formats,
            )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        typer.secho(f"Input file error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc
    except (ParserError, RuleLoadError, ValueError) as exc:
        typer.secho(f"Analysis error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=1) from exc

    tech_breakdown = (
        ", ".join(f"{k}={v}" for k, v in summary.per_technique.items()) or "none"
    )
    typer.echo(f"LogSentinel Analysis Complete (run_id={summary.run_id})")
    typer.echo(f"  Source   : {summary.source} ({summary.path})")
    typer.echo(
        f"  Lines    : total={summary.lines_total} "
        f"parsed={summary.lines_parsed} skipped={summary.lines_skipped} "
        f"malformed={summary.lines_malformed}"
    )
    typer.echo(f"  Alerts   : {summary.alerts_created} ({tech_breakdown})")
    typer.echo(f"  Database : {settings.storage.db_path}")
    for fmt, out_path in written.items():
        typer.echo(f"  Report ({fmt}): {out_path}")


@app.command()
def serve(
    host: Annotated[
        str | None,
        typer.Option("--host", help="Bind address for the dashboard API server."),
    ] = None,
    port: Annotated[
        int | None,
        typer.Option("--port", "-p", min=1, max=65535, help="Port for the dashboard server."),
    ] = None,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Path to SQLite database file."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to TOML configuration file."),
    ] = None,
) -> None:
    """Start the local FastAPI dashboard and API server."""
    settings = _load_validated_settings(config)
    if db is not None:
        settings.storage.db_path = db
    bind_host = host or settings.api.host
    bind_port = port or settings.api.port

    typer.echo(
        f"Starting {APP_NAME} dashboard on http://{bind_host}:{bind_port} "
        f"(db={settings.storage.db_path})"
    )
    fastapi_app = create_app(settings=settings)
    uvicorn.run(fastapi_app, host=bind_host, port=bind_port)


@app.command()
def report(
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Path to SQLite database file."),
    ] = None,
    run_id: Annotated[
        int | None,
        typer.Option("--run-id", help="Scope report to a single analysis run ID."),
    ] = None,
    report_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Report format: json, md, or html."),
    ] = "json",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write report to FILE instead of stdout."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to TOML configuration file."),
    ] = None,
) -> None:
    """Generate a security report from alerts stored in SQLite."""
    settings = _load_validated_settings(config)
    if db is not None:
        settings.storage.db_path = db

    try:
        with Database(settings.storage.db_path) as database:
            rendered = render_report_text(database, report_format, run_id=run_id)
    except ValueError as exc:
        typer.secho(f"Report error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(code=2) from exc

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered, encoding="utf-8")
        typer.echo(f"Wrote {report_format} report to {out}")
    else:
        typer.echo(rendered, nl=False)


if __name__ == "__main__":
    app()
