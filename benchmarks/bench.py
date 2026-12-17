#!/usr/bin/env python3
"""Runnable end-to-end performance & recall benchmark harness for LogSentinel."""

from __future__ import annotations

import argparse
import json
import resource
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from logsentinel.config import Settings
from logsentinel.pipeline import run_analysis
from logsentinel.storage import Database


def _peak_rss_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return usage / (1024.0 * 1024.0)
    return usage / 1024.0


def run_benchmark(
    log_path: Path,
    *,
    truth_path: Path | None = None,
    source: str | None = None,
    db_path: Path | None = None,
    year_hint: int = 2026,
    track_heap: bool = False,
) -> dict[str, object]:
    """Execute full parse -> detect -> store pipeline and compute throughput & recall."""
    resolved_truth = truth_path or log_path.with_suffix(".truth.json")
    truth: dict[str, object] = {}
    if resolved_truth.is_file():
        truth = json.loads(resolved_truth.read_text(encoding="utf-8"))

    effective_source = source or (str(truth["source"]) if "source" in truth else None)
    alerts_expected = int(truth.get("expected_alerts_total", 0))
    size_mb = round(log_path.stat().st_size / (1024.0 * 1024.0), 3)

    cfg = Settings()
    cfg.general.year_hint = year_hint

    with tempfile.TemporaryDirectory() as tmp_dir:
        target_db = db_path or (Path(tmp_dir) / "bench.db")
        if track_heap:
            tracemalloc.start()

        t0 = time.perf_counter()
        with Database(target_db) as db:
            summary = run_analysis(
                log_path,
                source=effective_source,
                config=cfg,
                db=db,
            )
        elapsed = max(1e-9, time.perf_counter() - t0)

        peak_heap_mb = 0.0
        if track_heap:
            _cur, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            peak_heap_mb = round(peak_bytes / (1024.0 * 1024.0), 3)

    alerts_found = summary.alerts_created
    recall = (
        round(alerts_found / alerts_expected, 4)
        if alerts_expected > 0
        else 1.0
    )

    return {
        "source": summary.source,
        "size_mb": size_mb,
        "lines_total": summary.lines_total,
        "lines_parsed": summary.lines_parsed,
        "lines_skipped": summary.lines_skipped,
        "seconds": round(elapsed, 4),
        "lines_per_sec": round(summary.lines_total / elapsed, 1),
        "peak_mb": round(_peak_rss_mb(), 3),
        "peak_heap_mb": peak_heap_mb,
        "alerts_found": alerts_found,
        "alerts_expected": alerts_expected,
        "recall": recall,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark LogSentinel pipeline.")
    parser.add_argument("--log", type=Path, required=True, help="Path to generated log file.")
    parser.add_argument("--truth", type=Path, default=None, help="Path to .truth.json sidecar.")
    parser.add_argument("--source", choices=["auth", "web"], default=None)
    parser.add_argument("--db", type=Path, default=None)
    parser.add_argument("--track-heap", action="store_true", help="Enable tracemalloc peak heap.")
    args = parser.parse_args()

    result = run_benchmark(
        args.log,
        truth_path=args.truth,
        source=args.source,
        db_path=args.db,
        track_heap=args.track_heap,
    )
    print(json.dumps(result, indent=2))
    if float(result["recall"]) < 1.0:
        sys.exit(1)


if __name__ == "__main__":
    main()
