"""Phase 6 performance & streaming-memory tests."""

from __future__ import annotations

import tracemalloc
from pathlib import Path

from benchmarks.bench import run_benchmark
from logsentinel.parsers import ParseStats, iter_parse
from scripts.gen_bench_log import generate_bench_fixture

# Conservative throughput floor for CI environments (single-threaded Python + Pydantic).
# Measured local throughput is significantly higher; see docs/BENCHMARKS.md.
MIN_LINES_PER_SEC_CI_FLOOR = 2_000.0


def test_performance_web_5mb_recall_and_memory_bounds(tmp_path: Path) -> None:
    log_path = tmp_path / "bench_web_5mb.log"
    _truth_path, truth = generate_bench_fixture(
        log_path,
        size_mb=5.0,
        source="web",
        inject_attacks=12,
        seed=42,
    )
    file_size_mb = log_path.stat().st_size / (1024.0 * 1024.0)
    assert file_size_mb >= 5.0
    assert truth["expected_alerts_total"] == 12

    result = run_benchmark(
        log_path,
        source="web",
        db_path=tmp_path / "bench_web.db",
        track_heap=True,
    )
    assert result["recall"] == 1.0
    assert result["alerts_found"] == 12
    assert float(result["peak_heap_mb"]) < (3.0 * file_size_mb)
    assert float(result["lines_per_sec"]) >= MIN_LINES_PER_SEC_CI_FLOOR


def test_performance_auth_5mb_recall_and_memory_bounds(tmp_path: Path) -> None:
    log_path = tmp_path / "bench_auth_5mb.log"
    _truth_path, truth = generate_bench_fixture(
        log_path,
        size_mb=5.0,
        source="auth",
        inject_attacks=8,
        seed=42,
    )
    file_size_mb = log_path.stat().st_size / (1024.0 * 1024.0)
    assert file_size_mb >= 5.0
    assert truth["expected_alerts_total"] == 8

    result = run_benchmark(
        log_path,
        source="auth",
        db_path=tmp_path / "bench_auth.db",
        track_heap=True,
    )
    assert result["recall"] == 1.0
    assert result["alerts_found"] == 8
    assert float(result["peak_heap_mb"]) < (3.0 * file_size_mb)
    assert float(result["lines_per_sec"]) >= MIN_LINES_PER_SEC_CI_FLOOR


def test_iter_parse_does_not_accumulate_file_in_memory(tmp_path: Path) -> None:
    log_path = tmp_path / "stream_only_5mb.log"
    generate_bench_fixture(
        log_path,
        size_mb=5.0,
        source="web",
        inject_attacks=5,
        seed=7,
    )
    file_size_bytes = log_path.stat().st_size
    stats = ParseStats(source_file=str(log_path), source_type="web")

    tracemalloc.start()
    try:
        parsed_count = 0
        for _event in iter_parse(log_path, "web", summary=stats, compute_sha256=False):
            parsed_count += 1
        _cur, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert parsed_count == stats.lines_parsed
    assert parsed_count > 20_000
    # Streaming peak Python heap remains a small fraction of the 5MB file
    assert peak_bytes < (file_size_bytes * 0.25)
