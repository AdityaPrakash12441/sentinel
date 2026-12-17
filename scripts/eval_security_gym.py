#!/usr/bin/env python3
"""Evaluate LogSentinel T1110 detection against Security-Gym exp_7d_brute_v4."""

from __future__ import annotations

import argparse
import json
import resource
import sys
import tempfile
import time
from bisect import bisect_left, bisect_right
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

# Ensure repo root is importable when invoked as `python scripts/eval_security_gym.py`.
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from logsentinel.config import Settings, load_config  # noqa: E402
from logsentinel.detection.utils import normalize_ip  # noqa: E402
from logsentinel.models import Alert  # noqa: E402
from logsentinel.pipeline import run_analysis  # noqa: E402
from logsentinel.storage import Database  # noqa: E402

DEFAULT_LOG_PATH = Path("data/security_gym_auth.log")
DEFAULT_TRUTH_PATH = Path("data/security_gym_truth.json")
DEFAULT_RESULTS_PATH = Path("docs/security_gym_results.json")
DEFAULT_WINDOW_SECONDS = 300


@dataclass(frozen=True, slots=True)
class TruthEvent:
    """Single malicious ground-truth event from Security-Gym."""

    timestamp: datetime
    src_ip: str
    username: str | None = None
    attack_type: str | None = None
    attack_stage: str | None = None


def parse_utc_timestamp(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp string to a timezone-aware UTC datetime."""
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def _safe_norm_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        return normalize_ip(ip)
    except ValueError:
        return ip.strip() or None


def evaluate_alerts(
    alerts: Sequence[Alert],
    truth_events: Sequence[TruthEvent],
    *,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> dict[str, Any]:
    """Match alerts against ground-truth malicious events and compute recall/precision.

    An alert is a TRUE POSITIVE if there exists a malicious truth event with
    `src_ip == alert.source_ip` and timestamp within
    `[alert.timestamp - window_seconds, alert.timestamp + window_seconds]`.
    Recall counts each covered truth event at most once.
    """
    if window_seconds < 0:
        raise ValueError("window_seconds must be >= 0")

    # Index truth timestamps per normalized source IP for O(log N) window queries.
    indexed: dict[str, list[tuple[datetime, int]]] = {}
    for idx, ev in enumerate(truth_events):
        ip_key = _safe_norm_ip(ev.src_ip)
        if not ip_key:
            continue
        ts_utc = (
            ev.timestamp.replace(tzinfo=UTC)
            if ev.timestamp.tzinfo is None
            else ev.timestamp.astimezone(UTC)
        )
        indexed.setdefault(ip_key, []).append((ts_utc, idx))

    ts_by_ip: dict[str, list[datetime]] = {}
    idx_by_ip: dict[str, list[int]] = {}
    for ip_key, pairs in indexed.items():
        pairs.sort(key=lambda pair: pair[0])
        ts_by_ip[ip_key] = [pair[0] for pair in pairs]
        idx_by_ip[ip_key] = [pair[1] for pair in pairs]

    delta = timedelta(seconds=window_seconds)
    covered_truth_indices: set[int] = set()
    alerts_tp = 0
    alerts_fp = 0

    for alert in alerts:
        ip_key = _safe_norm_ip(alert.source_ip)
        if not ip_key or ip_key not in ts_by_ip:
            alerts_fp += 1
            continue

        alert_ts = (
            alert.timestamp.replace(tzinfo=UTC)
            if alert.timestamp.tzinfo is None
            else alert.timestamp.astimezone(UTC)
        )
        ip_timestamps = ts_by_ip[ip_key]
        ip_indices = idx_by_ip[ip_key]

        lo = bisect_left(ip_timestamps, alert_ts - delta)
        hi = bisect_right(ip_timestamps, alert_ts + delta)

        if lo < hi:
            alerts_tp += 1
            for pos in range(lo, hi):
                covered_truth_indices.add(ip_indices[pos])
        else:
            alerts_fp += 1

    total_truth = len(truth_events)
    alerts_total = len(alerts)
    recall = (len(covered_truth_indices) / total_truth) if total_truth > 0 else 0.0
    precision = (alerts_tp / alerts_total) if alerts_total > 0 else 0.0

    return {
        "alerts_total": alerts_total,
        "alerts_tp": alerts_tp,
        "alerts_fp": alerts_fp,
        "truth_events_covered": len(covered_truth_indices),
        "malicious_events": total_truth,
        "recall": round(recall, 6),
        "precision": round(precision, 6),
        "window_seconds": window_seconds,
    }


def _peak_rss_mb() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return usage / (1024.0 * 1024.0)
    return usage / 1024.0


def _infer_year_hint(truth_events: Sequence[TruthEvent]) -> int | None:
    if not truth_events:
        return None
    return truth_events[0].timestamp.year


def run_evaluation(
    *,
    log_path: Path = DEFAULT_LOG_PATH,
    truth_path: Path = DEFAULT_TRUTH_PATH,
    results_path: Path = DEFAULT_RESULTS_PATH,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    threshold: int | None = None,
    config_path: Path | None = None,
) -> dict[str, Any]:
    """Run LogSentinel pipeline on exported Security-Gym auth_log and score metrics."""
    if not log_path.is_file():
        raise FileNotFoundError(f"Exported auth log not found: {log_path}")
    if not truth_path.is_file():
        raise FileNotFoundError(f"Truth sidecar not found: {truth_path}")

    raw_truth = json.loads(truth_path.read_text(encoding="utf-8"))
    raw_events = raw_truth.get("events", [])
    truth_events = [
        TruthEvent(
            timestamp=parse_utc_timestamp(item["timestamp"]),
            src_ip=str(item["src_ip"] or ""),
            username=item.get("username"),
            attack_type=item.get("attack_type"),
            attack_stage=item.get("attack_stage"),
        )
        for item in raw_events
        if item.get("src_ip")
    ]

    settings: Settings = load_config(config_path=config_path)
    inferred_year = _infer_year_hint(truth_events)
    if inferred_year is not None:
        settings.general.year_hint = inferred_year
    if threshold is not None:
        settings.detection.brute_force.threshold = threshold

    with tempfile.TemporaryDirectory() as tmp_dir:
        temp_db_path = Path(tmp_dir) / "security_gym_eval.db"
        t0 = time.perf_counter()
        with Database(temp_db_path) as db:
            summary = run_analysis(log_path, source="auth", config=settings, db=db)
            persisted_alerts, _total = db.query_alerts(limit=1_000_000, offset=0)
        elapsed = max(1e-9, time.perf_counter() - t0)

    metrics = evaluate_alerts(persisted_alerts, truth_events, window_seconds=window_seconds)

    output: dict[str, Any] = {
        "dataset": str(raw_truth.get("dataset", "exp_7d_brute_v4")),
        "source": str(raw_truth.get("source", "auth_log")),
        "auth_log_events": int(raw_truth.get("auth_log_events", summary.lines_total)),
        "malicious_events": int(raw_truth.get("malicious_events", len(truth_events))),
        "lines_parsed": summary.lines_parsed,
        "lines_skipped": summary.lines_skipped,
        "alerts_total": metrics["alerts_total"],
        "alerts_tp": metrics["alerts_tp"],
        "alerts_fp": metrics["alerts_fp"],
        "truth_events_covered": metrics["truth_events_covered"],
        "recall": metrics["recall"],
        "precision": metrics["precision"],
        "lines_per_sec": round(summary.lines_total / elapsed, 1),
        "peak_mb": round(_peak_rss_mb(), 3),
        "window_seconds": window_seconds,
        "threshold": settings.detection.brute_force.threshold,
        "elapsed_seconds": round(elapsed, 3),
    }

    results_path.parent.mkdir(parents=True, exist_ok=True)
    results_path.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate LogSentinel on Security-Gym auth_log.")
    parser.add_argument("--log", type=Path, default=DEFAULT_LOG_PATH)
    parser.add_argument("--truth", type=Path, default=DEFAULT_TRUTH_PATH)
    parser.add_argument("--out", type=Path, default=DEFAULT_RESULTS_PATH)
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--threshold", type=int, default=None)
    parser.add_argument("--config", type=Path, default=None)
    args = parser.parse_args()

    result = run_evaluation(
        log_path=args.log,
        truth_path=args.truth,
        results_path=args.out,
        window_seconds=args.window_seconds,
        threshold=args.threshold,
        config_path=args.config,
    )
    print(json.dumps(result, indent=2))
    if float(result["recall"]) == 0.0:
        sys.stderr.write("ERROR: recall == 0.0 on Security-Gym evaluation.\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
