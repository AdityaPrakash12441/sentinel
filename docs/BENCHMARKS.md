# LogSentinel — Benchmarks & Test Coverage

## Methodology

- **Hardware:** Apple M1, 16 GB RAM, macOS (`Darwin arm64`)
- **Runtime:** Python `3.13.7` (single-threaded streaming pipeline, no multithreading or `PYTHON_JIT`)
- **SQLite:** Bundled SQLite `3.50.4` with `WAL` journal mode, `PRAGMA foreign_keys = ON`, `SQLITE_LIMIT_LENGTH = 1_000_000`, and `SQLITE_LIMIT_SQL_LENGTH = 100_000`
- **Synthetic Data:** Generated deterministically with `scripts/gen_bench_log.py` (`--seed 42`) and sidecar ground-truth `.truth.json` manifests
- **Measurement:** Wall-clock time via `time.perf_counter()`, OS peak resident memory via `resource.getrusage(resource.RUSAGE_SELF).ru_maxrss`, and recall (`alerts_found / alerts_expected`) via `benchmarks/bench.py`

> **Single-threaded design note:** Single-threaded streaming already sustains 41k–76k lines/sec and < 39 MB peak RSS on 100 MB logs, so adding worker threads or multiprocessing is unnecessary complexity at LogSentinel's offline batch scale.

---

## 100 MB Benchmark Results

| Source | Size | Lines | Wall Time (s) | Throughput (lines/sec) | Peak RSS (MB) | Alerts Found / Expected | Recall |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `web` (nginx combined) | 100.0 MB | 602,949 | 14.6009 | 41,295.3 | 38.047 | 25 / 25 | 1.0 |
| `auth` (OpenSSH) | 100.0 MB | 980,639 | 12.8352 | 76,402.0 | 37.469 | 20 / 20 | 1.0 |

### Raw Benchmark JSON Outputs

```json
{
  "source": "web",
  "size_mb": 100.0,
  "lines_total": 602949,
  "lines_parsed": 602949,
  "lines_skipped": 0,
  "seconds": 14.6009,
  "lines_per_sec": 41295.3,
  "peak_mb": 38.047,
  "peak_heap_mb": 0.0,
  "alerts_found": 25,
  "alerts_expected": 25,
  "recall": 1.0
}
```

```json
{
  "source": "auth",
  "size_mb": 100.0,
  "lines_total": 980639,
  "lines_parsed": 980639,
  "lines_skipped": 0,
  "seconds": 12.8352,
  "lines_per_sec": 76402.0,
  "peak_mb": 37.469,
  "peak_heap_mb": 0.0,
  "alerts_found": 20,
  "alerts_expected": 20,
  "recall": 1.0
}
```

*(Note: `peak_heap_mb` reports `0.0` unless `--track-heap` is passed so `tracemalloc` allocation tracking does not distort wall-clock throughput. Streaming Python heap bounds are separately verified under `tracemalloc` in `tests/test_performance.py` and `tests/test_integration.py`.)*

---

## Module Statement Coverage

Measured across the full test suite using Python `sys.monitoring` (`events.LINE`) because `pytest-cov` is not installed in the offline environment (`pytest_exit = 0`):

| Group / Module | Covered / Total Statements | Coverage |
| --- | --- | ---: |
| **Parsers** (`logsentinel/parsers/`) | **283 / 313** | **90.4%** |
| — `parsers/__init__.py` | 4 / 4 | 100.0% |
| — `parsers/auth.py` | 93 / 108 | 86.1% |
| — `parsers/base.py` | 115 / 125 | 92.0% |
| — `parsers/web.py` | 71 / 76 | 93.4% |
| **Detection** (`logsentinel/detection/`) | **236 / 263** | **89.7%** |
| — `detection/__init__.py` | 3 / 3 | 100.0% |
| — `detection/engine.py` | 181 / 200 | 90.5% |
| — `detection/utils.py` | 52 / 60 | 86.7% |
| **Storage** (`logsentinel/storage.py`) | **130 / 138** | **94.2%** |
| **Reporting** (`logsentinel/reporting/`) | **158 / 161** | **98.1%** |
| — `reporting/__init__.py` | 5 / 5 | 100.0% |
| — `reporting/base.py` | 55 / 58 | 94.8% |
| — `reporting/html_report.py` | 39 / 39 | 100.0% |
| — `reporting/json_report.py` | 9 / 9 | 100.0% |
| — `reporting/markdown_report.py` | 50 / 50 | 100.0% |
| **API** (`logsentinel/api/`) | **182 / 199** | **91.5%** |
| — `api/__init__.py` | 2 / 2 | 100.0% |
| — `api/app.py` | 30 / 38 | 78.9% |
| — `api/routes.py` | 150 / 159 | 94.3% |
| **Core & CLI** (`config`, `models`, `pipeline`, `cli`, `logging_config`) | **372 / 409** | **91.0%** |
| **Total (`logsentinel/`)** | **1,361 / 1,483** | **91.8%** |

---

## What Was Not Measured

- Multi-gigabyte (> 1 GB) log archives or disk-I/O-bound rotational HDD throughput
- Concurrent multi-process writes to the same SQLite database during active `POST /run` + CLI ingestion
- Windows Event Logs or compressed `.gz` log streams (not supported in v1)
- Browser-side Chart.js rendering frame times (frontend is verified via static-serving tests and `docs/FRONTEND_CHECKLIST.md`)

---

## How to Reproduce

```bash
# 1. Run the full test suite (including security, regression, and 5 MB CI perf tests)
python3 -m pytest -v

# 2. Generate and benchmark a 100 MB web access log
python3 scripts/gen_bench_log.py --size-mb 100 --out /tmp/bench_web.log --source web --inject-attacks 25 --seed 42
PYTHONPATH=. python3 benchmarks/bench.py --log /tmp/bench_web.log

# 3. Generate and benchmark a 100 MB OpenSSH auth log
python3 scripts/gen_bench_log.py --size-mb 100 --out /tmp/bench_auth.log --source auth --inject-attacks 20 --seed 42
PYTHONPATH=. python3 benchmarks/bench.py --log /tmp/bench_auth.log
```
