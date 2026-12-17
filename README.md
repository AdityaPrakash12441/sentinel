# LogSentinel

**LogSentinel** is an offline, batch-mode cybersecurity log analyzer for Linux OpenSSH authentication logs (`auth.log`) and nginx/Apache combined web access logs. It streams logs line-by-line, evaluates declarative MITRE ATT&CK detection rules, persists findings to SQLite, and produces triage-ready JSON, Markdown, and self-contained HTML reports alongside a local web dashboard.

LogSentinel is **not** a SIEM: it runs no collection agents, performs no distributed ingestion or cloud telemetry forwarding, and does not provide real-time log tailing or authentication in v1.

---

## The Problem It Solves

During incident triage or post-compromise review, responders often need to inspect raw `auth.log` and `access.log` archives locally without standing up an ELK stack or Splunk instance. LogSentinel turns raw log files into structured, MITRE-mapped alerts with raw log evidence:

- **T1110 (Brute Force — Credential Access):** Distinguishes coordinated per-IP password spraying/brute force from distributed background noise using a true sliding window, and escalates severity to `critical` when a successful authentication follows the burst.
- **T1190 (Exploit Public-Facing Application / SQL Injection — Initial Access, OWASP A03:2021):** Normalizes URL-encoded request URIs (including double encoding) before matching declarative SQLi signatures while preserving the verbatim raw payload for triage.

---

## Quickstart (Under 10 Minutes)

```bash
# 1. Create a virtual environment and install dependencies
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 2. Generate a synthetic web access log with injected SQLi payloads (or use tests/fixtures/)
python3 scripts/gen_bench_log.py --size-mb 5 --out /tmp/sample_web.log --source web --inject-attacks 10 --seed 42

# 3. Run end-to-end analysis (parse -> detect -> SQLite -> JSON/Markdown/HTML reports)
python3 -m logsentinel.cli analyze /tmp/sample_web.log --source web --db data/logsentinel.db --report-dir reports/

# 4. Also analyze the OpenSSH brute-force fixture
python3 -m logsentinel.cli analyze tests/fixtures/auth_bruteforce.log --source auth --db data/logsentinel.db --report-dir reports/

# 5. Open the self-contained HTML report or start the local dashboard
open reports/report.html
python3 -m logsentinel.cli serve --db data/logsentinel.db --host 127.0.0.1 --port 8000
```

Visit `http://127.0.0.1:8000/` in a browser (works fully offline — Chart.js is vendored locally).

---

## Observed CLI, Report, and Dashboard Output

### `logsentinel analyze` Output (`tests/fixtures/auth_bruteforce.log`)

```text
LogSentinel Analysis Complete (run_id=1)
  Source   : auth (/Users/adityaprakash/Documents/cyber_sec/tests/fixtures/auth_bruteforce.log)
  Lines    : total=21 parsed=20 skipped=1
  Alerts   : 1 (T1110=1)
  Database : data/logsentinel.db
  Report (json): reports/report.json
  Report (md): reports/report.md
  Report (html): reports/report.html
```

### Markdown Report Excerpt (`auth_bruteforce.log` + `access_sqli.log`)

```markdown
# LogSentinel Security Report

- **Tool:** LogSentinel v0.1.0
- **Generated At:** `2026-12-17T16:00:00+00:00`

## Executive Summary

- **Total Alerts:** 7
- **By Severity:** critical=1, high=6, medium=0, low=0
- **By Technique:** T1190=6, T1110=1
- **Top Source IPs:** `45.155.205.91` (3), `91.240.118.172` (3), `185.220.101.42` (1)
```

### Dashboard Layout (Seeded from `auth_bruteforce.log` + `access_sqli.log`)

```text
+--------------------+--------------------------------------------------------------+
| [LS] LogSentinel   | [ Overview ]                                                 |
|                    | +---------+ +----------+ +------+ +--------+ +-----+         |
| > Overview         | |Total: 7 | |Crit:   1 | |Hi: 6 | |Med:  0 | |Lo:0 |         |
|   Alerts           | +---------+ +----------+ +------+ +--------+ +-----+         |
|   MITRE Coverage   | +---------------------------+ +----------------------------+ |
|   Log Sources      | | Severity Breakdown (Bar)  | | Techniques & Top Source IPs| |
|                    | | Crit:1  High:6            | | [T1190: 6] [T1110: 1]      | |
|                    | +---------------------------+ | 45.155.205.91 (3)          | |
|                    |                               | 91.240.118.172 (3)         | |
|                    |                               | 185.220.101.42 (1)         | |
|                    |                               +----------------------------+ |
| • Live stream(SSE) | Recent Alerts (Latest 10): #7..#1 (click -> #alerts detail)  |
+--------------------+--------------------------------------------------------------+
```

*(Note: A `Settings` tab is intentionally omitted in v1 because no `/config` API endpoint exists; nothing is fabricated.)*

---

## Detection Capabilities & MITRE ATT&CK Mapping

| Rule ID | Technique | Tactic | Source Type | Logic & Default Parameters |
| --- | --- | --- | --- | --- |
| `T1110-bruteforce` | `T1110` | Credential Access | `auth` | Per-IP sliding window (`>= 10` `failed_password`/`invalid_user` events within `300s`); deduplicates OpenSSH paired invalid-user lines; escalates to `critical` if `accepted_password`/`accepted_publickey` follows. |
| `T1190-sqli` | `T1190` | Initial Access (`OWASP A03:2021`) | `web` | URL-decodes (up to 2 passes) + lowercases URI, then matches `union\s+(all\s+)?select`, `\bor\s+1\s*=\s*1\b`, `sleep\s*\(\s*\d+\s*\)`, `information_schema`, stacked DML/DDL (`drop`/`insert`/`update`/`delete`), and `--` / `/*` comments. |

Rules are defined declaratively in [t1110_bruteforce.toml](file:///Users/adityaprakash/Documents/cyber_sec/logsentinel/detection/rules/t1110_bruteforce.toml) and [t1190_sqli.toml](file:///Users/adityaprakash/Documents/cyber_sec/logsentinel/detection/rules/t1190_sqli.toml), and thresholds can also be overridden via [config.toml](file:///Users/adityaprakash/Documents/cyber_sec/config.toml) or `LOGSENTINEL_*` environment variables.

---

## Architecture Summary

`log file` → `iter_parse` (pluggable registry, binary line-by-line streaming) → `DetectionEngine.process` (TOML rules) → `Database` (parameterized SQLite with WAL + length limits) → `ReportContext` (`json` / `md` / `html`) & `FastAPI` (`/alerts`, `/stats`, `/mitre`, `/run`, `/alerts/stream`) → vanilla JS dashboard.

See [docs/ARCHITECTURE.md](file:///Users/adityaprakash/Documents/cyber_sec/docs/ARCHITECTURE.md) for the full component diagram, technology trade-offs, SQLite schema, and extension points, and [docs/TRIAGE_JOURNAL.md](file:///Users/adityaprakash/Documents/cyber_sec/docs/TRIAGE_JOURNAL.md) for worked analyst triage notes on the test fixtures.

---

## Testing & Benchmarks

- **Test suite:** `84 passed` (`tests/test_foundation.py`, `test_parsers.py`, `test_detection_t1110.py`, `test_detection_t1190.py`, `test_storage.py`, `test_reporting.py`, `test_api.py`, `test_integration.py`, `test_security_inputs.py`, `test_regression.py`, `test_performance.py`).
- **Statement coverage (`sys.monitoring`):** `90.4%` (`parsers`), `89.7%` (`detection`), `94.2%` (`storage`), `98.1%` (`reporting`), `91.8%` overall.
- **100 MB benchmarks (Apple M1, Python 3.13.7, `--seed 42`):**
  - `web` (100.0 MB, 602,949 lines): `14.6009s` (**41,295.3 lines/sec**), `38.047 MB` peak RSS, `25/25` alerts (**recall 1.0**).
  - `auth` (100.0 MB, 980,639 lines): `12.8352s` (**76,402.0 lines/sec**), `37.469 MB` peak RSS, `20/20` alerts (**recall 1.0**).

Full methodology and module coverage appear in [docs/BENCHMARKS.md](file:///Users/adityaprakash/Documents/cyber_sec/docs/BENCHMARKS.md).

---

## Known Limitations

- **Batch / offline only:** Analyzes finite log files on demand; does not tail active files or ingest syslog/agent streams in real time.
- **Signature-based SQLi detection:** `T1190` matches normalized URI regex signatures; it will miss novel SQLi syntax, encrypted/post-body payloads, or second-order injection.
- **Supported log formats:** Built-in v1 parsers cover Linux OpenSSH `auth.log` and nginx/Apache combined/common access logs only (no Windows Event Logs or cloud audit logs).
- **Single-node SQLite storage:** Designed for local analyst triage (`WAL` mode + `SQLITE_LIMIT_LENGTH`), not multi-node or high-concurrency SIEM ingestion.
- **No API authentication in v1:** The local FastAPI server assumes trusted localhost execution (`127.0.0.1` binding and `allowed_roots` path restriction on `POST /run`, with no user login layer).

---

## Reproducing Every Number

```bash
# Full test suite
python3 -m pytest -v

# Coverage (when pytest-cov is installed)
python3 -m pytest --cov=logsentinel --cov-report=term-missing

# 100 MB Web benchmark
python3 scripts/gen_bench_log.py --size-mb 100 --out /tmp/bench_web.log --source web --inject-attacks 25 --seed 42
PYTHONPATH=. python3 benchmarks/bench.py --log /tmp/bench_web.log

# 100 MB Auth benchmark
python3 scripts/gen_bench_log.py --size-mb 100 --out /tmp/bench_auth.log --source auth --inject-attacks 20 --seed 42
PYTHONPATH=. python3 benchmarks/bench.py --log /tmp/bench_auth.log

# Lint
ruff check .
```
