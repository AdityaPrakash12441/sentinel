<div align="center">

# LogSentinel

**Lightweight, Offline Security Log Analyzer & MITRE ATT&CK Triage Engine**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite_WAL-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1110_%7C_T1190-red?style=flat-square)](https://attack.mitre.org/)
[![Tests](https://img.shields.io/badge/Tests-90_Passed-2ea44f?style=flat-square)](#performance-benchmarks--coverage)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

*Turn raw Linux `auth.log` and nginx/Apache `access.log` files into correlated, MITRE-mapped security alerts, standalone triage reports, and a local offline dashboard — with zero agents, zero Docker, and zero cloud dependencies.*

[Quickstart](#-quickstart-under-5-minutes) • [Capabilities](#-core-capabilities) • [Architecture](#-how-it-works) • [Detection Logic](#-detection-rules--mitre-attck-mapping) • [Benchmarks](#-performance-benchmarks--coverage) • [Limitations](#-known-limitations)

</div>

---

## Why LogSentinel?

When an SSH host gets hammered or a web server starts throwing HTTP `500`s, security engineers and sysadmins often need answers from raw log archives **right now** — without standing up Elasticsearch, Splunk, or a Kubernetes cluster.

**LogSentinel** bridges the gap between brittle `grep` one-liners and heavyweight SIEMs:

- **What it IS:** A deterministic, batch-mode log analyzer (`v0.1.0`) that streams gigabyte-scale logs in constant memory, applies declarative TOML detection rules, persists evidence to SQLite, and serves an offline-first triage UI.
- **What it is NOT:** It is **not** a distributed SIEM, does **not** run endpoint agents or real-time log tailing, and does **not** fabricate alerts or synthetic metrics.

---

## Core Capabilities

- **Memory-Safe Streaming Ingestion (`< 39 MB` RSS on 100 MB logs)**
  - Reads files line-by-line as binary generators (`iter_parse`), never loading entire logs into memory.
  - Enforces configurable line-length caps (`max_line_length`) and safe UTF-8 decoding (`errors="replace"`) so corrupted bytes or 100 KB payloads never crash the pipeline or trigger ReDoS.
  - Built-in pluggable parser registry (`@register_parser`): supports OpenSSH (`auth.log`, both BSD syslog and RFC 3339 timestamps) and nginx/Apache (`combined` & `common` access formats) with automatic format detection.

- **Explainable, Declarative Detection (`TOML` Rules)**
  - Rules live as data in `logsentinel/detection/rules/*.toml`, not hardcoded `if/elif` chains.
  - **T1110 (SSH Brute Force):** True per-IP sliding time windows (`collections.deque`) with automatic deduplication of OpenSSH's paired `Invalid user` + `Failed password` lines and automatic severity escalation (`high` → `critical`) if a successful login follows.
  - **T1190 (SQL Injection / OWASP A03:2021):** Multi-pass URL decoding (`%XX`, `+`, and double-encoding) + lowercasing before matching linear-time regex signatures, while preserving the verbatim raw payload for forensics.

- **Audit-Grade Storage & XSS-Safe Reporting**
  - Single-node SQLite (`WAL` mode, `PRAGMA foreign_keys = ON`, parameterized SQL only, `SQLITE_LIMIT_LENGTH` & `SQLITE_LIMIT_SQL_LENGTH` bounds).
  - Generates deterministic **JSON**, **Markdown**, and **self-contained HTML** reports from one shared `ReportContext`.
  - All attacker-controlled log fields are escaped (`html.escape` in HTML reports, triple-backtick fence neutralization in Markdown, `textContent`-only DOM rendering in the dashboard).

- **Offline-First Analyst Dashboard**
  - Dark-themed vanilla JS + HTML/CSS SPA served directly by FastAPI with **locally vendored Chart.js (`v4.6.3`)** — no npm, no React build step, no CDN required.
  - Live **Server-Sent Events (`/alerts/stream`)** with automatic 10-second polling fallback.
  - Interactive filtering by technique, severity, and source IP, expandable raw-log evidence drawers, MITRE ATT&CK matrix, and in-browser log analysis (`Log Sources` tab).

---

## How It Works

```mermaid
flowchart LR
    A["Raw Logs<br/>(auth.log / access.log)"] -->|stream binary lines| B["Pluggable Parsers<br/>(@register_parser)"]
    B -->|Iterator of LogEvent| C["Detection Engine<br/>(TOML Rules: T1110 & T1190)"]
    C -->|Alert + Raw Evidence| D[("SQLite Storage<br/>WAL + Parameterized SQL")]
    D --> E["Report Renderers<br/>(JSON / Markdown / HTML)"]
    D --> F["FastAPI Backend<br/>(REST + SSE /alerts/stream)"]
    F --> G["Offline Web Dashboard<br/>(Vanilla JS + Chart.js)"]
```

- **Pluggable by design:** Adding a new log format takes a single parser class decorated with `@register_parser("name")`. Adding a new detection rule takes a `.toml` file under `logsentinel/detection/rules/`.
- **Full architecture, SQLite schema, and design trade-offs:** See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## Quickstart (Under 5 Minutes)

### 1. Clone & Install

```bash
git clone https://github.com/AdityaPrakash12441/sentinel.git
cd sentinel
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Run Analysis on Built-In Realistic Fixtures

```bash
# Analyze an OpenSSH brute-force + compromise log
python3 -m logsentinel.cli analyze tests/fixtures/auth_bruteforce.log \
  --source auth --db data/logsentinel.db --report-dir reports/

# Analyze a web access log containing SQL injection probes
python3 -m logsentinel.cli analyze tests/fixtures/access_sqli.log \
  --source web --db data/logsentinel.db --report-dir reports/
```

### 3. Inspect Reports or Launch the Live Dashboard

```bash
# Open the self-contained offline HTML report
open reports/report.html

# Or generate a standalone Markdown / JSON report from stored alerts
python3 -m logsentinel.cli report --db data/logsentinel.db --format md

# Launch the FastAPI dashboard & REST API at http://127.0.0.1:8000
python3 -m logsentinel.cli serve --db data/logsentinel.db --host 127.0.0.1 --port 8000
```

> **Want to test with synthetic scale?** Generate a 5 MB or 100 MB log with known injected attacks:
> ```bash
> python3 scripts/gen_bench_log.py --size-mb 5 --out data/sample_web.log --source web --inject-attacks 10 --seed 42
> python3 -m logsentinel.cli analyze data/sample_web.log --source web --db data/logsentinel.db --report-dir reports/
> ```

---

## Detection Rules & MITRE ATT&CK Mapping

| Rule ID | Technique | Tactic | Target Log | Detection Logic & Defaults |
| --- | --- | --- | --- | --- |
| `T1110-bruteforce` | **T1110** | Credential Access | `auth` (`auth.log`) | Per-IP sliding window (`>= 10` `failed_password` / `invalid_user` events within `300s`). Escalates severity to **`critical`** if `accepted_password` or `accepted_publickey` follows. |
| `T1190-sqli` | **T1190** | Initial Access (`OWASP A03:2021`) | `web` (`access.log`) | Normalizes URI (double-URL-decode + lowercase) and matches `UNION [ALL] SELECT`, `OR 1=1`, `SLEEP(n)`, `information_schema`, stacked `DROP`/`INSERT`/`UPDATE`/`DELETE`, and `--` / `/*` comments. |

- **Per-IP isolation:** 5 different IPs each failing 3 times in 5 minutes (`tests/fixtures/auth_noisy.log`) produces **0 alerts**.
- **No OpenSSH double-counting:** Paired `Invalid user X` + `Failed password for invalid user X` lines for the same `(pid, port, username)` count as **1** failure, not 2.
- **Worked analyst triage examples:** See [docs/TRIAGE_JOURNAL.md](docs/TRIAGE_JOURNAL.md) for real walkthroughs on `auth_bruteforce.log`, `access_sqli.log`, and `auth_noisy.log`.

---

## CLI & REST API Reference

### CLI Commands

- `logsentinel analyze <path> [--source auth|web] [--config config.toml] [--db path] [--report-dir reports/]` — Stream-parse, detect, persist to SQLite, and write `report.json`, `report.md`, and `report.html`.
- `logsentinel serve [--host 127.0.0.1] [--port 8000] [--db path] [--config config.toml]` — Start the FastAPI API + static dashboard.
- `logsentinel report [--db path] [--run-id N] [--format json|md|html] [--out FILE]` — Render a report from persisted SQLite data.

### HTTP Endpoints

| Method & Path | Purpose | Security / Validation |
| --- | --- | --- |
| `GET /health` | Liveness check (`{"status": "ok"}`) | No DB mutation |
| `GET /alerts` | Filterable, paginated alert list (`technique`, `severity`, `source_ip`) | Bounds `limit <= 500` (`422` above) |
| `GET /alerts/{id}` | Full alert detail including `evidence` & `raw_evidence` | Validated `id >= 1`; `404` if absent |
| `GET /alerts/stream` | Live Server-Sent Events (`: heartbeat` + `event: alert`) | Non-blocking SQLite polling via threadpool |
| `GET /stats` | Totals by severity, technique, top 10 IPs, and ingestion runs | Aggregated strictly from SQLite |
| `GET /mitre` | MITRE ATT&CK coverage matrix (`GROUP BY` over `alerts`) | Aggregated strictly from SQLite |
| `POST /run` | Trigger `parse -> detect -> store` on a local log file | Path resolved and restricted to `api.allowed_roots` (`403` outside) |

---

## Real Observed Output

### CLI Output (`tests/fixtures/auth_bruteforce.log`)

```text
LogSentinel Analysis Complete (run_id=1)
  Source   : auth (/Users/adityaprakash/Documents/cyber_sec/tests/fixtures/auth_bruteforce.log)
  Lines    : total=21 parsed=20 skipped=1 malformed=0
  Alerts   : 1 (T1110=1)
  Database : data/logsentinel.db
  Report (json): reports/report.json
  Report (md): reports/report.md
  Report (html): reports/report.html
```

### Dashboard Overview (Seeded with `auth_bruteforce.log` + `access_sqli.log`)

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

*(Note: A `Settings` tab is intentionally omitted in v1 because no `/config` API endpoint exists; the UI never displays fabricated configuration or placeholder charts.)*

---

## Performance, Benchmarks & Coverage

All numbers below come from real local runs on **Apple M1 (16 GB RAM, Python 3.13.7)**:

- **Automated Test Suite:** **`90 passed`** across unit, fixture, API, SSE, regression, security/XSS, integration, and streaming-memory suites (`python3 -m pytest -v`).
- **Statement Coverage (`sys.monitoring`):** `90.4%` (`parsers`), `89.7%` (`detection`), `94.2%` (`storage`), `98.1%` (`reporting`), `91.5%` (`api`), **`91.8%` overall**.
- **100 MB Synthetic Benchmarks (`--seed 42`):**

| Benchmark | File Size | Lines | Wall Time | Throughput | Peak RSS | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Web (`T1190`)** | 100.0 MB | 602,949 | 14.60 s | **41,295.3 lines/s** | 38.05 MB | **1.00** (25/25) |
| **Auth (`T1110`)** | 100.0 MB | 980,639 | 12.84 s | **76,402.0 lines/s** | 37.47 MB | **1.00** (20/20) |

- **External Dataset Validation ([Security-Gym `exp_7d_brute_v4`](docs/SECURITY_GYM_VALIDATION.md)):**
  - Exported `804` `auth_log` rows (`401` malicious) from `4,891,541` total DB events (`1.93 GB` SQLite).
  - LogSentinel flagged **`22` alerts exclusively on the 6 ground-truth attacker IPs** (`0` false alerts on benign IPs), while strict timestamp-window scoring yielded `recall = 0.0` because Security-Gym's DB `timestamp` (`2012-12-30`–`2013-01-06`) was shifted independently of the BSD syslog text inside `raw_line` (`Mar  1` / `Dec  1`). Full analysis in [docs/SECURITY_GYM_VALIDATION.md](docs/SECURITY_GYM_VALIDATION.md).

### Reproduce Everything

```bash
# 1. Run full test suite
python3 -m pytest -v

# 2. Run 100 MB Web & Auth benchmarks
python3 scripts/gen_bench_log.py --size-mb 100 --out /tmp/bench_web.log --source web --inject-attacks 25 --seed 42
PYTHONPATH=. python3 benchmarks/bench.py --log /tmp/bench_web.log

python3 scripts/gen_bench_log.py --size-mb 100 --out /tmp/bench_auth.log --source auth --inject-attacks 20 --seed 42
PYTHONPATH=. python3 benchmarks/bench.py --log /tmp/bench_auth.log
```

---

## Known Limitations

- **Offline / Batch Only:** Analyzes finite log files on demand; does not tail live files or accept streaming syslog/agent push in v1.
- **Signature-Based SQLi Scope:** `T1190` inspects normalized HTTP request URIs/query strings; it does not inspect POST request bodies, encrypted payloads, or novel/obfuscated SQL syntax outside configured signatures.
- **Auth Brute-Force Scope (`v1`):** `T1110` targets OpenSSH `auth.log` authentication events (`failed_password`, `invalid_user`), not HTTP `401`/`403` login floods or directory scanning in `access.log`.
- **Supported Sources:** Linux OpenSSH `auth.log` and nginx/Apache combined/common access logs only (no Windows Event Logs or cloud audit logs).
- **Single-Node Local Tool:** Uses single-file SQLite storage and assumes trusted localhost operation (no user authentication layer on the API; path traversal on `POST /run` is blocked via `allowed_roots`).

---

## Documentation & Project Map

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — System design, data flow, SQLite schema, and how to add parsers/rules
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — 100 MB throughput/RSS methodology and per-module coverage breakdown
- [docs/TRIAGE_JOURNAL.md](docs/TRIAGE_JOURNAL.md) — Analyst triage template and 3 worked fixture investigations
- [docs/SECURITY_GYM_VALIDATION.md](docs/SECURITY_GYM_VALIDATION.md) — HuggingFace `exp_7d_brute_v4` dataset validation findings
- [docs/FRONTEND_CHECKLIST.md](docs/FRONTEND_CHECKLIST.md) — Manual browser verification checklist
- [config.toml](config.toml) — Documented runtime configuration defaults (`LOGSENTINEL_*` env overrides supported)
- [LICENSE](LICENSE) — MIT License
