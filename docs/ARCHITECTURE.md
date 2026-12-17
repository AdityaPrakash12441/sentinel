# LogSentinel Architecture

## System & Data Flow

```text
  [auth.log / access.log]
             |
             v  (binary line-by-line generator, max_line_length guard)
    logsentinel/parsers/
      ├── base.py   (@register_parser, iter_parse, detect_parser)
      ├── auth.py   (OpenSSH BSD & RFC 3339 syslog)
      └── web.py    (nginx / Apache combined & common)
             |
             v  Iterator[LogEvent]
    logsentinel/detection/
      ├── rules/*.toml  (t1110_bruteforce.toml, t1190_sqli.toml)
      ├── utils.py      (normalize_ip, normalize_uri, SlidingWindowTracker)
      └── engine.py     (DetectionEngine.process -> Iterator[Alert])
             |
             v  batch transaction (PRAGMA foreign_keys=ON, SQLITE_LIMIT_*)
    logsentinel/storage.py  <--->  data/logsentinel.db (SQLite WAL)
             |                              |
             v                              v
    logsentinel/reporting/          logsentinel/api/
      ├── base.py (ReportContext)     ├── app.py (CORS, StaticFiles)
      ├── json_report.py              └── routes.py (/health, /alerts,
      ├── markdown_report.py              /alerts/{id}, /alerts/stream,
      └── html_report.py (escaped)        /stats, /mitre, /run)
                                            |
                                            v
                                    logsentinel/web/ (vanilla JS + Chart.js)
```

---

## Technology Stack & Trade-Offs

| Layer | Choice | Why Chosen | Trade-Off / Rejected Alternative |
| --- | --- | --- | --- |
| Language | Python 3.11+ (`tomllib`, `sqlite3`, `ipaddress`, `re`) | Zero external config/DB drivers; fast regex & streaming I/O | Slower raw loop throughput than Rust/Go; mitigated via streaming generators (~41k–76k lines/sec) |
| Validation | Pydantic v2 | Strict `extra="forbid"` config/event schemas and FastAPI OpenAPI integration | Small per-event validation cost; avoided ORM overhead elsewhere |
| Storage | Stdlib `sqlite3` (no ORM) | Zero-setup single-file persistence shared by CLI and API, parameterized SQL | Not distributed or multi-writer scalable (rejected PostgreSQL server for v1 simplicity) |
| Rules | Declarative `.toml` + Python engine | Thresholds/signatures editable as data without code edits | Limited to sliding-window and regex primitives in v1 (rejected custom Python/DSL scripting) |
| API | FastAPI + Uvicorn + SSE | Typed responses, native OpenAPI docs, live `/alerts/stream` | Single-process local server without built-in auth |
| Frontend | Vanilla JS + HTML/CSS + vendored Chart.js | Zero build chain, zero npm, works 100% offline | Manual DOM helpers instead of JSX (rejected React/Vite build complexity) |

---

## Key Architectural Decisions

1. **Streaming Binary Ingestion (`iter_parse`)** — Files open in `"rb"` mode and yield one `LogEvent` at a time, enforcing `max_line_length` before UTF-8 decoding or regex matching. *Rejected:* `read().splitlines()`, which spikes RSS on 100 MB+ logs and exposes regexes to multi-megabyte lines.
2. **OpenSSH Paired-Event Deduplication** — OpenSSH logs both `Invalid user X from IP port P` and `Failed password for invalid user X from IP port P` for one login attempt. `SlidingWindowTracker` collapses matching `(username, port, pid)` pairs within 2 seconds so failed-attempt counts stay exact.
3. **One Connection Per Request (`storage.py`)** — File-backed SQLite opens a fresh configured connection per operation (`WAL` mode, `SQLITE_LIMIT_LENGTH`, `SQLITE_LIMIT_SQL_LENGTH`), avoiding cross-thread connection sharing bugs under Uvicorn. `:memory:` DBs retain an `RLock`-guarded single connection for tests.
4. **Shared `ReportContext`** — JSON, Markdown, and HTML renderers all consume `ReportContext` assembled from storage, guaranteeing identical counts across formats and pure determinism for a fixed `generated_at`.
5. **Strict XSS & Path Guardrails** — HTML reports pass all dynamic text through `html.escape(..., quote=True)`, frontend JS uses `textContent`/`createElement` exclusively (never `innerHTML`), and `POST /run` resolves paths and rejects anything outside `api.allowed_roots`.

---

## SQLite Schema & API Endpoints

- **Tables:**
  - `runs(id, started_at, finished_at, source, path, lines_total, lines_parsed, lines_skipped, alerts_created)`
  - `alerts(id, rule_id, technique_id, tactic, severity, source_ip, timestamp, evidence, raw_evidence, count, run_id, owasp_ref, status)`
- **Indexes:** `idx_alerts_technique`, `idx_alerts_severity`, `idx_alerts_source_ip`, `idx_alerts_timestamp`, `idx_alerts_run`.
- **API Endpoints:** `GET /health`, `GET /alerts`, `GET /alerts/stream`, `GET /alerts/{id}`, `GET /stats`, `GET /mitre`, `POST /run`.

---

## Extension Points

- **Adding a New Parser:** Create a new module under `logsentinel/parsers/` subclassing `BaseParser`, decorate it with `@register_parser("<name>")`, implement `can_parse(sample_lines)` and `parse_line(line) -> LogEvent | None`, and import it in `logsentinel/parsers/__init__.py`. Neither `DetectionEngine` nor `pipeline.py` needs changes.
- **Adding a New Detection Rule:** Drop a `.toml` file into `logsentinel/detection/rules/` defining `id`, `technique_id`, `tactic`, `severity`, `source_types`, and `[params]` (either `signatures = [...]` for normalized URI matching or `threshold`, `window_seconds`, `event_kinds` for sliding-window burst detection). `DetectionEngine` validates and compiles all `*.toml` rules at startup.
