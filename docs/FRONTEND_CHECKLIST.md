# LogSentinel Frontend Manual Verification Checklist

Use this checklist to verify the static dashboard served at `http://127.0.0.1:8000/`.

## 1. Empty State Verification
- [ ] Start with a fresh SQLite database and open `http://127.0.0.1:8000/`.
- [ ] Confirm **Overview** displays `0` across all 5 stat cards and shows `"No alerts detected — severity chart will render when detections are stored."` (no fake chart).
- [ ] Confirm **MITRE Coverage** shows `"No alerts detected — no MITRE ATT&CK techniques triggered."`.
- [ ] Confirm **Log Sources** shows `"No runs yet."`.
- [ ] Confirm the sidebar status indicator displays `Live stream (SSE)` (green dot) or `Polling fallback (10s)` if SSE is closed.

## 2. Log Ingestion via Log Sources (`POST /run`)
- [ ] Navigate to **Log Sources** (`#sources`).
- [ ] Enter `tests/fixtures/auth_bruteforce.log`, select `OpenSSH auth.log (auth)`, and click **Run Analysis**.
- [ ] Verify the returned summary card shows `lines_total = 21`, `lines_parsed = 20`, `alerts_created = 1`, and the run appears in **Ingestion History**.
- [ ] Enter `tests/fixtures/access_sqli.log`, select `Nginx / Apache access (web)`, and click **Run Analysis**.
- [ ] Verify `alerts_created = 6` and the second run appears in **Ingestion History**.
- [ ] Test path-traversal guard: submit `/etc/passwd` and confirm the inline error banner displays `Path is outside configured allowed_roots` (HTTP 403).

## 3. Data Parity with API (`curl`)
- [ ] Run `curl -s http://127.0.0.1:8000/stats` and confirm Overview stat cards (`total_alerts = 7`, `critical = 1`, `high = 6`) match byte-for-byte.
- [ ] Run `curl -s http://127.0.0.1:8000/mitre` and confirm **MITRE Coverage** table + bar chart match (`T1190`: `6`, `T1110`: `1`).

## 4. Alerts Filtering, Pagination & XSS Guard
- [ ] Navigate to **Alerts** (`#alerts`).
- [ ] Filter by Technique `T1190`, Severity `high`, or Source IP `45.155.205.91` and verify matching rows and counts.
- [ ] Click an alert row to expand structured `evidence` and `raw_evidence`.
- [ ] Ingest a test log line containing `<script>alert(1)</script>` (e.g. via SQLi fixture/test DB) and expand the alert row: confirm `<script>alert(1)</script>` renders strictly as literal monospace text with **no** script execution.

## 5. Responsive Layout (< 768px)
- [ ] Resize the browser viewport below `768px` and verify the sidebar collapses cleanly to a top bar and stat/panel grids stack into a single column with no horizontal overflow.
