# LogSentinel Triage Journal

Analyst triage template and three worked examples generated directly from running LogSentinel on the repository fixtures (`tests/fixtures/`).

---

## Triage Entry Template

```markdown
### [Alert #<id>] <Rule ID> — <Technique> (<Severity>)
- **Source IP:** `<ip>`
- **Timestamp (UTC):** `<iso-timestamp>`
- **Summary Evidence:** <key fields from alert.evidence>
- **What I Would Check Next:**
  1. <host / auth / application context check>
  2. <correlation across logs or identity providers>
- **Escalate?:** Yes / No — <rationale>
- **False-Positive Note:** <conditions where benign traffic could look similar>
```

---

## Worked Examples (Real Fixture Outputs)

### 1. `auth_bruteforce.log` — Alert #1 (`T1110-bruteforce`, `CRITICAL`)

- **Run Telemetry:** `run_id=1`, `lines_total=21`, `lines_parsed=20`, `lines_skipped=1`, `alerts_created=1`
- **Source IP:** `185.220.101.42`
- **Timestamp (UTC):** `2026-12-17T02:13:49+00:00`
- **Summary Evidence:**
  - `failure_count`: `15` within `300s` (`02:11:05Z` to `02:13:49Z`)
  - `usernames`: `["admin", "deploy", "oracle", "postgres", "root", "ubuntu"]`
  - `escalation`: `true` (`compromised_user="deploy"`, `compromise_timestamp="2026-12-17T02:14:02+00:00"`)
  - First raw line: `Dec 17 02:11:05 prod-bastion-01 sshd[20140]: Failed password for root from 185.220.101.42 port 59100 ssh2`
- **What I Would Check Next:**
  1. Check shell history, `sudo` invocations, SSH `authorized_keys`, and newly spawned processes for user `deploy` on `prod-bastion-01` after `02:14:02Z`.
  2. Verify whether `185.220.101.42` is a known Tor exit or external scanner and inspect outbound network connections from `prod-bastion-01`.
- **Escalate?:** **Yes (Immediate Incident Response)** — A 15-attempt multi-username brute force ended in an `Accepted password` authentication for `deploy`, indicating likely credential compromise.
- **False-Positive Note:** Virtually zero FP risk here because multiple non-existent usernames (`admin`, `oracle`, `postgres`) preceded a successful password login from the same external IP.

---

### 2. `access_sqli.log` — Alerts #2–#7 (`T1190-sqli`, `HIGH`, `OWASP A03:2021`)

- **Run Telemetry:** `run_id=2`, `lines_total=8`, `lines_parsed=8`, `lines_skipped=0`, `alerts_created=6`
- **Source IPs:** `45.155.205.91` (3 alerts, `sqlmap/1.8.4#stable`) and `91.240.118.172` (3 alerts, `python-requests/2.32.3`)
- **Representative Alert (#5):**
  - **Timestamp (UTC):** `2026-12-17T11:02:05+00:00`
  - **Method / Status:** `GET` / `500`
  - **Matched Signatures:** `["union\\s+(all\\s+)?select", "information_schema", "(--|/\\*).*"]`
  - **Raw URI:** `/search?q=x%27%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables%20--`
  - **Normalized URI:** `/search?q=x' union select table_name from information_schema.tables --`
- **What I Would Check Next:**
  1. Prioritize HTTP `200` and `500` responses first: `/api/v1/orders?order_id=1042%20AND%20SLEEP(5)--` returned `200` (Alert #4) and `/search` + `/api/v1/products` returned `500` (Alerts #3, #5), indicating potential backend SQL error leakage or blind time-based injection.
  2. Inspect database query logs and application stack traces around `11:01:14Z`–`11:02:18Z` and verify parameterized queries on `/search`, `/api/v1/products`, and `/api/v1/orders`.
- **Escalate?:** **Yes (High Priority AppSec Escalation)** — Active automated `sqlmap` and scripted probing combined with HTTP `500` / `200` responses suggests vulnerable endpoints rather than purely blocked `403` probes.
- **False-Positive Note:** Signature rules matching `--` or `/*` can occasionally fire if benign search/CMS URLs include literal double-hyphens; always inspect `raw_uri` and `status` together.

---

### 3. `auth_noisy.log` — Clean Triage Baseline (`0` Alerts)

- **Run Telemetry:** `run_id=3`, `lines_total=15`, `lines_parsed=15`, `lines_skipped=0`, `alerts_created=0`
- **Source IPs Observed (raw parsed events):** `198.51.100.11`, `198.51.100.12`, `198.51.100.13`, `198.51.100.14`, `198.51.100.15` (3 `failed_password` events each within 4 minutes)
- **Why No Alert Fired:** Although the file contains 15 total failed logins within 5 minutes, `SlidingWindowTracker` tracks failures per normalized `source_ip`; each IP stayed below the `T1110` threshold (`threshold = 10`).
- **What I Would Check Next:**
  1. No immediate brute-force alert to escalate under single-IP `T1110` rules.
  2. During periodic threat hunting, check whether distributed low-and-slow spraying across a `/24` subnet is targeting a single high-value account (a future multi-IP / password-spraying rule candidate).
- **Escalate?:** **No** — Expected suppression of low-volume per-IP Internet SSH scan noise.
- **False-Positive Note:** Suppressing per-IP noise below threshold avoids alert fatigue, at the intentional trade-off that distributed botnet spraying (< 10 attempts per IP) is out of scope for v1 `T1110`.
