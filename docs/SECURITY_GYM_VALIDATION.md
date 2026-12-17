# Security-Gym Real-World Dataset Validation (`exp_7d_brute_v4`)

## Dataset & Provenance

- **HuggingFace Repository:** `j-klawson/security-gym-v4` (`repo_type="dataset"`)
- **Compressed Artifact:** `exp_7d_brute_v4.db.zst` (~164 MB compressed)
- **Decompressed SQLite DB:** `data/exp_7d_brute_v4.db`
  - **Size:** `2,020,184,064` bytes (`1926.60 MiB`)
  - **SHA-256:** `ce6efab3cd17d7d21b2bf34cff675f747276e4d2307df8408fbe141982419cbb`

---

## Export Counts (`scripts/extract_auth_log.py`)

| Query | Count |
| --- | ---: |
| `SELECT COUNT(*) FROM events` | `4,891,541` |
| `SELECT COUNT(*) FROM events WHERE source = 'auth_log'` | `804` |
| `SELECT COUNT(*) FROM events WHERE source = 'auth_log' AND is_malicious = 1` | `401` |

*(Exported to `data/security_gym_auth.log` [804 lines] and `data/security_gym_truth.json` [401 malicious rows].)*

---

## Evaluation Command

```bash
python3 scripts/fetch_security_gym.py
python3 scripts/extract_auth_log.py
python3 scripts/eval_security_gym.py
```

---

## Results (`docs/security_gym_results.json`)

| Metric | Value |
| --- | ---: |
| `alerts_total` | `22` |
| `alerts_tp` | `0` |
| `alerts_fp` | `22` |
| `truth_events_covered` | `0` / `401` |
| `recall` | `0.0` |
| `precision` | `0.0` |
| `lines_parsed` / `lines_skipped` | `448` / `356` |
| `lines_per_sec` | `48,701.7` |
| `peak_mb` (RSS) | `37.016` |
| `window_seconds` / `threshold` | `300` / `10` |

`scripts/eval_security_gym.py` exited with code `1` (`ERROR: recall == 0.0 on Security-Gym evaluation`), as required when strict timestamp-window matching yields zero recall.

---

## Honest Analysis

1. **Why strict timestamp-window `recall` and `precision` are `0.0` (root cause observed in `exp_7d_brute_v4.db`):**
   Querying `events` directly reveals that Security-Gym shifted the database `timestamp` column to a 7-day simulation window (`2012-12-30T06:26:07-05:00` through `2013-01-06T05:19:38-05:00`), **without rewriting the BSD syslog month/day embedded inside `raw_line`**:
   - Malicious (`is_malicious=1`) `raw_line` entries retain `Mar  1 17:43:29`–`Mar  1 17:51:07` (while their DB `timestamp` is `2012-12-30`–`2013-01-05`).
   - Benign (`is_malicious=0`) `raw_line` entries retain `Dec  1`–`Dec  7` (e.g., `sshd[7870]: Connection from 42.117.7.53 port 45209`).
   - Because `AuthLogParser` parses the timestamp literally from `raw_line`, all 22 triggered `T1110` alerts carry `2012-03-01T17:45..17:51+00:00`, which falls ~10 months outside the `[timestamp - 300s, timestamp + 300s]` window around `events.timestamp` (`2012-12-30..2013-01-05`).
   - In addition, exporting `ORDER BY events.timestamp` interleaves `Dec  1` lines with `Mar  1` lines; whenever a `Dec  1` event follows a `Mar  1` burst in `raw_line` time, `DetectionEngine` flushes the open `Mar  1` burst early (`Dec 1 - Mar 1 > 300s`), splitting 6 attacker IPs into 22 alerts.
2. **What the detector actually found (unscored IP-level observation):**
   All `22` emitted alerts targeted the exact 6 malicious source IPs present in `auth_log` (`192.168.2.101`, `192.168.2.102`, `192.168.2.103`, `192.168.2.106`, `192.168.2.107`, `192.168.2.108`) with zero alerts on benign IPs (`42.117.7.53`, `212.10.144.163`), and `356` informational `sshd: Connection from ...` lines were cleanly ignored by `AuthLogParser` (`lines_skipped=356`).
3. **Reference Baseline Context:**
   The official Security-Gym baseline reports `threshold(5)` at precision `1.000` / recall `0.005` on the **mixed `exp_30d_heavy_v4` stream** (where `auth_log` is a small fraction of 4.89M+ mostly eBPF/web events). Our single-source `auth_log` extract from `exp_7d_brute_v4` is **not directly comparable** to that 30-day mixed stream.
4. **What Was Not Tested:**
   - `ebpf_file` (4,442,689 rows), `ebpf_process` (214,577), `ebpf_network` (118,092), `web_access` (114,335), `journal` (696 malicious JSON audit records), `syslog` (325), and `web_error` (23) in `exp_7d_brute_v4.db`.
   - The 30-day mixed `exp_30d_heavy_v4` stream.
   - Re-aligning `raw_line` syslog timestamps to `events.timestamp` (kept unmodified pending user approval).

---

## How to Reproduce

```bash
# 1. Run matching unit tests
python3 -m pytest tests/test_security_gym_eval.py -v

# 2. Fetch, extract, and evaluate
python3 scripts/fetch_security_gym.py
python3 scripts/extract_auth_log.py
python3 scripts/eval_security_gym.py
```
