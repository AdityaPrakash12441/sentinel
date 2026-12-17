#!/usr/bin/env python3
"""Export auth_log raw lines and ground-truth malicious events from Security-Gym SQLite DB."""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path

DEFAULT_DB = Path("data/exp_7d_brute_v4.db")
DEFAULT_LOG_OUT = Path("data/security_gym_auth.log")
DEFAULT_TRUTH_OUT = Path("data/security_gym_truth.json")


def extract_auth_log(
    db_path: Path = DEFAULT_DB,
    *,
    log_out: Path = DEFAULT_LOG_OUT,
    truth_out: Path = DEFAULT_TRUTH_OUT,
) -> dict[str, int | str]:
    """Read Security-Gym DB read-only and stream-export auth_log + truth sidecar."""
    if not db_path.is_file():
        raise FileNotFoundError(f"Security-Gym database not found: {db_path}")

    log_out.parent.mkdir(parents=True, exist_ok=True)
    truth_out.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(f"file:{db_path.resolve()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        total_events = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
        auth_events = int(
            conn.execute("SELECT COUNT(*) FROM events WHERE source = 'auth_log'").fetchone()[0]
        )
        malicious_auth_events = int(
            conn.execute(
                "SELECT COUNT(*) FROM events WHERE source = 'auth_log' AND is_malicious = 1"
            ).fetchone()[0]
        )
        print("Sanity counts:")
        print(f"  total_events          : {total_events}")
        print(f"  auth_log_events       : {auth_events}")
        print(f"  malicious_auth_events : {malicious_auth_events}")

        sample_rows = conn.execute(
            "SELECT timestamp, raw_line, is_malicious, src_ip "
            "FROM events WHERE source = 'auth_log' LIMIT 3"
        ).fetchall()
        for idx, row in enumerate(sample_rows, start=1):
            print(
                f"  sample[{idx}] ts={row['timestamp']} mal={row['is_malicious']} "
                f"ip={row['src_ip']} raw={row['raw_line']!r}"
            )

        truth_events: list[dict[str, str | None]] = []
        exported_lines = 0
        cursor = conn.execute(
            """
            SELECT timestamp, raw_line, is_malicious, attack_type, attack_stage,
                   src_ip, username
            FROM events
            WHERE source = 'auth_log'
            ORDER BY timestamp ASC
            """
        )
        with log_out.open("w", encoding="utf-8", buffering=1024 * 1024) as log_handle:
            for row in cursor:
                raw_line = str(row["raw_line"]).rstrip("\r\n")
                log_handle.write(raw_line + "\n")
                exported_lines += 1
                if int(row["is_malicious"]) == 1:
                    truth_events.append(
                        {
                            "timestamp": str(row["timestamp"]),
                            "src_ip": str(row["src_ip"]) if row["src_ip"] is not None else None,
                            "username": (
                                str(row["username"]) if row["username"] is not None else None
                            ),
                            "attack_type": (
                                str(row["attack_type"])
                                if row["attack_type"] is not None
                                else None
                            ),
                            "attack_stage": (
                                str(row["attack_stage"])
                                if row["attack_stage"] is not None
                                else None
                            ),
                        }
                    )
    finally:
        conn.close()

    sidecar = {
        "dataset": "exp_7d_brute_v4",
        "source": "auth_log",
        "total_db_events": total_events,
        "auth_log_events": exported_lines,
        "malicious_events": len(truth_events),
        "events": truth_events,
    }
    truth_out.write_text(json.dumps(sidecar, indent=2) + "\n", encoding="utf-8")

    print("Export complete:")
    print(f"  log_out          : {log_out} ({exported_lines} lines)")
    print(f"  truth_out        : {truth_out} ({len(truth_events)} malicious rows)")
    return {
        "total_db_events": total_events,
        "auth_log_events": exported_lines,
        "malicious_events": len(truth_events),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Extract auth_log and truth from Security-Gym.")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--log-out", type=Path, default=DEFAULT_LOG_OUT)
    parser.add_argument("--truth-out", type=Path, default=DEFAULT_TRUTH_OUT)
    args = parser.parse_args()
    extract_auth_log(args.db, log_out=args.log_out, truth_out=args.truth_out)


if __name__ == "__main__":
    main()
