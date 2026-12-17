#!/usr/bin/env python3
"""Deterministic synthetic log generator with sidecar ground-truth manifest."""

from __future__ import annotations

import argparse
import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

_NORMAL_URIS = (
    "/",
    "/static/css/app.8f3a.css",
    "/static/js/bundle.21c0.js",
    "/api/v1/health",
    "/api/v1/products?category=networking&page=1",
    "/api/v1/products?category=storage&page=3",
    "/docs/drop-down-navigation",
    "/blog/union-workers-select-committee",
    "/favicon.ico",
)

_USER_AGENTS = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
    "curl/8.7.1",
    "kube-probe/1.30",
)

_SQLI_PAYLOADS = (
    "/login?user=admin%27%20OR%201%3D1%20--&pass=x",
    "/api/v1/products?id=-1%20UNION%20SELECT%20username,password_hash%20FROM%20users--",
    "/api/v1/orders?order_id=1042%20AND%20SLEEP(5)--",
    "/search?q=x%27%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables%20--",
    "/api/v1/users?id=1;%20DROP%20TABLE%20audit_logs;--",
)


def generate_web_log(
    out_path: Path,
    *,
    target_bytes: int,
    inject_attacks: int,
    seed: int,
) -> dict[str, object]:
    """Generate a combined nginx access log with `inject_attacks` T1190 requests."""
    rng = random.Random(seed)  # noqa: S311
    out_path.parent.mkdir(parents=True, exist_ok=True)

    base_ts = datetime(2026, 6, 15, 0, 0, 0, tzinfo=UTC)
    clean_ips = [f"10.20.{i // 250}.{(i % 250) + 1}" for i in range(1, 200)]
    attacker_ips = [f"198.51.100.{100 + (i % 150)}" for i in range(max(1, inject_attacks))]

    est_lines = max(1, target_bytes // 175)
    inject_every = max(1, est_lines // max(1, inject_attacks)) if inject_attacks > 0 else 0

    lines_written = 0
    bytes_written = 0
    injected_ips: list[str] = []
    injected_payloads: list[str] = []
    idx = 0

    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as handle:
        while bytes_written < target_bytes or len(injected_payloads) < inject_attacks:
            ts = base_ts + timedelta(seconds=idx % 86400)
            ts_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")

            should_inject = (
                inject_attacks > 0
                and len(injected_payloads) < inject_attacks
                and (idx % inject_every == 0 or bytes_written >= target_bytes)
            )

            if should_inject:
                pos = len(injected_payloads)
                ip = attacker_ips[pos]
                uri = _SQLI_PAYLOADS[pos % len(_SQLI_PAYLOADS)]
                status = 403 if pos % 2 == 0 else 500
                line = (
                    f'{ip} - - [{ts_str}] "GET {uri} HTTP/1.1" '
                    f'{status} 512 "-" "sqlmap/1.8.4#stable"\n'
                )
                injected_ips.append(ip)
                injected_payloads.append(uri)
            else:
                ip = rng.choice(clean_ips)
                uri = rng.choice(_NORMAL_URIS)
                ua = rng.choice(_USER_AGENTS)
                status = 200 if idx % 17 != 0 else 304
                size = rng.randint(120, 18500)
                line = (
                    f'{ip} - - [{ts_str}] "GET {uri} HTTP/1.1" '
                    f'{status} {size} "https://app.example.internal/" "{ua}"\n'
                )

            handle.write(line)
            bytes_written += len(line.encode("utf-8"))
            lines_written += 1
            idx += 1

    return {
        "source": "web",
        "log_file": str(out_path),
        "seed": seed,
        "bytes": bytes_written,
        "lines": lines_written,
        "expected_alerts_total": len(injected_payloads),
        "expected_by_technique": {"T1190": len(injected_payloads)} if injected_payloads else {},
        "injected_ips": sorted(set(injected_ips)),
        "injected_payloads": injected_payloads,
    }


def generate_auth_log(
    out_path: Path,
    *,
    target_bytes: int,
    inject_attacks: int,
    seed: int,
    failures_per_burst: int = 12,
) -> dict[str, object]:
    """Generate an OpenSSH auth.log with `inject_attacks` distinct T1110 bursts."""
    rng = random.Random(seed)  # noqa: S311
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Start Jan 1 so even thousands of 6-minute-spaced bursts stay within one calendar year.
    base_ts = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    clean_ips = [f"10.10.{i // 250}.{(i % 250) + 1}" for i in range(1, 100)]
    users = ("ops", "deploy", "ci-runner", "ubuntu")

    est_lines = max(1, target_bytes // 115)
    inject_every = max(1, est_lines // max(1, inject_attacks)) if inject_attacks > 0 else 0

    lines_written = 0
    bytes_written = 0
    injected_ips: list[str] = []
    escalated_count = 0
    idx = 0

    with out_path.open("w", encoding="utf-8", buffering=1024 * 1024) as handle:
        while bytes_written < target_bytes or len(injected_ips) < inject_attacks:
            should_inject = (
                inject_attacks > 0
                and len(injected_ips) < inject_attacks
                and (idx % inject_every == 0 or bytes_written >= target_bytes)
            )
            if should_inject:
                camp_idx = len(injected_ips)
                octet_c = 1 + (camp_idx // 250)
                octet_d = 1 + (camp_idx % 250)
                attacker_ip = f"203.0.{octet_c}.{octet_d}"
                camp_start = base_ts + timedelta(minutes=camp_idx * 6)

                for attempt in range(failures_per_burst):
                    ts_str = (camp_start + timedelta(seconds=attempt * 5)).strftime(
                        "%b %d %H:%M:%S"
                    )
                    line = (
                        f"{ts_str} prod-bastion-01 sshd[{30000 + attempt}]: "
                        f"Failed password for deploy from {attacker_ip} "
                        f"port {50000 + attempt} ssh2\n"
                    )
                    handle.write(line)
                    bytes_written += len(line.encode("utf-8"))
                    lines_written += 1

                if camp_idx % 2 == 0:
                    ts_str = (
                        camp_start + timedelta(seconds=failures_per_burst * 5 + 4)
                    ).strftime("%b %d %H:%M:%S")
                    line = (
                        f"{ts_str} prod-bastion-01 sshd[39999]: "
                        f"Accepted password for deploy from {attacker_ip} "
                        "port 59999 ssh2\n"
                    )
                    handle.write(line)
                    bytes_written += len(line.encode("utf-8"))
                    lines_written += 1
                    escalated_count += 1

                injected_ips.append(attacker_ip)
                idx += 1
                continue

            ts = base_ts + timedelta(seconds=idx % 86400)
            ts_str = ts.strftime("%b %d %H:%M:%S")
            ip = rng.choice(clean_ips)
            user = rng.choice(users)
            line = (
                f"{ts_str} prod-bastion-01 sshd[{10000 + (idx % 20000)}]: "
                f"Accepted publickey for {user} from {ip} port {40000 + (idx % 10000)} ssh2\n"
            )
            handle.write(line)
            bytes_written += len(line.encode("utf-8"))
            lines_written += 1
            idx += 1

    return {
        "source": "auth",
        "log_file": str(out_path),
        "seed": seed,
        "bytes": bytes_written,
        "lines": lines_written,
        "expected_alerts_total": len(injected_ips),
        "expected_by_technique": {"T1110": len(injected_ips)} if injected_ips else {},
        "expected_escalations": escalated_count,
        "injected_ips": injected_ips,
        "injected_payloads": [],
    }


def generate_bench_fixture(
    out_path: Path,
    *,
    size_mb: float,
    source: str,
    inject_attacks: int,
    seed: int,
) -> tuple[Path, dict[str, object]]:
    """Generate a synthetic benchmark log and sidecar `.truth.json` file."""
    target_bytes = int(size_mb * 1024 * 1024)
    if source == "web":
        truth = generate_web_log(
            out_path,
            target_bytes=target_bytes,
            inject_attacks=inject_attacks,
            seed=seed,
        )
    elif source == "auth":
        truth = generate_auth_log(
            out_path,
            target_bytes=target_bytes,
            inject_attacks=inject_attacks,
            seed=seed,
        )
    else:
        raise ValueError(f"Unsupported source: {source!r}")

    truth_path = out_path.with_suffix(".truth.json")
    truth_path.write_text(json.dumps(truth, indent=2) + "\n", encoding="utf-8")
    return truth_path, truth


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate synthetic benchmark logs with ground-truth sidecar."
    )
    parser.add_argument("--size-mb", type=float, default=100.0)
    parser.add_argument("--out", type=Path, default=Path("/tmp/bench.log"))  # noqa: S108
    parser.add_argument("--source", choices=["auth", "web"], default="web")
    parser.add_argument("--inject-attacks", type=int, default=20)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    truth_path, truth = generate_bench_fixture(
        args.out,
        size_mb=args.size_mb,
        source=args.source,
        inject_attacks=args.inject_attacks,
        seed=args.seed,
    )
    output = {**truth, "truth_file": str(truth_path)}
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()
