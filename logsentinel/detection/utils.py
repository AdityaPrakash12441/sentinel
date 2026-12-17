"""Detection utilities: IP normalization, URI normalization, and sliding-window tracking."""

from __future__ import annotations

import ipaddress
from collections import deque
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import unquote_plus


def normalize_ip(raw_ip: str) -> str:
    """Canonicalize an IPv4 or IPv6 address, unwrapping IPv4-mapped IPv6 addresses."""
    cleaned = raw_ip.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    addr = ipaddress.ip_address(cleaned)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def normalize_uri(uri: str) -> str:
    """URL-decode (%XX and +) and lowercase a request URI before signature matching.

    Performs up to two decode passes when percent-encoding persists so simple
    double-encoding evasion (e.g. %2527) is normalized without altering raw_uri.
    """
    decoded = unquote_plus(uri)
    if "%" in decoded:
        second = unquote_plus(decoded)
        if second != decoded:
            decoded = second
    return decoded.lower()


@dataclass(frozen=True, slots=True)
class WindowEntry:
    """Single authentication failure entry tracked inside a per-IP sliding window."""

    timestamp: datetime
    username: str | None
    raw_line: str
    event_kind: str
    pid: int | None = None
    port: int | None = None
    invalid_user_flag: bool = False


class SlidingWindowTracker:
    """Per-source-IP sliding time window using bounded-aging deques."""

    def __init__(self, window_seconds: int) -> None:
        if window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        self.window_seconds = window_seconds
        self._windows: dict[str, deque[WindowEntry]] = {}
        self._latest_seen: dict[str, datetime] = {}

    def _evict_for_ip(self, ip: str, reference_ts: datetime) -> None:
        dq = self._windows.get(ip)
        if not dq:
            return
        while dq and (reference_ts - dq[0].timestamp).total_seconds() > self.window_seconds:
            dq.popleft()
        if not dq:
            self._windows.pop(ip, None)
            self._latest_seen.pop(ip, None)

    def add_failure(self, ip: str, entry: WindowEntry) -> tuple[list[WindowEntry], bool]:
        """Add a failure entry for `ip`, returning (current_window, was_deduplicated).

        Deduplicates OpenSSH's paired log lines where `Invalid user X from IP port P`
        is immediately followed by `Failed password for invalid user X from IP port P`
        for the same connection.
        """
        norm_ip = normalize_ip(ip)
        prev_latest = self._latest_seen.get(norm_ip)
        reference_ts = (
            entry.timestamp
            if prev_latest is None or entry.timestamp >= prev_latest
            else prev_latest
        )
        self._latest_seen[norm_ip] = reference_ts
        self._evict_for_ip(norm_ip, reference_ts)

        dq = self._windows.setdefault(norm_ip, deque())

        # Deduplicate paired OpenSSH Invalid user + Failed password for same attempt
        if entry.event_kind == "failed_password" and entry.invalid_user_flag:
            for idx in range(len(dq) - 1, -1, -1):
                prior = dq[idx]
                if (
                    prior.event_kind == "invalid_user"
                    and prior.username == entry.username
                    and prior.port == entry.port
                    and prior.pid == entry.pid
                    and abs((entry.timestamp - prior.timestamp).total_seconds()) <= 2.0
                ):
                    dq[idx] = entry
                    return list(dq), True

        dq.append(entry)
        return list(dq), False

    def clear_ip(self, ip: str) -> None:
        """Remove tracked failures for `ip`."""
        norm_ip = normalize_ip(ip)
        self._windows.pop(norm_ip, None)
        self._latest_seen.pop(norm_ip, None)

    def prune_stale(self, current_ts: datetime) -> None:
        """Prune expired IP state when stream time advances."""
        stale_ips = [
            ip
            for ip, latest in self._latest_seen.items()
            if (current_ts - latest).total_seconds() > self.window_seconds
        ]
        for ip in stale_ips:
            self._windows.pop(ip, None)
            self._latest_seen.pop(ip, None)
