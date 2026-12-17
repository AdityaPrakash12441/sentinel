"""Phase 4e tests: FastAPI endpoints, SSE stream, security bounds, and validation."""

from __future__ import annotations

import json
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from logsentinel.api import create_app
from logsentinel.config import ApiConfig, Settings
from logsentinel.models import Alert, Severity
from logsentinel.storage import Database

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class _CompatTestClient(TestClient):
    """Bridge starlette 0.35.1 TestClient with httpx 0.28.1 (which dropped `app=`)."""

    def __init__(self, app: Any, **kwargs: Any) -> None:
        orig_init = httpx.Client.__init__

        def _patched_init(client_self: httpx.Client, *args: Any, **inner_kw: Any) -> None:
            inner_kw.pop("app", None)
            orig_init(client_self, *args, **inner_kw)

        with patch.object(httpx.Client, "__init__", _patched_init):
            super().__init__(app, **kwargs)


def _make_client(
    tmp_path: Path,
    *,
    allowed_roots: list[Path] | None = None,
) -> tuple[TestClient, Database]:
    db = Database(tmp_path / "api_test.db")
    roots = allowed_roots if allowed_roots is not None else [FIXTURES_DIR.resolve()]
    settings = Settings(
        api=ApiConfig(
            allowed_roots=roots,
            cors_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
        )
    )
    settings.general.year_hint = 2026
    app = create_app(settings=settings, db=db, web_dir=tmp_path / "no_web_yet")
    return _CompatTestClient(app), db


def _seed_alerts(db: Database) -> list[int]:
    t0 = datetime(2026, 12, 17, 10, 0, 0, tzinfo=UTC)
    run_id = db.insert_run("auth", "auth_bruteforce.log", started_at=t0)
    alerts = [
        Alert(
            rule_id="T1110-bruteforce",
            technique_id="T1110",
            tactic="Credential Access",
            severity=Severity.CRITICAL,
            source_ip="185.220.101.42",
            timestamp=t0 + timedelta(seconds=10),
            count=15,
            evidence={"failure_count": 15, "escalation": True},
            raw_evidence=["Dec 17 02:13:49 host sshd[1]: Failed password"],
        ),
        Alert(
            rule_id="T1190-sqli",
            technique_id="T1190",
            tactic="Initial Access",
            owasp_ref="A03:2021",
            severity=Severity.HIGH,
            source_ip="45.155.205.91",
            timestamp=t0 + timedelta(seconds=20),
            count=1,
            evidence={"signatures": ["union\\s+select"], "raw_uri": "/?id=-1 UNION SELECT"},
            raw_evidence=['45.155.205.91 - - "GET /?id=-1 UNION SELECT HTTP/1.1" 500 100'],
        ),
        Alert(
            rule_id="T1190-sqli",
            technique_id="T1190",
            tactic="Initial Access",
            owasp_ref="A03:2021",
            severity=Severity.MEDIUM,
            source_ip="91.240.118.172",
            timestamp=t0 + timedelta(seconds=30),
            count=1,
            evidence={"signatures": ["(--|/\\*).*"], "raw_uri": "/q?x=1--"},
            raw_evidence=['91.240.118.172 - - "GET /q?x=1-- HTTP/1.1" 403 100'],
        ),
    ]
    ids = db.insert_alerts(alerts, run_id=run_id)
    db.update_run(
        run_id,
        finished_at=t0 + timedelta(seconds=31),
        lines_total=30,
        lines_parsed=28,
        lines_skipped=2,
        alerts_created=len(ids),
    )
    return ids


def test_health_endpoint(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}
    finally:
        db.close()


def test_alerts_pagination_and_filtering(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        _seed_alerts(db)

        page1 = client.get("/alerts", params={"limit": 2, "offset": 0})
        assert page1.status_code == 200
        body1 = page1.json()
        assert body1["total"] == 3
        assert len(body1["items"]) == 2
        assert body1["next_offset"] == 2

        page2 = client.get("/alerts", params={"limit": 2, "offset": 2})
        assert page2.status_code == 200
        body2 = page2.json()
        assert body2["total"] == 3
        assert len(body2["items"]) == 1
        assert body2["next_offset"] is None

        filtered_tech = client.get("/alerts", params={"technique": "T1190"})
        assert filtered_tech.status_code == 200
        assert filtered_tech.json()["total"] == 2

        filtered_sev = client.get("/alerts", params={"severity": "critical"})
        assert filtered_sev.status_code == 200
        assert filtered_sev.json()["total"] == 1
        assert filtered_sev.json()["items"][0]["source_ip"] == "185.220.101.42"

        filtered_ip = client.get("/alerts", params={"source_ip": "45.155.205.91"})
        assert filtered_ip.status_code == 200
        assert filtered_ip.json()["total"] == 1
    finally:
        db.close()


def test_alert_detail_and_404(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        ids = _seed_alerts(db)

        found = client.get(f"/alerts/{ids[0]}")
        assert found.status_code == 200
        data = found.json()
        assert data["id"] == ids[0]
        assert data["evidence"]["escalation"] is True
        assert data["raw_evidence"] == ["Dec 17 02:13:49 host sshd[1]: Failed password"]

        missing = client.get("/alerts/999999")
        assert missing.status_code == 404
        assert "not found" in missing.json()["detail"].lower()
    finally:
        db.close()


def test_stats_and_mitre_match_seeded_data(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        _seed_alerts(db)

        stats_resp = client.get("/stats")
        assert stats_resp.status_code == 200
        stats_data = stats_resp.json()
        assert stats_data["total_alerts"] == 3
        assert stats_data["by_severity"] == {"low": 0, "medium": 1, "high": 1, "critical": 1}
        assert stats_data["by_technique"] == {"T1190": 2, "T1110": 1}
        assert len(stats_data["runs"]) == 1
        assert stats_data["runs"][0]["alerts_created"] == 3

        mitre_resp = client.get("/mitre")
        assert mitre_resp.status_code == 200
        mitre_data = mitre_resp.json()
        assert mitre_data["total_techniques"] == 2
        assert mitre_data["items"] == [
            {
                "technique_id": "T1190",
                "tactic": "Initial Access",
                "rule_id": "T1190-sqli",
                "alert_count": 2,
            },
            {
                "technique_id": "T1110",
                "tactic": "Credential Access",
                "rule_id": "T1110-bruteforce",
                "alert_count": 1,
            },
        ]
    finally:
        db.close()


def test_run_rejects_paths_outside_allowed_roots(tmp_path: Path) -> None:
    outside_file = tmp_path / "secret.log"
    outside_file.write_text("Dec 17 00:00:00 host sshd[1]: Failed password\n", encoding="utf-8")

    client, db = _make_client(tmp_path, allowed_roots=[FIXTURES_DIR.resolve()])
    try:
        resp_outside = client.post("/run", json={"path": str(outside_file), "source": "auth"})
        assert resp_outside.status_code == 403

        traversal = str(FIXTURES_DIR / ".." / ".." / "etc" / "passwd")
        resp_traversal = client.post("/run", json={"path": traversal, "source": "auth"})
        assert resp_traversal.status_code == 403

        assert client.get("/alerts").json()["total"] == 0
    finally:
        db.close()


def test_run_valid_fixture_ingests_and_persists_alerts(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path, allowed_roots=[FIXTURES_DIR.resolve()])
    try:
        bf_path = str(FIXTURES_DIR / "auth_bruteforce.log")
        resp = client.post("/run", json={"path": bf_path, "source": "auth"})
        assert resp.status_code == 200
        run_data = resp.json()
        assert run_data["source"] == "auth"
        assert run_data["lines_total"] == 21
        assert run_data["lines_parsed"] == 20
        assert run_data["alerts_created"] == 1

        alerts_resp = client.get("/alerts").json()
        assert alerts_resp["total"] == 1
        assert alerts_resp["items"][0]["technique_id"] == "T1110"
        assert alerts_resp["items"][0]["severity"] == "critical"
    finally:
        db.close()


def test_alerts_limit_above_500_rejected(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        resp = client.get("/alerts", params={"limit": 501})
        assert resp.status_code == 422
    finally:
        db.close()


def test_alerts_sse_stream_heartbeat_and_live_alert(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        new_alert = Alert(
            rule_id="T1190-sqli",
            technique_id="T1190",
            tactic="Initial Access",
            owasp_ref="A03:2021",
            severity=Severity.HIGH,
            source_ip="198.51.100.77",
            timestamp=datetime(2026, 12, 17, 16, 5, 0, tzinfo=UTC),
            evidence={"signatures": ["sleep\\s*\\("], "raw_uri": "/?id=1 AND SLEEP(5)"},
            raw_evidence=['198.51.100.77 - - "GET /?id=1 HTTP/1.1" 200 10'],
        )

        def _delayed_insert() -> None:
            time.sleep(0.15)
            db.insert_alert(new_alert)

        writer = threading.Thread(target=_delayed_insert, daemon=True)
        writer.start()

        lines: list[str] = []
        with client.stream(
            "GET",
            "/alerts/stream",
            params={"poll_interval": 0.05, "timeout_seconds": 1.0, "max_events": 1},
        ) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            for line in response.iter_lines():
                lines.append(line)

        writer.join(timeout=2.0)

        assert ": heartbeat" in lines
        assert "event: alert" in lines
        data_lines = [line for line in lines if line.startswith("data: ")]
        assert len(data_lines) == 1
        pushed = json.loads(data_lines[0][len("data: ") :])
        assert pushed["source_ip"] == "198.51.100.77"
        assert pushed["technique_id"] == "T1190"
    finally:
        db.close()


def test_malformed_json_body_returns_422_without_stack_trace(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        resp = client.post(
            "/run",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 422
        body_text = resp.text
        assert "Traceback" not in body_text
        assert "File " not in body_text
    finally:
        db.close()


def test_cors_allows_localhost_and_blocks_untrusted_origin(tmp_path: Path) -> None:
    client, db = _make_client(tmp_path)
    try:
        allowed = client.get("/health", headers={"Origin": "http://localhost:8000"})
        assert allowed.status_code == 200
        assert allowed.headers.get("access-control-allow-origin") == "http://localhost:8000"

        blocked = client.get("/health", headers={"Origin": "https://evil.example"})
        assert blocked.status_code == 200
        assert "access-control-allow-origin" not in blocked.headers
    finally:
        db.close()


def test_static_frontend_and_vendored_chartjs_served(tmp_path: Path) -> None:
    db = Database(tmp_path / "static_test.db")
    settings = Settings(api=ApiConfig(allowed_roots=[FIXTURES_DIR.resolve()]))
    app = create_app(settings=settings, db=db)
    client = _CompatTestClient(app)
    try:
        index_resp = client.get("/")
        assert index_resp.status_code == 200
        assert "text/html" in index_resp.headers["content-type"]
        assert "LogSentinel" in index_resp.text
        assert "/vendor/chart.umd.min.js" in index_resp.text

        chart_resp = client.get("/vendor/chart.umd.min.js")
        assert chart_resp.status_code == 200
        assert "Chart.js" in chart_resp.text[:200]

        js_resp = client.get("/app.js")
        assert js_resp.status_code == 200
        assert "formatUtc" in js_resp.text

        css_resp = client.get("/styles.css")
        assert css_resp.status_code == 200
        assert "--bg:" in css_resp.text

        bad_id = client.get("/alerts/0")
        assert bad_id.status_code == 422
    finally:
        db.close()
