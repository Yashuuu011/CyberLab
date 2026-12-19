"""Tests for real-time WebSocket /ws/live, writable alert/target/scan routes, and CORS hygiene."""

from app.config import Settings
from app.core import crud


def _login(client, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_cors_origins_strip_trailing_slashes():
    s = Settings(
        cors_origins="https://cyber-lab-eight.vercel.app/, http://localhost:5173/ , http://127.0.0.1:5173"
    )
    assert s.cors_origin_list == [
        "https://cyber-lab-eight.vercel.app",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]


def test_interactive_alert_target_and_scan_crud(client, test_db_session, user_factory):
    user_factory("web_admin", "WebAdmin123!", "admin")
    hdr = _login(client, "web_admin", "WebAdmin123!")

    # Create & delete alert from UI
    a = client.post(
        "/api/alerts",
        json={
            "module": "manual",
            "title": "Research note from web UI",
            "severity": "MEDIUM",
            "target": "127.0.0.1",
            "description": "Verified write path",
        },
        headers=hdr,
    )
    assert a.status_code == 201, a.text
    alert_id = a.json()["id"]
    assert client.delete(f"/api/alerts/{alert_id}", headers=hdr).status_code == 200

    # Add & delete authorized target from UI
    t = client.post(
        "/api/scopes/targets",
        json={"target": "lab-demo.invalid", "target_type": "domain", "description": "UI test"},
        headers=hdr,
    )
    assert t.status_code == 201, t.text
    target_id = t.json()["id"]
    assert client.delete(f"/api/scopes/targets/{target_id}", headers=hdr).status_code == 200

    # Delete completed scan from Scan History
    s = crud.create_scan(
        test_db_session,
        scan_uid="del-scan-0001",
        scan_type="web_recon",
        module_name="web_recon",
        target="http://127.0.0.1:8000",
        status="completed",
    )
    d = client.delete(f"/api/unified/scans/{s.scan_uid}")
    assert d.status_code == 200
    assert d.json()["deleted"] is True


def test_live_websocket_streams_snapshot(client):
    with client.websocket_connect("/ws/live") as ws:
        msg = ws.receive_json()
        assert msg["type"] == "snapshot"
        assert msg["health"]["status"] == "ok"
        assert "metrics" in msg["dashboard"]

