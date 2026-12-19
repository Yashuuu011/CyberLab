"""Comprehensive Phase 3 backend tests (health, auth, RBAC, DB, validation, modules, audit)."""

import pytest
from sqlalchemy import select

from app.core.audit import verify_audit_chain
from app.core.models import AuditLog, User
from app.core.security import verify_password


def _login(client, username: str, password: str) -> dict:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_core_health_info_modules_overview(client):
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["status"] == "ok"
    assert h.json()["database"]["status"] == "connected"
    assert h.json()["data_source"] == "REAL_LIVE"

    info = client.get("/api/system/info")
    assert info.status_code == 200
    assert info.json()["registered_modules"] == 9
    assert info.json()["security_controls"]["password_hashing"] == "Argon2id"

    mods = client.get("/api/modules")
    assert mods.status_code == 200
    assert mods.json()["count"] == 9

    ov = client.get("/api/dashboard/overview")
    assert ov.status_code == 200
    assert ov.json()["contains_simulated_data"] is True
    assert ov.json()["kpis"]["total_scans"] >= 1


def test_authentication_argon2_jwt_and_refresh(client, test_db_session, user_factory):
    user_factory("alice", "StrongPass123!", "analyst")

    # Ensure password is NOT stored in plain text
    db_user = test_db_session.execute(select(User).where(User.username == "alice")).scalar_one()
    assert db_user.hashed_password != "StrongPass123!"
    assert db_user.hashed_password.startswith("$argon2id$")
    assert verify_password("StrongPass123!", db_user.hashed_password)

    # Wrong password rejected
    bad = client.post("/api/auth/login", json={"username": "alice", "password": "WrongPassword!"})
    assert bad.status_code == 401

    # Valid login returns JWT access + refresh tokens
    tokens = _login(client, "alice", "StrongPass123!")
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["username"] == "alice"
    assert me.json()["role"] == "analyst"

    # Refresh flow works
    ref = client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert ref.status_code == 200
    assert ref.json()["access_token"]


def test_rbac_authorization_controls(client, user_factory):
    user_factory("viewer_u", "ViewerPass123!", "viewer")
    user_factory("analyst_u", "AnalystPass123!", "analyst")
    user_factory("admin_u", "AdminPass123!", "admin")

    # Unauthenticated blocked
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/audit/logs").status_code == 401

    viewer_hdr = {"Authorization": f"Bearer {_login(client, 'viewer_u', 'ViewerPass123!')['access_token']}"}
    analyst_hdr = {"Authorization": f"Bearer {_login(client, 'analyst_u', 'AnalystPass123!')['access_token']}"}
    admin_hdr = {"Authorization": f"Bearer {_login(client, 'admin_u', 'AdminPass123!')['access_token']}"}

    # Viewer cannot launch scans or access admin routes
    assert client.post(
        "/api/network/scans",
        json={"target": "127.0.0.1", "scan_profile": "quick", "ports": "80,443"},
        headers=viewer_hdr,
    ).status_code == 403
    assert client.patch("/api/modules/network_scanner", json={"enabled": False}, headers=viewer_hdr).status_code == 403
    assert client.get("/api/audit/logs", headers=viewer_hdr).status_code == 403

    # Analyst CAN launch authorized scan, but CANNOT modify module configs or view full audit log
    scan_resp = client.post(
        "/api/network/scans",
        json={"target": "127.0.0.1", "scan_profile": "quick", "ports": "80,8000"},
        headers=analyst_hdr,
    )
    assert scan_resp.status_code == 201
    assert scan_resp.json()["data_source"] == "DEMO_SIMULATED"
    assert client.patch("/api/modules/network_scanner", json={"enabled": False}, headers=analyst_hdr).status_code == 403

    # Admin CAN update module config, add scope targets, and view audit logs
    assert client.patch("/api/modules/network_scanner", json={"enabled": True}, headers=admin_hdr).status_code == 200
    scope_resp = client.post(
        "/api/scopes/targets",
        json={"target": "192.168.56.0/24", "target_type": "cidr", "description": "Isolated Host-Only Lab"},
        headers=admin_hdr,
    )
    assert scope_resp.status_code == 201
    assert client.get("/api/audit/logs", headers=admin_hdr).status_code == 200


def test_scope_gate_blocks_unauthorized_targets(client, user_factory):
    user_factory("tester", "TesterPass123!", "analyst")
    hdr = {"Authorization": f"Bearer {_login(client, 'tester', 'TesterPass123!')['access_token']}"}

    blocked = client.post(
        "/api/network/scans",
        json={"target": "93.184.216.34", "scan_profile": "quick", "ports": "80"},
        headers=hdr,
    )
    assert blocked.status_code == 403
    assert "allowlist" in blocked.json()["error"]["message"].lower()

    blocked_web = client.post(
        "/api/websec/analyze",
        json={"url": "https://example.org"},
        headers=hdr,
    )
    assert blocked_web.status_code == 403


def test_input_validation_errors(client, user_factory):
    user_factory("val_user", "ValPass123!", "analyst")
    hdr = {"Authorization": f"Bearer {_login(client, 'val_user', 'ValPass123!')['access_token']}"}

    # Invalid port characters
    r1 = client.post(
        "/api/network/scans",
        json={"target": "127.0.0.1", "ports": "80;whoami"},
        headers=hdr,
    )
    assert r1.status_code == 422
    assert r1.json()["error"]["code"] == "VALIDATION_ERROR"

    # Invalid URL scheme
    r2 = client.post("/api/linkguard/analyze", json={"url": "javascript:alert(1)"}, headers=hdr)
    assert r2.status_code == 422

    # Invalid SHA-256 hash length
    r3 = client.post(
        "/api/malware/analyze-metadata",
        json={"file_name": "sample.bin", "sha256": "deadbeef", "file_size_bytes": 100},
        headers=hdr,
    )
    assert r3.status_code == 422


def test_audit_hash_chain_integrity_and_tamper_detection(client, test_db_session, user_factory):
    user_factory("aud_admin", "AuditPass123!", "admin")
    hdr = {"Authorization": f"Bearer {_login(client, 'aud_admin', 'AuditPass123!')['access_token']}"}

    ok = client.get("/api/audit/verify-chain", headers=hdr)
    assert ok.status_code == 200
    assert ok.json()["valid"] is True

    # Simulate database row tampering
    row = test_db_session.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one()
    row.action = "tampered.action"
    test_db_session.commit()

    broken = verify_audit_chain(test_db_session)
    assert broken["valid"] is False
    assert broken["broken_at_id"] == row.id


def test_rate_limiting_returns_429(client):
    # Auth login bucket defaults to 15 requests/min
    statuses = [
        client.post("/api/auth/login", json={"username": "nope", "password": "wrongpassword"}).status_code
        for _ in range(17)
    ]
    assert 429 in statuses


@pytest.mark.parametrize(
    "endpoint",
    [
        "/api/network/status",
        "/api/network/scans",
        "/api/network/assets",
        "/api/websec/status",
        "/api/websec/owasp-labs",
        "/api/linkguard/status",
        "/api/linkguard/history",
        "/api/droidaudit/status",
        "/api/droidaudit/adb/devices",
        "/api/winmonitor/status",
        "/api/winmonitor/events",
        "/api/malware/status",
        "/api/malware/yara-rules",
        "/api/netwatch/status",
        "/api/netwatch/interfaces",
        "/api/netwatch/traffic/summary",
        "/api/forensics/status",
        "/api/forensics/cases",
        "/api/forensics/timeline",
        "/api/reports",
        "/api/alerts",
    ],
)
def test_all_9_module_endpoints_respond_200(client, endpoint):
    resp = client.get(endpoint)
    assert resp.status_code == 200, f"{endpoint} failed: {resp.text}"


def test_end_to_end_module_workflows(client, user_factory):
    user_factory("ops", "OpsPass123!", "analyst")
    hdr = {"Authorization": f"Bearer {_login(client, 'ops', 'OpsPass123!')['access_token']}"}

    # LinkGuard preview
    lg = client.post(
        "/api/linkguard/analyze",
        json={"url": "http://user@example-verify-login.invalid/path"},
        headers=hdr,
    )
    assert lg.status_code == 201
    assert lg.json()["risk_score"] > 0
    assert lg.json()["data_source"] == "DEMO_SIMULATED"

    # MalwareLab metadata (static only)
    ml = client.post(
        "/api/malware/analyze-metadata",
        json={"file_name": "test.bin", "sha256": "a" * 64, "file_size_bytes": 512},
        headers=hdr,
    )
    assert ml.status_code == 201
    assert ml.json()["executed_on_host"] is False

    # WinMonitor live processes
    procs = client.get("/api/winmonitor/processes?limit=5", headers=hdr)
    assert procs.status_code == 200
    assert procs.json()["data_source"] == "REAL_LIVE"
    assert len(procs.json()["processes"]) >= 1

    # Forensics constant-time hash verify
    hv = client.post(
        "/api/forensics/hash-verify",
        json={"expected_sha256": "b" * 64, "actual_sha256": "B" * 64, "label": "disk.img"},
    )
    assert hv.status_code == 200
    assert hv.json()["integrity_verified"] is True

    # Report create & read
    rep = client.post(
        "/api/reports/generate",
        json={"title": "Lab Validation Report", "report_type": "assessment", "module": "all", "report_format": "json"},
        headers=hdr,
    )
    assert rep.status_code == 201
    rep_id = rep.json()["id"]
    assert client.get(f"/api/reports/{rep_id}").status_code == 200

    # Acknowledge seeded alert
    alerts = client.get("/api/alerts").json()["alerts"]
    open_alert = next(a for a in alerts if a["status"] == "open")
    ack = client.post(f"/api/alerts/{open_alert['id']}/acknowledge", headers=hdr)
    assert ack.status_code == 200
    assert ack.json()["status"] == "acknowledged"

