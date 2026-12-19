"""Phase 6 database tests: migrations, CRUD, FK cascade, constraints, recovery & URL safety."""

from unittest.mock import patch

import pytest
from alembic.config import Config
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError, OperationalError

from alembic import command
from app.core import crud
from app.core.lab_models import Finding, Scan
from app.database import sanitize_database_url


def _login(client, username: str, password: str) -> dict:
    resp = client.post("/api/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_sanitize_database_url_masks_password():
    raw = "postgresql+psycopg://cyberlab:SuperSecret123@127.0.0.1:5432/cyberlab"
    masked = sanitize_database_url(raw)
    assert "SuperSecret123" not in masked
    assert "cyberlab:***@" in masked
    assert "127.0.0.1:5432/cyberlab" in masked


def test_alembic_upgrade_downgrade_round_trip(tmp_path):
    """Verify 0001 -> 0002 -> 0001 -> 0002 migrations execute cleanly on an isolated DB."""
    db_file = tmp_path / "migration_test.sqlite3"
    url = f"sqlite:///{db_file.as_posix()}"

    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", url)

    # Upgrade to head (runs with monkeypatched settings URL inside env.py)
    from app.config import get_settings

    settings = get_settings()
    orig_url = settings.database_url
    try:
        settings.database_url = url
        command.upgrade(cfg, "head")

        eng = create_engine(url, future=True)
        tables_up = set(inspect(eng).get_table_names())
        for expected in ("users", "scans", "findings", "lab_targets", "activity_logs", "settings"):
            assert expected in tables_up, f"Missing table after upgrade: {expected}"

        command.downgrade(cfg, "0001_initial_schema")
        tables_down = set(inspect(eng).get_table_names())
        for removed in ("scans", "findings", "lab_targets", "activity_logs", "settings"):
            assert removed not in tables_down, f"Table not dropped on downgrade: {removed}"
        assert "users" in tables_down

        command.upgrade(cfg, "head")
        tables_reup = set(inspect(eng).get_table_names())
        assert "scans" in tables_reup and "findings" in tables_reup
        eng.dispose()
    finally:
        settings.database_url = orig_url


def test_crud_operations_and_foreign_key_cascade(test_db_session):
    # LabTarget CRUD
    target = crud.create_lab_target(
        test_db_session,
        target_name="Local Loopback",
        target_type="ip",
        target_address="127.0.0.1",
        authorization_status="authorized",
    )
    assert crud.get_lab_target(test_db_session, target.id).target_address == "127.0.0.1"
    updated_t = crud.update_lab_target_status(test_db_session, target.id, "revoked")
    assert updated_t.authorization_status == "revoked"

    # Scan CRUD linked to LabTarget
    scan = crud.create_scan(
        test_db_session,
        scan_type="network",
        target="127.0.0.1",
        status="queued",
        lab_target_id=target.id,
    )
    scan_running = crud.update_scan_status(test_db_session, scan.id, "running")
    assert scan_running.started_at is not None
    scan_done = crud.update_scan_status(test_db_session, scan.id, "completed")
    assert scan_done.completed_at is not None

    # Finding CRUD linked to Scan (FK)
    finding = crud.create_finding(
        test_db_session,
        scan_id=scan.id,
        title="Open Test Port",
        severity="low",
        category="port_scan",
        description="Loopback port detected",
        evidence={"port": 8000},
    )
    assert finding.severity == "LOW"
    assert len(crud.list_findings(test_db_session, scan_id=scan.id)) == 1

    # Deleting Scan cascades deletion of Finding
    assert crud.delete_scan(test_db_session, scan.id) is True
    assert test_db_session.execute(select(Finding).where(Finding.id == finding.id)).scalar_one_or_none() is None
    assert test_db_session.execute(select(Scan).where(Scan.id == scan.id)).scalar_one_or_none() is None

    # ActivityLog CRUD
    act = crud.create_activity_log(
        test_db_session,
        action="scan.completed",
        module="network_scanner",
        status="success",
        details={"scan_id": scan.id},
    )
    assert act.id > 0
    assert len(crud.list_activity_logs(test_db_session, module="network_scanner")) == 1

    # Settings Upsert & Delete
    s1 = crud.upsert_setting(test_db_session, "max_scan_timeout", 30)
    s2 = crud.upsert_setting(test_db_session, "MAX_SCAN_TIMEOUT", 60)
    assert s1.id == s2.id
    assert crud.get_setting(test_db_session, "max_scan_timeout").setting_value == 60
    assert crud.delete_setting(test_db_session, "max_scan_timeout") is True


def test_unique_and_check_constraints(test_db_session):
    crud.create_lab_target(
        test_db_session,
        target_name="Lab A",
        target_type="host",
        target_address="lab-a.invalid",
        authorization_status="authorized",
    )
    with pytest.raises(IntegrityError):
        crud.create_lab_target(
            test_db_session,
            target_name="Lab A Dup",
            target_type="host",
            target_address="lab-a.invalid",
            authorization_status="authorized",
        )
    test_db_session.rollback()

    # Invalid severity CHECK constraint
    scan = crud.create_scan(test_db_session, scan_type="web", target="lab-a.invalid")
    with pytest.raises(IntegrityError):
        crud.create_finding(
            test_db_session,
            scan_id=scan.id,
            title="Bad Severity",
            severity="EXTREME_BAD",
        )
    test_db_session.rollback()


def test_database_api_endpoints_and_validation(client, user_factory):
    user_factory("db_admin", "DbAdminPass123!", "admin")
    hdr = _login(client, "db_admin", "DbAdminPass123!")

    # Health check returns 200
    h = client.get("/api/database/health")
    assert h.status_code == 200
    assert h.json()["status"] == "connected"

    # Reject secret-like setting keys
    bad_set = client.put("/api/db/settings/jwt_secret_override", json={"setting_value": "oops"}, headers=hdr)
    assert bad_set.status_code == 400

    # Valid setting upsert
    ok_set = client.put("/api/db/settings/ui_theme", json={"setting_value": "soc-dark"}, headers=hdr)
    assert ok_set.status_code == 200
    assert ok_set.json()["setting_value"] == "soc-dark"

    # Target -> Scan -> Finding via API
    t_resp = client.post(
        "/api/db/targets",
        json={
            "target_name": "OWASP Training App",
            "target_type": "url",
            "target_address": "http://127.0.0.1:3000",
            "authorization_status": "authorized",
        },
        headers=hdr,
    )
    assert t_resp.status_code == 201
    t_id = t_resp.json()["id"]

    s_resp = client.post(
        "/api/db/scans",
        json={"scan_type": "web", "target": "http://127.0.0.1:3000", "lab_target_id": t_id},
        headers=hdr,
    )
    assert s_resp.status_code == 201
    s_id = s_resp.json()["id"]

    f_resp = client.post(
        "/api/db/findings",
        json={"scan_id": s_id, "title": "Sample Header Missing", "severity": "MEDIUM"},
        headers=hdr,
    )
    assert f_resp.status_code == 201

    # Invalid FK returns 404
    bad_f = client.post(
        "/api/db/findings",
        json={"scan_id": 999999, "title": "Orphan", "severity": "LOW"},
        headers=hdr,
    )
    assert bad_f.status_code == 404


def test_database_disconnection_and_recovery(client, test_db_session):
    """Simulate a transient DB outage and confirm graceful 503 then recovery to 200."""
    # Simulate outage during SELECT 1
    with patch.object(
        test_db_session,
        "execute",
        side_effect=OperationalError("SELECT 1", {}, Exception("connection dropped")),
    ):
        down_resp = client.get("/api/database/health")
        assert down_resp.status_code == 503
        body = down_resp.json()
        assert body["status"] == "disconnected"
        assert body["error_type"] == "OperationalError"
        assert "password" not in str(body).lower()

    # Recovery: next call succeeds normally
    up_resp = client.get("/api/database/health")
    assert up_resp.status_code == 200
    assert up_resp.json()["status"] == "connected"

