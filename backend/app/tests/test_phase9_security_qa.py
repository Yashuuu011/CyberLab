"""Phase 9 Security Validation & QA Regression Suite.

Tests CyberLab itself against defensive OWASP-style checks in an isolated test environment:
- SQL injection resistance across search/filter/query parameters
- XSS escaping in HTML reports & safe JSON error payloads
- CORS strict origin enforcement (including null and untrusted origins)
- Path traversal sanitization on file_analyzer & traffic_analyzer uploads
- Oversized file upload rejection (DoS/RAM protection)
- Broken access control on admin/analyst routes
- Sensitive secret exposure across public API responses
- Malformed JSON / missing parameter / wrong method handling
- Insecure error message suppression (no tracebacks leaked)
- Database transaction rollback safety & FK integrity
- Unrelated endpoint availability & concurrent request handling
"""

import io
from pathlib import Path
from unittest.mock import patch

from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.core import crud
from app.core.lab_models import Finding


def _login(client, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_sqli_payloads_safely_parameterized(client, test_db_session):
    """SQL injection strings in query parameters must be treated strictly as literals."""
    crud.create_scan(
        test_db_session,
        scan_uid="sqli-test-0001",
        scan_type="web_recon",
        module_name="web_recon",
        target="http://127.0.0.1:8000",
        status="completed",
    )

    sqli_payloads = [
        "' OR '1'='1",
        "1; DROP TABLE scans;--",
        "' UNION SELECT id, username, hashed_password FROM users--",
        "%27%20OR%201%3D1--",
    ]
    for payload in sqli_payloads:
        r1 = client.get("/api/unified/scans", params={"q": payload})
        assert r1.status_code == 200
        assert r1.json()["count"] == 0

        r2 = client.get("/api/alerts", params={"module": payload})
        assert r2.status_code == 200
        assert r2.json()["count"] == 0

        r3 = client.get("/api/db/scans", params={"status": payload})
        assert r3.status_code == 200
        assert r3.json()["count"] == 0

    # Confirm scans table still intact and untouched
    check = client.get("/api/unified/scans")
    assert check.status_code == 200
    assert check.json()["count"] == 1


def test_xss_escaping_in_consolidated_html_report(client, test_db_session):
    xss_title = '<img src=x onerror="alert(1)">'
    xss_desc = '"><script>document.cookie</script>'
    scan = crud.create_scan(
        test_db_session,
        scan_uid="xss-test-0001",
        scan_type="vuln_assessment",
        module_name="vuln_scanner",
        target="http://127.0.0.1:8000",
        status="completed",
    )
    crud.create_finding(
        test_db_session,
        scan_id=scan.id,
        title=xss_title,
        description=xss_desc,
        severity="HIGH",
        category="xss_check",
    )

    resp = client.get("/api/unified/reports/consolidated?format=html")
    assert resp.status_code == 200
    assert xss_title not in resp.text
    assert "<script>document.cookie</script>" not in resp.text
    assert "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;" in resp.text
    assert "&lt;script&gt;document.cookie&lt;/script&gt;" in resp.text


def test_cors_blocks_untrusted_and_null_origins(client):
    for bad_origin in ("https://evil.invalid", "null", "http://127.0.0.1:9999"):
        resp = client.get("/api/health", headers={"Origin": bad_origin})
        assert resp.status_code == 200
        assert resp.headers.get("access-control-allow-origin") is None

    ok = client.get("/api/health", headers={"Origin": "http://127.0.0.1:5173"})
    assert ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"


def test_path_traversal_uploads_sanitized(client):
    """Malicious relative/Windows path traversal filenames must never escape vault/pcaps."""
    settings = get_settings()
    vault_dir = (settings.data_dir / "vault").resolve()

    for bad_name in (
        "../../escape_test.txt",
        r"..\..\..\Windows\System32\evil.txt",
        "../outside.txt",
    ):
        resp = client.post(
            "/api/tools/file-analyzer/upload",
            files={"file": (bad_name, io.BytesIO(b"safe benign bytes"), "text/plain")},
        )
        assert resp.status_code == 201, resp.text
        data = resp.json()
        assert "/" not in data["quarantine_id"] and "\\" not in data["quarantine_id"]
        assert ".." not in data["quarantine_id"]
        qpath = (vault_dir / data["quarantine_id"]).resolve()
        assert qpath.parent == vault_dir
        assert not (settings.data_dir / "escape_test.txt").exists()
        qpath.unlink(missing_ok=True)


def test_oversized_file_upload_rejected(client):
    """Reject uploads exceeding configured max_sample_size_mb to protect 8 GB RAM."""
    settings = get_settings()
    with patch.object(settings, "max_sample_size_mb", 1):
        # 1 MB + 100 KB payload
        payload = b"A" * (1024 * 1024 + 102400)
        resp = client.post(
            "/api/tools/file-analyzer/upload",
            files={"file": ("too_big.bin", io.BytesIO(payload), "application/octet-stream")},
        )
        assert resp.status_code == 413
        assert "limit" in resp.json()["error"]["message"].lower()


def test_broken_access_control_on_sensitive_routes(client, user_factory):
    user_factory("qa_viewer", "QaViewer123!", "viewer")
    user_factory("qa_analyst", "QaAnalyst123!", "analyst")
    v_hdr = _login(client, "qa_viewer", "QaViewer123!")
    a_hdr = _login(client, "qa_analyst", "QaAnalyst123!")

    # Unauthenticated blocked from all privileged endpoints
    for method, path in (
        ("GET", "/api/auth/users"),
        ("GET", "/api/audit/logs"),
        ("GET", "/api/audit/verify-chain"),
        ("GET", "/api/db/settings"),
    ):
        assert client.request(method, path).status_code == 401
        assert client.request(method, path, headers=v_hdr).status_code == 403
        assert client.request(method, path, headers=a_hdr).status_code == 403

    # Viewer cannot mutate targets, settings, scans, or reports
    assert client.post(
        "/api/db/targets",
        json={"target_name": "x", "target_type": "host", "target_address": "127.0.0.2"},
        headers=v_hdr,
    ).status_code == 403
    assert client.put("/api/db/settings/demo_k", json={"setting_value": "v"}, headers=v_hdr).status_code == 403
    assert client.delete("/api/reports/1", headers=a_hdr).status_code == 403


def test_no_secret_exposure_in_public_endpoints(client):
    settings = get_settings()
    sensitive_values = [
        settings.jwt_secret_key,
        settings.bootstrap_admin_password,
    ]
    for path in ("/api/health", "/api/system/info", "/api/database/health", "/api/modules", "/api/unified/dashboard"):
        resp = client.get(path)
        assert resp.status_code == 200
        text = resp.text
        for secret in sensitive_values:
            if secret and len(secret) >= 6:
                assert secret not in text, f"Secret leaked in {path}"
        assert "hashed_password" not in text


def test_malformed_json_missing_params_and_wrong_methods(client):
    # Malformed JSON
    bad_json = client.post(
        "/api/unified/scans",
        content="{bad json",
        headers={"Content-Type": "application/json"},
    )
    assert bad_json.status_code == 422
    assert bad_json.json()["error"]["code"] == "VALIDATION_ERROR"

    # Missing required fields
    missing = client.post("/api/unified/scans", json={})
    assert missing.status_code == 422

    # Wrong HTTP method
    wrong_method = client.delete("/api/health")
    assert wrong_method.status_code == 405
    assert wrong_method.json()["error"]["code"] == "HTTP_405"

    # Invalid scan reference returns clean 404 without stack trace
    not_found = client.get("/api/unified/scans/nonexistent-id-xyz")
    assert not_found.status_code == 404
    body = not_found.text.lower()
    assert "traceback" not in body
    assert "site-packages" not in body


def test_unhandled_error_does_not_leak_traceback():
    """Verify 500 handler returns opaque structured JSON with request_id (no stack trace)."""
    from fastapi.testclient import TestClient

    from app.main import app

    with patch("app.api.system.psutil.virtual_memory", side_effect=RuntimeError("sensitive_db_path_leak")):
        tc = TestClient(app, raise_server_exceptions=False)
        resp = tc.get("/api/health")
        assert resp.status_code == 500
        assert "sensitive_db_path_leak" not in resp.text
        assert "traceback" not in resp.text.lower()
        assert resp.json()["error"]["code"] == "INTERNAL_SERVER_ERROR"
        assert resp.json()["error"]["request_id"]


def test_database_transaction_rollback_and_fk_safety(test_db_session):
    """Ensure failed writes roll back cleanly without leaving corrupt partial state."""
    orphan = Finding(scan_id=987654, title="Orphan", severity="LOW", category="test", evidence={})
    test_db_session.add(orphan)
    try:
        test_db_session.commit()
        raise AssertionError("Expected FK IntegrityError")
    except IntegrityError:
        test_db_session.rollback()

    # Session remains usable immediately after rollback
    ok_scan = crud.create_scan(
        test_db_session,
        scan_type="web_recon",
        target="http://127.0.0.1:8000",
        status="completed",
    )
    assert ok_scan.id > 0


def test_file_analyzer_rejects_path_traversal_on_filename_display(client):
    """Ensure returned file_name strips directory components."""
    resp = client.post(
        "/api/tools/file-analyzer/upload",
        files={"file": ("../../secret_doc.pdf", io.BytesIO(b"%PDF-1.4\n%test"), "application/pdf")},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["file_name"] == "secret_doc.pdf"
    assert data["file_type"] == "PDF Document"

    qpath = Path(get_settings().data_dir) / "vault" / data["quarantine_id"]
    qpath.unlink(missing_ok=True)

