"""Phase 8 automated tests: unified registry, ScanManager, severity, dashboard, reports & isolation."""

import io
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from alembic.config import Config
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from alembic import command
from app.core import crud
from app.core.module_registry import MODULE_REGISTRY
from app.core.scan_manager import DuplicateScanError, ScanManager
from app.core.unified import SEVERITY_ORDER, to_display_severity
from app.database import Base


def _start_mock_http():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            self.send_response(200)
            self.send_header("Server", "CyberLab-Phase8/1.0")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):  # noqa: A002
            return

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def test_alembic_0003_round_trip(tmp_path):
    db_file = tmp_path / "phase8_mig.sqlite3"
    url = f"sqlite:///{db_file.as_posix()}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", url)

    from app.config import get_settings

    settings = get_settings()
    orig = settings.database_url
    try:
        settings.database_url = url
        command.upgrade(cfg, "head")
        eng = create_engine(url, future=True)
        scan_cols = {c["name"] for c in inspect(eng).get_columns("scans")}
        finding_cols = {c["name"] for c in inspect(eng).get_columns("findings")}
        assert {"scan_uid", "module_name", "summary", "error_message"} <= scan_cols
        assert "recommendation" in finding_cols

        command.downgrade(cfg, "0002_phase6_lab_schema")
        scan_cols_down = {c["name"] for c in inspect(eng).get_columns("scans")}
        assert "scan_uid" not in scan_cols_down

        command.upgrade(cfg, "head")
        eng.dispose()
    finally:
        settings.database_url = orig


def test_severity_normalization_no_inflation():
    assert to_display_severity("CRITICAL") == "Critical"
    assert to_display_severity("HIGH") == "High"
    assert to_display_severity("MEDIUM") == "Medium"
    assert to_display_severity("LOW") == "Low"
    assert to_display_severity("INFO") == "Informational"
    assert to_display_severity("Informational") == "Informational"
    assert to_display_severity("unknown") == "Informational"
    assert SEVERITY_ORDER == ["Critical", "High", "Medium", "Low", "Informational"]


def test_unified_modules_and_dashboard_live_metrics(client, test_db_session):
    mods = client.get("/api/unified/modules")
    assert mods.status_code == 200
    keys = {m["module_name"] for m in mods.json()["modules"]}
    assert keys == {
        "network_scanner",
        "web_recon",
        "vuln_scanner",
        "file_analyzer",
        "traffic_analyzer",
    }

    # Add real scan + findings directly via CRUD and verify dashboard reflects exact counts
    scan = crud.create_scan(
        test_db_session,
        scan_uid="11111111-1111-1111-1111-111111111111",
        scan_type="vuln_assessment",
        module_name="vuln_scanner",
        target="http://127.0.0.1:8000",
        status="completed",
    )
    crud.create_finding(
        test_db_session,
        scan_id=scan.id,
        title="Missing CSP",
        severity="MEDIUM",
        category="security_headers",
        recommendation="Set CSP header.",
    )
    crud.create_finding(
        test_db_session,
        scan_id=scan.id,
        title="Exposed Banner",
        severity="INFO",
        category="information_disclosure",
    )

    dash = client.get("/api/unified/dashboard")
    assert dash.status_code == 200
    body = dash.json()
    assert body["data_source"] == "REAL_LIVE"
    assert body["metrics"]["total_scans"] == 1
    assert body["metrics"]["completed_scans"] == 1
    assert body["metrics"]["total_findings"] == 2
    assert body["severity_map"]["Medium"] == 1
    assert body["severity_map"]["Informational"] == 1

    # Searchable history & detail view
    hist = client.get("/api/unified/scans?module_name=vuln_scanner&q=127.0.0.1")
    assert hist.status_code == 200
    assert hist.json()["count"] == 1

    detail = client.get("/api/unified/scans/11111111-1111-1111-1111-111111111111")
    assert detail.status_code == 200
    djson = detail.json()
    for field in ("scan_id", "module_name", "target", "status", "started_at", "completed_at", "summary", "findings"):
        assert field in djson
    assert djson["findings"][0]["severity"] == "Medium"
    assert djson["findings"][0]["recommendation"] == "Set CSP header."


def test_scan_manager_lifecycle_dedup_cancel_and_error_isolation(tmp_path):
    """Test ScanManager end-to-end with an isolated file-backed SQLite DB for cross-thread safety."""
    db_file = tmp_path / "mgr.sqlite3"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False}, future=True)
    Base.metadata.create_all(bind=eng)
    Factory = sessionmaker(bind=eng, autoflush=False, autocommit=False, expire_on_commit=False)

    mgr = ScanManager(max_workers=2, task_timeout_seconds=10)
    srv, port = _start_mock_http()
    db = Factory()
    try:
        # 1. Completed unified vuln scan
        res = mgr.submit_scan(
            db,
            module_name="vuln_scanner",
            target=f"http://127.0.0.1:{port}/",
            session_factory=Factory,
            run_sync=True,
        )
        assert res["status"] == "completed"
        assert res["module_name"] == "vuln_scanner"
        assert res["findings_count"] >= 1
        assert res["started_at"] and res["completed_at"]

        # 2. Duplicate prevention when a scan is already queued/running
        queued_row = crud.create_scan(
            db,
            scan_uid="dup-uid-0001",
            scan_type="network_discovery",
            module_name="network_scanner",
            target="127.0.0.1/32",
            status="running",
        )
        try:
            mgr.submit_scan(
                db,
                module_name="network_scanner",
                target="127.0.0.1/32",
                session_factory=Factory,
                run_sync=True,
            )
            raise AssertionError("DuplicateScanError should have been raised")
        except DuplicateScanError:
            pass

        # 3. Cancel active scan
        cancelled = mgr.cancel_scan(db, queued_row.scan_uid)
        assert cancelled is not None and cancelled["status"] == "cancelled"

        # 4. Error isolation: failing module doesn't crash another module
        orig_desc = MODULE_REGISTRY["web_recon"]
        broken_desc = orig_desc.__class__(**{**orig_desc.__dict__, "runner": lambda t, o: (_ for _ in ()).throw(RuntimeError("Simulated boom"))})
        with patch.dict(MODULE_REGISTRY, {"web_recon": broken_desc}):
            failed = mgr.submit_scan(
                db,
                module_name="web_recon",
                target=f"http://127.0.0.1:{port}/",
                session_factory=Factory,
                run_sync=True,
            )
            assert failed["status"] == "failed"
            assert "Simulated boom" in failed["error_message"]

        # Unrelated module (network_scanner) still succeeds cleanly
        healthy = mgr.submit_scan(
            db,
            module_name="network_scanner",
            target="127.0.0.1/32",
            options={"probe_ports": [80], "timeout_seconds": 0.1, "max_hosts": 1},
            session_factory=Factory,
            run_sync=True,
        )
        assert healthy["status"] == "completed"
    finally:
        db.close()
        srv.shutdown()
        srv.server_close()
        eng.dispose()


def test_unified_reports_json_html_and_xss_escaping(client, test_db_session):
    scan = crud.create_scan(
        test_db_session,
        scan_uid="rep-uid-0001",
        scan_type="web_recon",
        module_name="web_recon",
        target="http://127.0.0.1:8000",
        status="completed",
    )
    crud.create_finding(
        test_db_session,
        scan_id=scan.id,
        title="<script>alert(1)</script> Banner",
        severity="HIGH",
        category="xss_escape_check",
        description="Checks HTML report escaping.",
        recommendation="Escape untrusted text in HTML output.",
    )

    # Individual JSON report
    rj = client.get("/api/unified/reports/scan/rep-uid-0001?format=json")
    assert rj.status_code == 200
    assert rj.json()["severity_breakdown"]["High"] == 1
    assert len(rj.json()["sha256_integrity"]) == 64

    # Individual HTML report escapes script tags cleanly
    rh = client.get("/api/unified/reports/scan/rep-uid-0001?format=html&download=true")
    assert rh.status_code == 200
    assert "attachment;" in rh.headers["content-disposition"]
    assert "<script>alert(1)</script>" not in rh.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rh.text

    # Consolidated report
    cons = client.get("/api/unified/reports/consolidated?format=json")
    assert cons.status_code == 200
    assert cons.json()["overview"]["total_scans"] == 1
    assert cons.json()["overview"]["total_findings"] == 1
    assert cons.json()["overview"]["severity_breakdown"]["High"] == 1


def test_unified_api_validation_and_scope_guards(client):
    # Public network scan rejected before creating row
    bad_net = client.post(
        "/api/unified/scans",
        json={"module_name": "network_scanner", "target": "8.8.8.8/32"},
    )
    assert bad_net.status_code == 400

    # Unauthorized web target rejected by allowlist
    bad_web = client.post(
        "/api/unified/scans",
        json={"module_name": "vuln_scanner", "target": "https://example.org"},
    )
    assert bad_web.status_code == 403

    # Upload invalid extension rejected cleanly
    bad_up = client.post(
        "/api/unified/scans/upload",
        data={"module_name": "traffic_analyzer"},
        files={"file": ("invalid.txt", io.BytesIO(b"nope"), "text/plain")},
    )
    assert bad_up.status_code == 400

