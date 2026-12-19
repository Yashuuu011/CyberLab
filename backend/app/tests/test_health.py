"""Phase 2 Foundation verification tests for FastAPI backend."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint_returns_live_metrics():
    response = client.get("/api/v1/system/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "CyberLab"
    assert body["data_source"] == "REAL_LIVE"
    assert body["runtime"]["python_version"]
    assert body["host_resources"]["ram_total_gb"] > 0
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert "x-request-id" in response.headers


def test_cors_allows_configured_vite_origin():
    response = client.options(
        "/api/v1/system/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"


def test_unknown_route_uses_structured_error_payload():
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "HTTP_404"
    assert body["error"]["path"] == "/api/v1/does-not-exist"
    assert body["error"]["request_id"]

