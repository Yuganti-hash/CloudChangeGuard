"""Tests for Phase 1 foundation endpoints."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_root_endpoint() -> None:
    """GET / returns project name, running status, and API version."""
    response = client.get("/")
    assert response.status_code == 200
    payload = response.json()
    assert payload["project_name"] == "CloudChangeGuard"
    assert payload["status"] == "running"
    assert payload["api_version"] == "0.1.0"


def test_health_endpoint() -> None:
    """GET /health returns healthy status and service name."""
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "healthy"
    assert payload["service"] == "CloudChangeGuard API"


def test_system_info_endpoint() -> None:
    """GET /api/v1/system/info returns stack info, phase, and module roadmap."""
    response = client.get("/api/v1/system/info")
    assert response.status_code == 200
    payload = response.json()
    assert payload["project_name"] == "CloudChangeGuard"
    assert "FastAPI" in payload["backend_technology"]
    assert "NetworkX" in payload["backend_technology"]
    assert "Phase 1" in payload["project_phase"]
    assert isinstance(payload["available_modules"], list)
    assert len(payload["available_modules"]) >= 1
    first_module = payload["available_modules"][0]
    assert first_module["status"] == "active"


def test_not_found_returns_structured_error() -> None:
    """Unknown routes return structured JSON error payload."""
    response = client.get("/api/v1/nonexistent")
    assert response.status_code == 404
    payload = response.json()
    assert payload["error"] == "http_error"
    assert payload["status_code"] == 404
    assert payload["path"] == "/api/v1/nonexistent"


def test_cors_allows_local_vite_origin() -> None:
    """CORS headers permit requests from the local Vite dev server."""
    response = client.get(
        "/health",
        headers={"Origin": "http://localhost:5173"},
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
