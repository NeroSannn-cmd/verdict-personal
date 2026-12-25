"""CORS posture: explicit allow-list, never credentials, never a wildcard."""

from __future__ import annotations

from fastapi.testclient import TestClient

from verdict_api.main import app


def _preflight(origin: str):
    return TestClient(app).options(
        "/v1/analyze",
        headers={"Origin": origin, "Access-Control-Request-Method": "POST"},
    )


def test_cors_allowed_origin_is_echoed_without_credentials():
    r = _preflight("http://localhost:3000")
    assert r.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "access-control-allow-credentials" not in r.headers


def test_cors_foreign_origin_not_reflected():
    r = _preflight("https://evil.example.com")
    assert r.headers.get("access-control-allow-origin") is None
