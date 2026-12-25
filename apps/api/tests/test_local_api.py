"""The single-user local API: no accounts, reports in a local database, localhost only."""

from __future__ import annotations

import hashlib

import pytest
from fastapi.testclient import TestClient

from verdict_api import ratelimit, store
from verdict_api.config import settings
from verdict_api.main import app

LOCAL = "http://127.0.0.1:8080"
TEXT = b"plain harmless text, nothing to see"


@pytest.fixture(autouse=True)
def _no_model(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)


def _client() -> TestClient:
    return TestClient(app, base_url=LOCAL)


def _upload(client: TestClient, data: bytes = TEXT, name: str = "a.txt", **kw):
    return client.post("/v1/analyze", files={"file": (name, data)}, **kw)


# -- analyze ------------------------------------------------------------------ #


def test_analyze_needs_no_credentials_and_no_api_key():
    r = _upload(_client())
    assert r.status_code == 200, r.text
    assert r.json()["sha256"] == hashlib.sha256(TEXT).hexdigest()
    assert r.json()["verdict"] is None
    assert "cached" not in r.json()


# -- only this machine may talk to the API ----------------------------------- #


@pytest.mark.parametrize("host", [
    "127.0.0.1:8080", "localhost:8080", "LocalHost", "[::1]:8080", "[::1]",
])
def test_local_host_headers_are_accepted(host):
    assert _client().get("/health", headers={"host": host}).status_code == 200


@pytest.mark.parametrize("host", [
    "evil.example.com",
    "localhost.evil.example.com",
    "127.0.0.1.evil.example.com",
    "evil.example.com:8080",
    "localhost@evil.example.com",
    "localhost:8080:1",
    "[::1].evil.example.com",
    "",
])
def test_foreign_host_header_is_rejected(host):
    """Blocks DNS rebinding: a hostile name resolving to 127.0.0.1."""
    r = _client().get("/health", headers={"host": host})
    assert r.status_code == 400


@pytest.mark.parametrize("origin", [
    "https://evil.example.com", "null", "http://localhost:3000.evil.example.com",
    "http://localhost:3001", "https://localhost:3000",
])
def test_upload_from_a_foreign_origin_is_rejected(origin):
    """A web page can send a multipart POST to localhost without a preflight."""
    r = _upload(_client(), headers={"origin": origin})
    assert r.status_code == 403
    assert len(store.reports) == 0


@pytest.mark.parametrize("origin", [
    "http://localhost:3000", "http://127.0.0.1:3000", "http://127.0.0.1:8080",
])
def test_upload_from_the_web_app_or_the_api_itself_is_accepted(origin):
    assert _upload(_client(), headers={"origin": origin}).status_code == 200


# -- rate limit --------------------------------------------------------------- #


def test_thirty_uploads_a_minute_then_429():
    client = _client()
    codes = [_upload(client).status_code for _ in range(ratelimit.DEFAULT_MAX_REQUESTS)]
    assert codes == [200] * ratelimit.DEFAULT_MAX_REQUESTS
    r = _upload(client)
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) >= 1


def test_forwarded_for_header_cannot_reset_the_limit():
    client = _client()
    for i in range(ratelimit.DEFAULT_MAX_REQUESTS):
        _upload(client, headers={"x-forwarded-for": f"203.0.113.{i}"})
    r = _upload(client, headers={"x-forwarded-for": "203.0.113.200"})
    assert r.status_code == 429


def test_reading_a_report_is_not_rate_limited():
    client = _client()
    analysis_id = _upload(client).json()["analysis_id"]
    codes = {client.get(f"/v1/reports/{analysis_id}").status_code for _ in range(40)}
    assert codes == {200}


# -- hosted routes are gone --------------------------------------------------- #


@pytest.mark.parametrize("path", [
    "/v1/me", "/v1/reports", "/v1/feedback", "/metrics", "/v1/alerts/ingest",
    "/v1/dashboard/summary", "/v1/stream/alerts",
])
def test_hosted_routes_are_gone(path):
    assert _client().get(path).status_code == 404
