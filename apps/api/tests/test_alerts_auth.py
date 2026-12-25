"""Coverage for the shared-secret auth on POST /v1/alerts/ingest.

Four scenarios, each fully isolated via ``monkeypatch`` on ``settings``:
  1. No token configured → all requests accepted (testbed mode).
  2. Token configured, header missing → 401.
  3. Token configured, header wrong → 401.
  4. Token configured, header matches → accepted (200, but might still
     surface non-auth errors — we only assert auth passes).
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app

client = TestClient(app)

# Minimal valid-shape payload — the rest of the ingest handler is resilient
# to missing fields (returns ai_status=skipped_no_key etc.); we just want to
# get past auth and see a non-401 response.
_BODY = {
    "rule": {"id": "5712", "level": 10, "description": "test"},
    "agent": {"name": "pytest"},
    "data": {"srcip": "203.0.113.10"},
}


def _reset_warning_flag() -> None:
    # Ensure the one-shot startup warning flag doesn't leak between tests.
    auth_module._no_token_warned = False


def test_ingest_no_token_configured_accepts_all(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.post("/v1/alerts/ingest", json=_BODY)
    assert r.status_code != 401, r.text


def test_ingest_empty_token_configured_accepts_all(monkeypatch):
    # Defensive: empty-string should behave the same as None, not "strict with
    # no acceptable token". Otherwise a half-configured env breaks the whole
    # endpoint.
    monkeypatch.setattr(settings, "alerts_ingest_token", "")
    _reset_warning_flag()

    r = client.post("/v1/alerts/ingest", json=_BODY)
    assert r.status_code != 401, r.text


def test_ingest_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.post("/v1/alerts/ingest", json=_BODY)
    assert r.status_code == 401
    assert "X-Verdict-Token" in r.json()["detail"]


def test_ingest_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.post(
        "/v1/alerts/ingest",
        json=_BODY,
        headers={"X-Verdict-Token": "wrong-value"},
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid X-Verdict-Token"


def test_ingest_token_configured_correct_header_accepts(monkeypatch):
    token = "s3cret-token-value"
    monkeypatch.setattr(settings, "alerts_ingest_token", token)
    _reset_warning_flag()

    r = client.post(
        "/v1/alerts/ingest",
        json=_BODY,
        headers={"X-Verdict-Token": token},
    )
    # Auth passes; the handler itself should return a 200 even without an
    # Anthropic key (ai_status=skipped_no_key). What we must NOT see is 401.
    assert r.status_code != 401, r.text
