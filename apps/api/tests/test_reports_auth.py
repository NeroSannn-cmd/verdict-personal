"""Coverage for the shared-secret auth on GET /v1/reports.

Same dependency as POST /v1/alerts/ingest (`verify_alerts_token`), so these
tests mirror `test_alerts_auth.py` but on the GET route. They also implicitly
prove that a single token gates both routes — which is the design.

We don't need a real database connection: the route calls
`list_reports(...)` only AFTER the auth dependency resolves. If auth fails,
the DB is never touched. For the positive path we monkeypatch `list_reports`
to return [] so the endpoint shape round-trips without needing Neon.
"""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.routes import reports as reports_module

client = TestClient(app)


def _reset_warning_flag() -> None:
    auth_module._no_token_warned = False


@pytest.fixture
def stub_list_reports(monkeypatch):
    """Replace list_reports with an async noop returning []."""
    async def _fake(**kwargs):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)


def test_reports_no_token_configured_accepts_all(monkeypatch, stub_list_reports):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/reports?since_minutes=60&limit=5")
    assert r.status_code == 200
    body = r.json()
    assert body == {"count": 0, "reports": []}


def test_reports_empty_token_configured_accepts_all(monkeypatch, stub_list_reports):
    # Mirror of the ingest-side test: empty-string should behave the same
    # as None (don't lock out everyone because .env has ALERTS_INGEST_TOKEN=
    # with no value).
    monkeypatch.setattr(settings, "alerts_ingest_token", "")
    _reset_warning_flag()

    r = client.get("/v1/reports?since_minutes=60&limit=5")
    assert r.status_code == 200


def test_reports_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/reports?since_minutes=60&limit=5")
    assert r.status_code == 401
    # M2-UI: /v1/reports migrated to dual auth — service token OR Clerk
    # JWT. Missing-header detail is now the generic dual-auth string with
    # a Bearer challenge, not the legacy service-token-specific one.
    assert r.json()["detail"] == "authentication required"
    assert r.headers.get("WWW-Authenticate", "").lower().startswith("bearer")


def test_reports_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get(
        "/v1/reports?since_minutes=60&limit=5",
        headers={"X-Verdict-Token": "wrong-value"},
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid X-Verdict-Token"


def test_reports_token_configured_correct_header_accepts(monkeypatch, stub_list_reports):
    token = "s3cret-token-value"
    monkeypatch.setattr(settings, "alerts_ingest_token", token)
    _reset_warning_flag()

    r = client.get(
        "/v1/reports?since_minutes=60&limit=5",
        headers={"X-Verdict-Token": token},
    )
    assert r.status_code == 200
    assert r.json() == {"count": 0, "reports": []}


def test_reports_auth_is_checked_before_database(monkeypatch):
    """Boundary: if auth fails, list_reports must NEVER be called — otherwise
    a missing/misconfigured DB would leak into a 500 for unauthenticated
    callers and give an attacker a signal.
    """
    called = {"n": 0}

    async def _should_not_be_called(**kwargs):
        called["n"] += 1
        raise RuntimeError("database should not be reached when auth fails")

    monkeypatch.setattr(reports_module, "list_reports", _should_not_be_called)
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/reports?since_minutes=60&limit=5")
    assert r.status_code == 401
    assert called["n"] == 0
