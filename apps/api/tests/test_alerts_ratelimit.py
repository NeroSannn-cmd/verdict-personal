"""Integration coverage for the per-IP rate limit on POST /v1/alerts/ingest.

Unit coverage of the limiter primitive + the FastAPI dependency lives in
test_ratelimit.py. This file pins the WIRING: the dependency is attached to
the ingest route in the same way it is on /v1/analyze (F1, 2026-05-16).

Two scenarios:
  1. Burst under the cap → all admitted (no 429s).
  2. Burst over the cap → the (N+1)th request returns 429 with a
     Retry-After header.

Auth is disabled per-test by zeroing settings.alerts_ingest_token (the same
pattern test_alerts_auth.py uses). The limiter singleton is reset between
tests via reset_analyze_limiter() — otherwise the per-IP deque persists
across tests in the same process and the second test sees state from the
first.
"""

from __future__ import annotations

from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.ratelimit import DEFAULT_MAX_REQUESTS, reset_analyze_limiter

client = TestClient(app)

_BODY = {
    "rule": {"id": "5712", "level": 10, "description": "rate-limit test"},
    "agent": {"name": "pytest"},
    "data": {"srcip": "203.0.113.10"},
}


def _reset_state(monkeypatch) -> None:
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    auth_module._no_token_warned = False
    reset_analyze_limiter()


def test_ingest_under_cap_all_admitted(monkeypatch):
    """N requests where N == max_requests all admit (no 429)."""
    _reset_state(monkeypatch)
    for i in range(DEFAULT_MAX_REQUESTS):
        r = client.post("/v1/alerts/ingest", json=_BODY)
        assert r.status_code != 429, f"req {i + 1} got 429 unexpectedly: {r.text}"


def test_ingest_over_cap_returns_429_with_retry_after(monkeypatch):
    """The (max_requests + 1)th request from the same IP is rejected with
    a 429 and a Retry-After header. Confirms the dependency is wired."""
    _reset_state(monkeypatch)
    for _ in range(DEFAULT_MAX_REQUESTS):
        client.post("/v1/alerts/ingest", json=_BODY)

    r = client.post("/v1/alerts/ingest", json=_BODY)
    assert r.status_code == 429, r.text
    assert "Retry-After" in r.headers
    retry = int(r.headers["Retry-After"])
    assert retry > 0
    assert retry <= 61  # window is 60s + the +1 ceiling in the limiter
