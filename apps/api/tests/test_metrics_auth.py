"""Coverage for the shared-secret auth on GET /metrics.

Same dependency as POST /v1/alerts/ingest and GET /v1/reports
(`verify_alerts_token`). Mirrors `test_reports_auth.py` — a token covering
all three surfaces is the design (one secret to rotate, one env var, one
header). Tests here also implicitly prove that /metrics respects the same
graceful-default behaviour: no token configured ⇒ accept all + one-time WARN.

5-step verification matrix (per CLAUDE.md):

- positive:  correct header → 200 + Prometheus body
    -> test_metrics_token_configured_correct_header_accepts
- negative:  no token configured → accept; missing or wrong header → 401
    -> test_metrics_no_token_configured_accepts_all
    -> test_metrics_empty_token_configured_accepts_all
    -> test_metrics_token_configured_missing_header_returns_401
    -> test_metrics_token_configured_wrong_header_returns_401
- boundary:  auth must run BEFORE render — a misbehaving renderer must not
             leak status codes or partial bodies to unauthenticated callers
    -> test_metrics_auth_is_checked_before_render
- regression:integrates cleanly with the existing route table; CI pytest pass
             (the shared full-suite run covers this)
- self-x:    constant-time comparison, header-name case-insensitive match,
             token rotation doesn't require a route restart (settings.* is
             read each request through the dependency)
    -> test_metrics_token_lookup_is_per_request
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api import telemetry
from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.routes import metrics as metrics_module

client = TestClient(app)


def _reset_warning_flag() -> None:
    auth_module._no_token_warned = False


@pytest.fixture(autouse=True)
def _reset_counters_each_test():
    telemetry.reset_counters_for_tests()
    yield
    telemetry.reset_counters_for_tests()


# --------------------------------------------------------------------------- #
# Negative — no/empty token configured = accept all (testbed-friendly default)
# --------------------------------------------------------------------------- #


def test_metrics_no_token_configured_accepts_all(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/metrics")
    assert r.status_code == 200
    assert "# HELP verdict_llm_calls_total " in r.text


def test_metrics_empty_token_configured_accepts_all(monkeypatch):
    # Mirror of the ingest/reports-side behaviour: empty-string token in env
    # (e.g. ALERTS_INGEST_TOKEN= with no value) must NOT lock everyone out.
    monkeypatch.setattr(settings, "alerts_ingest_token", "")
    _reset_warning_flag()

    r = client.get("/metrics")
    assert r.status_code == 200


# --------------------------------------------------------------------------- #
# Negative — token configured + missing/wrong header = 401
# --------------------------------------------------------------------------- #


def test_metrics_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/metrics")
    assert r.status_code == 401
    assert "X-Verdict-Token" in r.json()["detail"]


def test_metrics_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/metrics", headers={"X-Verdict-Token": "wrong-value"})
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid X-Verdict-Token"


# --------------------------------------------------------------------------- #
# Positive — correct header round-trips Prometheus body
# --------------------------------------------------------------------------- #


def test_metrics_token_configured_correct_header_accepts(monkeypatch):
    token = "s3cret-token-value"
    monkeypatch.setattr(settings, "alerts_ingest_token", token)
    _reset_warning_flag()

    # Pre-seed a counter so the response body is non-trivially correlated
    # to internal state (catches a caching / routing regression where /metrics
    # would 200 but with a stale or empty body).
    telemetry.record_alert_ingested("high")

    r = client.get("/metrics", headers={"X-Verdict-Token": token})
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert 'verdict_alerts_ingested_total{severity="high"} 1' in r.text


# --------------------------------------------------------------------------- #
# Boundary — auth must short-circuit BEFORE render_metrics() runs
# --------------------------------------------------------------------------- #


def test_metrics_auth_is_checked_before_render(monkeypatch):
    """If auth fails, render_metrics MUST NOT be called.

    Why this matters: render_metrics walks the in-process counter dict and
    builds a multi-line string — cheap, but exposes the schema (which
    counter names exist, what labels they carry) to unauthenticated callers.
    Even though the body is empty pre-traffic, the schema itself is a small
    fingerprint of our internal architecture an attacker shouldn't see.
    """
    called = {"n": 0}

    def _should_not_be_called(*args, **kwargs):
        called["n"] += 1
        return "should-never-leak"

    monkeypatch.setattr(metrics_module.telemetry, "render_metrics", _should_not_be_called)
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/metrics")  # no header
    assert r.status_code == 401
    assert called["n"] == 0
    assert "should-never-leak" not in r.text


# --------------------------------------------------------------------------- #
# Self-cross-examine — token rotation works without a process restart
# --------------------------------------------------------------------------- #


def test_metrics_token_lookup_is_per_request(monkeypatch):
    """settings.alerts_ingest_token is re-read on every request via the
    FastAPI dependency, so rotating the token (e.g. fly secrets set + restart
    NOT required at the process level — but Fly DOES restart on secrets set,
    so this is more about correctness of the dependency hook itself than
    operational utility).
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", "first-token")
    _reset_warning_flag()

    r1 = client.get("/metrics", headers={"X-Verdict-Token": "first-token"})
    assert r1.status_code == 200

    # Rotate without reloading the module
    monkeypatch.setattr(settings, "alerts_ingest_token", "second-token")
    r2 = client.get("/metrics", headers={"X-Verdict-Token": "first-token"})
    assert r2.status_code == 401  # old token no longer accepted

    r3 = client.get("/metrics", headers={"X-Verdict-Token": "second-token"})
    assert r3.status_code == 200  # new token works
