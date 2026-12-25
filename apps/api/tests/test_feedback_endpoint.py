"""Coverage for POST /v1/feedback (P2 #13).

Mirrors the reports route tests: auth is exercised with/without the service
token, and the DB layer is monkeypatched so no real Neon pool is needed (the
route is a thin validation+shaping layer on top of ``db.feedback.record_feedback``).

The router is mounted on a fresh FastAPI app here rather than relying on
``main.app`` — the orchestrator owns wiring ``feedback.router`` into main.py, so
mounting it locally keeps this test green regardless of registration timing and
still exercises the exact router object the orchestrator will include.

What this asserts:
  * happy path — auth + valid body -> 201 + record_feedback called with the
    bound params (sha256, report_id, verdict_wrong, reason, submitted_by).
  * rejected without auth -> 401 (token configured, header missing), and the
    DB layer is NEVER reached on the auth-fail path.
  * malformed sha256 -> 422 (pydantic pattern), DB never reached.
  * reason over the 2000-char cap -> 422 (pydantic max_length), DB never reached.
  * a body referencing neither sha256 nor report_id -> 422.
  * no DATABASE_URL (record_feedback returns None) -> 201 stored=false.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.routes import feedback as feedback_module

# A valid lower-hex sha256 (64 chars) for the happy-path body.
_VALID_SHA = "a" * 64


def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(feedback_module.router)
    return TestClient(app)


client = _make_client()


def _reset_warning_flags() -> None:
    auth_module._no_token_warned = False
    auth_module._no_dual_auth_warned = False


@pytest.fixture
def stub_record_feedback(monkeypatch):
    """Replace record_feedback with an async capture stub returning a stored row."""
    captured: dict = {}

    async def _fake(**kwargs):
        captured.update(kwargs)
        return {"id": 7, "created_at": datetime(2026, 6, 26, 12, 0, 0, tzinfo=UTC)}

    monkeypatch.setattr(feedback_module, "record_feedback", _fake)
    return captured


@pytest.fixture
def no_db_record_feedback(monkeypatch):
    """record_feedback returns None — the 'no DATABASE_URL' path."""
    async def _fake(**kwargs):
        return None

    monkeypatch.setattr(feedback_module, "record_feedback", _fake)


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_feedback_happy_path_persists_bound_params(monkeypatch, stub_record_feedback):
    """Auth disabled (no token) + valid body -> 201 ack, DB called with the
    exact bound params and a server-derived submitted_by."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post(
        "/v1/feedback",
        json={"sha256": _VALID_SHA, "verdict_wrong": True, "reason": "legit signed installer"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["ok"] is True
    assert body["stored"] is True
    assert body["id"] == 7
    assert body["created_at"].startswith("2026-06-26T12:00:00")

    # The DB layer received the bound params (not interpolated / mutated).
    assert stub_record_feedback["sha256"] == _VALID_SHA
    assert stub_record_feedback["report_id"] is None
    assert stub_record_feedback["verdict_wrong"] is True
    assert stub_record_feedback["reason"] == "legit signed installer"
    # submitted_by is server-derived; with no auth configured the principal is
    # a service principal.
    assert stub_record_feedback["submitted_by"] == "service"


def test_feedback_accepts_report_id_only(monkeypatch, stub_record_feedback):
    """A body keyed by report_id alone (no sha256) is valid."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post("/v1/feedback", json={"report_id": 42, "verdict_wrong": False})
    assert r.status_code == 201, r.text
    assert stub_record_feedback["report_id"] == 42
    assert stub_record_feedback["sha256"] is None
    assert stub_record_feedback["verdict_wrong"] is False


def test_feedback_no_database_acks_unstored(monkeypatch, no_db_record_feedback):
    """When there is no DB, the submission is accepted but not stored."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post("/v1/feedback", json={"sha256": _VALID_SHA, "verdict_wrong": True})
    assert r.status_code == 201
    body = r.json()
    assert body["ok"] is True
    assert body["stored"] is False
    assert body["id"] is None


def test_feedback_service_token_sets_submitted_by(monkeypatch, stub_record_feedback):
    """A correct service token authenticates and is tagged 'service'."""
    token = "s3cret-token-value"
    monkeypatch.setattr(settings, "alerts_ingest_token", token)
    _reset_warning_flags()

    r = client.post(
        "/v1/feedback",
        json={"sha256": _VALID_SHA, "verdict_wrong": True},
        headers={"X-Verdict-Token": token},
    )
    assert r.status_code == 201, r.text
    assert stub_record_feedback["submitted_by"] == "service"


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #

def test_feedback_rejected_without_auth(monkeypatch):
    """Token configured + missing header -> 401, and the DB is NEVER reached."""
    called = {"n": 0}

    async def _should_not_be_called(**kwargs):
        called["n"] += 1
        raise RuntimeError("DB must not be reached when auth fails")

    monkeypatch.setattr(feedback_module, "record_feedback", _should_not_be_called)
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flags()

    r = client.post("/v1/feedback", json={"sha256": _VALID_SHA, "verdict_wrong": True})
    assert r.status_code == 401
    assert called["n"] == 0


def test_feedback_rejected_with_wrong_token(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flags()

    r = client.post(
        "/v1/feedback",
        json={"sha256": _VALID_SHA, "verdict_wrong": True},
        headers={"X-Verdict-Token": "wrong-value"},
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid X-Verdict-Token"


# --------------------------------------------------------------------------- #
# Input validation — all must 422 BEFORE the DB layer
# --------------------------------------------------------------------------- #

@pytest.fixture
def db_must_not_be_called(monkeypatch):
    """Any DB call during a validation-rejection test is a bug."""
    async def _boom(**kwargs):
        raise AssertionError("record_feedback reached on an invalid request")

    monkeypatch.setattr(feedback_module, "record_feedback", _boom)


def test_feedback_malformed_sha256_rejected(monkeypatch, db_must_not_be_called):
    """A sha256 that doesn't match ^[a-f0-9]{64}$ is a 422 (pydantic pattern)."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    # Wrong length / uppercase / non-hex all rejected.
    for bad in ("xyz", "A" * 64, "g" * 64, "a" * 63, "a" * 65):
        r = client.post("/v1/feedback", json={"sha256": bad, "verdict_wrong": True})
        assert r.status_code == 422, f"{bad!r} unexpectedly accepted: {r.text}"


def test_feedback_reason_over_cap_rejected(monkeypatch, db_must_not_be_called):
    """A reason over 2000 chars is rejected at the pydantic layer (422)."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    over = "x" * 2001
    r = client.post(
        "/v1/feedback",
        json={"sha256": _VALID_SHA, "verdict_wrong": True, "reason": over},
    )
    assert r.status_code == 422


def test_feedback_reason_at_cap_accepted(monkeypatch, stub_record_feedback):
    """Exactly 2000 chars is the boundary — must be accepted (off-by-one guard)."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    at_cap = "x" * 2000
    r = client.post(
        "/v1/feedback",
        json={"sha256": _VALID_SHA, "verdict_wrong": True, "reason": at_cap},
    )
    assert r.status_code == 201, r.text
    assert stub_record_feedback["reason"] == at_cap


def test_feedback_requires_a_target(monkeypatch, db_must_not_be_called):
    """A body with neither sha256 nor report_id is a 422."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post("/v1/feedback", json={"verdict_wrong": True})
    assert r.status_code == 422


def test_feedback_missing_verdict_wrong_rejected(monkeypatch, db_must_not_be_called):
    """verdict_wrong is required."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post("/v1/feedback", json={"sha256": _VALID_SHA})
    assert r.status_code == 422


def test_feedback_rejects_extra_fields(monkeypatch, db_must_not_be_called):
    """extra='forbid' — a caller can't smuggle a server-derived field like
    submitted_by into the body."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post(
        "/v1/feedback",
        json={"sha256": _VALID_SHA, "verdict_wrong": True, "submitted_by": "user:evil"},
    )
    assert r.status_code == 422


def test_feedback_report_id_overflow_rejected(monkeypatch, db_must_not_be_called):
    """report_id is bounded at 1e12 to guard Python-int-overflow attacks."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flags()

    r = client.post(
        "/v1/feedback",
        json={"report_id": 10**12 + 1, "verdict_wrong": True},
    )
    assert r.status_code == 422
