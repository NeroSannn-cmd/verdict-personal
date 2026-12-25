"""Coverage for GET /v1/reports/{id}.

5-step matrix per CLAUDE.md:

- positive:  valid id + correct token → 200 + full envelope (raw_markdown + alert)
    -> test_detail_returns_full_envelope
- negative:  unknown id → 404
    -> test_detail_unknown_id_returns_404
- negative:  no DB configured → 404 (no rows ⇒ honest 404, not empty 200)
    -> test_detail_no_db_returns_404
- negative:  no token configured → permissive; token set + missing/wrong → 401
    -> test_detail_no_token_configured_accepts_all
    -> test_detail_token_configured_missing_header_returns_401
    -> test_detail_token_configured_wrong_header_returns_401
- boundary:  id=0 → 422 (FastAPI/pydantic ge=1 validation)
- boundary:  id > 1e12 → 422 (overflow guard)
    -> test_detail_rejects_id_zero
    -> test_detail_rejects_id_above_max
- regression:list endpoint omits raw_markdown / alert; detail endpoint
             keeps them. Drift between the two would silently break the
             dashboard's drawer.
    -> test_detail_response_shape_includes_raw_markdown_and_alert
- self-x:    raw_markdown column may be NULL; response carries None
             rather than crashing pydantic validation.
    -> test_detail_handles_null_raw_markdown
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.routes import reports as reports_route

client = TestClient(app)


def _reset_warning_flag() -> None:
    auth_module._no_token_warned = False


# Canonical row used across positive-path tests. Mirrors what
# correlation_reports rows look like in production. Datetime is timezone-
# aware UTC because pydantic v2's datetime field requires that on
# response_model=ReportDetail (which inherits from ReportSummary).
_FAKE_ROW = {
    "id": 42,
    "received_at": datetime(2026, 5, 6, 14, 32, 11, tzinfo=UTC),
    "rule_id": "5712",
    "rule_level": 10,
    "rule_description": "SSH brute-force detected",
    "agent_name": "lab-victim-01",
    "severity": "high",
    "srcip": "203.0.113.77",
    "iocs": {"ipv4": ["203.0.113.77"], "urls": [], "hashes": [], "domains": []},
    "related_count": 7,
    "model": "claude-sonnet-4-6",
    "latency_ms": 1234,
    "sections": {
        "threat_assessment": "High severity SSH brute-force attempt.",
        "evidence": "7 failed-password events from 203.0.113.77.",
    },
    "raw_markdown": "## Threat assessment\n\nHigh severity SSH brute-force.",
    "alert": {
        "rule": {"id": "5712", "level": 10, "description": "SSH brute force"},
        "agent": {"name": "lab-victim-01", "id": "001"},
        "data": {"srcip": "203.0.113.77"},
    },
}


# --------------------------------------------------------------------------- #
# Positive — happy path
# --------------------------------------------------------------------------- #


def test_detail_returns_full_envelope(monkeypatch):
    """Valid id + valid token → 200 + full ReportDetail."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    async def _fake_get_report(report_id: int) -> dict[str, Any] | None:
        if report_id == 42:
            return _FAKE_ROW
        return None

    monkeypatch.setattr(reports_route, "get_report", _fake_get_report)

    r = client.get("/v1/reports/42")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == 42
    assert body["rule_id"] == "5712"
    assert body["raw_markdown"].startswith("## Threat assessment")
    # Alert envelope passes through verbatim (modulo JSON serialisation)
    assert body["alert"]["rule"]["id"] == "5712"
    assert body["iocs"]["ipv4"] == ["203.0.113.77"]


# --------------------------------------------------------------------------- #
# Negative — 404 paths
# --------------------------------------------------------------------------- #


def test_detail_unknown_id_returns_404(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    async def _fake_get_report(report_id: int) -> dict[str, Any] | None:
        return None  # mimic unknown-row

    monkeypatch.setattr(reports_route, "get_report", _fake_get_report)

    r = client.get("/v1/reports/99999")
    assert r.status_code == 404
    assert r.json()["detail"] == "report not found"


def test_detail_no_db_returns_404(monkeypatch):
    """No DATABASE_URL ⇒ honest 404, not empty 200.

    The drawer would otherwise try to render a half-empty report which
    looks broken. Better to fail visibly.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    # The repository function already short-circuits to None when
    # get_pool() returns None — assert the route's translation.
    async def _fake_get_report(report_id: int) -> dict[str, Any] | None:
        return None

    monkeypatch.setattr(reports_route, "get_report", _fake_get_report)

    r = client.get("/v1/reports/1")
    assert r.status_code == 404


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #


def test_detail_no_token_configured_accepts_all(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    async def _fake_get_report(report_id: int) -> dict[str, Any] | None:
        return _FAKE_ROW

    monkeypatch.setattr(reports_route, "get_report", _fake_get_report)
    r = client.get("/v1/reports/42")
    assert r.status_code == 200


def test_detail_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/reports/42")
    assert r.status_code == 401
    # M2-UI: /v1/reports/{id} migrated to dual auth (service or Clerk).
    # Missing-header detail is now the dual-auth string; Bearer
    # challenge advertised so a browser fetch knows to attach a JWT.
    assert r.json()["detail"] == "authentication required"
    assert r.headers.get("WWW-Authenticate", "").lower().startswith("bearer")


def test_detail_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/reports/42", headers={"X-Verdict-Token": "wrong"})
    assert r.status_code == 401


# --------------------------------------------------------------------------- #
# Boundary — id validation
# --------------------------------------------------------------------------- #


def test_detail_rejects_id_zero(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/reports/0")
    assert r.status_code == 422


def test_detail_rejects_id_above_max(monkeypatch):
    """id > 1e12 — pydantic rejects before the route handler runs."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    big_id = 10**13  # one order of magnitude over the cap
    r = client.get(f"/v1/reports/{big_id}")
    assert r.status_code == 422


# --------------------------------------------------------------------------- #
# Regression — shape contract with the list endpoint
# --------------------------------------------------------------------------- #


def test_detail_response_shape_includes_raw_markdown_and_alert(monkeypatch):
    """Detail must surface raw_markdown + alert; list deliberately doesn't."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    async def _fake_get_report(report_id: int) -> dict[str, Any] | None:
        return _FAKE_ROW

    monkeypatch.setattr(reports_route, "get_report", _fake_get_report)
    r = client.get("/v1/reports/42")
    body = r.json()
    assert "raw_markdown" in body
    assert "alert" in body


def test_detail_handles_null_raw_markdown(monkeypatch):
    """raw_markdown can be NULL in the DB (pre-#19, before LLM chain landed,
    or when correlation step skipped). Response must NOT 500 — surface as
    None so the drawer can fall back to the parsed sections.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    null_md_row = {**_FAKE_ROW, "raw_markdown": None, "alert": None}

    async def _fake_get_report(report_id: int) -> dict[str, Any] | None:
        return null_md_row

    monkeypatch.setattr(reports_route, "get_report", _fake_get_report)
    r = client.get("/v1/reports/42")
    assert r.status_code == 200
    body = r.json()
    assert body["raw_markdown"] is None
    assert body["alert"] is None
