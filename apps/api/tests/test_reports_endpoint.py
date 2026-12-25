"""Coverage for GET /v1/reports — the *response shape*, not the auth.

`test_reports_auth.py` already covers the shared-secret gate (401s, the
"auth runs before DB" boundary, the empty-string token edge case). The
gap from TODO #26 / the #42 retrospective was the response-shape side:
when the DB returns rows, do they round-trip through `ReportSummary`
correctly, are query params forwarded, and do FastAPI's pydantic-driven
query validators bound the inputs we promise to bound.

We monkeypatch `verdict_api.routes.reports.list_reports` directly. That
mirrors how `test_reports_auth.py` does it and avoids needing a real
psycopg pool — the route is a thin pydantic-shaping layer on top, so
the value of these tests is in the *layer*, not in re-testing psycopg.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.routes import reports as reports_module

client = TestClient(app)


@pytest.fixture(autouse=True)
def disable_auth(monkeypatch):
    """Auth is covered exhaustively in `test_reports_auth.py`. Disable it
    here so each test can focus purely on the shape/validation layer
    without re-mocking the token on every call."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    auth_module._no_token_warned = False


def _row(**overrides) -> dict:
    """A single DB row in the shape `_sync_list` returns (column dict)."""
    base = {
        "id": 42,
        "received_at": datetime(2026, 5, 5, 12, 0, 0, tzinfo=UTC),
        "rule_id": "5710",
        "rule_level": 10,
        "rule_description": "sshd: Multiple authentication failures",
        "agent_name": "wazuh-agent-01",
        "severity": "high",
        "srcip": "1.2.3.4",
        "iocs": {"ipv4": ["1.2.3.4"]},
        "related_count": 3,
        "model": "claude-sonnet-4-5",
        "latency_ms": 1234,
        "sections": {"Summary": "ok", "Evidence": "ok"},
    }
    base.update(overrides)
    return base


# --------------------------------------------------------------------------- #
# Empty / non-empty round-trip
# --------------------------------------------------------------------------- #

def test_reports_empty_list(monkeypatch):
    """When the DB has no matching reports, the response is `count=0,
    reports=[]` — NOT a 404. A 404 would force every analyst tool to
    special-case "no recent alerts" as an error path."""
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?since_minutes=60&limit=5")
    assert r.status_code == 200
    assert r.json() == {"count": 0, "reports": []}


def test_reports_returns_rows_in_pydantic_shape(monkeypatch):
    """A row from `_sync_list` must round-trip through `ReportSummary`.
    This catches schema drift: if someone adds a column to `_LIST_SQL`
    without adding it to `ReportSummary`, the extra key is silently
    dropped (pydantic default). If someone removes a `ReportSummary`
    field that the SQL still selects, this test stays green — but the
    inverse (drop a column the model still requires) blows up here.
    """
    async def _fake(**_):
        return [_row()]
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?since_minutes=60&limit=5")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 1
    assert len(body["reports"]) == 1
    rep = body["reports"][0]
    # Spot-check every field type the schema promises.
    assert rep["id"] == 42
    assert rep["rule_id"] == "5710"
    assert rep["rule_level"] == 10
    assert rep["severity"] == "high"
    assert rep["srcip"] == "1.2.3.4"
    assert rep["iocs"] == {"ipv4": ["1.2.3.4"]}
    assert rep["related_count"] == 3
    assert rep["model"] == "claude-sonnet-4-5"
    assert rep["latency_ms"] == 1234
    assert rep["sections"] == {"Summary": "ok", "Evidence": "ok"}
    # received_at must be ISO-formatted (FastAPI/pydantic default).
    assert rep["received_at"].startswith("2026-05-05T12:00:00")


def test_reports_count_matches_returned_rows(monkeypatch):
    """`count` is server-computed from the rows actually returned, not
    echoed from the limit. A 25-row response with a limit of 50 must
    say count=25, not count=50."""
    async def _fake(**_):
        return [_row(id=i) for i in range(25)]
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?limit=50")
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 25
    assert len(body["reports"]) == 25


def test_reports_handles_nullable_fields(monkeypatch):
    """Several columns are nullable in the schema (`rule_id`,
    `rule_level`, `srcip`, `model`, `latency_ms`). Test that NULLs
    survive the pydantic round-trip without coercion to "" or 0 —
    those would silently corrupt analyst dashboards.
    """
    async def _fake(**_):
        return [_row(
            rule_id=None,
            rule_level=None,
            rule_description=None,
            agent_name=None,
            srcip=None,
            model=None,
            latency_ms=None,
        )]
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports")
    assert r.status_code == 200
    rep = r.json()["reports"][0]
    assert rep["rule_id"] is None
    assert rep["rule_level"] is None
    assert rep["rule_description"] is None
    assert rep["agent_name"] is None
    assert rep["srcip"] is None
    assert rep["model"] is None
    assert rep["latency_ms"] is None


# --------------------------------------------------------------------------- #
# Query-param forwarding
# --------------------------------------------------------------------------- #

def test_query_params_forwarded_to_list_reports(monkeypatch):
    """`since_minutes`, `severity`, `limit` must arrive at the DB layer
    exactly as passed. A regression here would silently widen the
    look-back window (cost!) or ignore the severity filter (noise!)."""
    captured: dict = {}

    async def _fake(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?since_minutes=120&severity=critical&limit=7")
    assert r.status_code == 200
    assert captured == {"since_minutes": 120, "severity": "critical", "limit": 7}


def test_query_param_defaults(monkeypatch):
    """When the caller passes nothing, the route's defaults (1440 min,
    severity=None, limit=50) must reach the DB layer. These defaults
    are part of the contract — Grafana/curl one-liners rely on them."""
    captured: dict = {}

    async def _fake(**kwargs):
        captured.update(kwargs)
        return []

    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports")
    assert r.status_code == 200
    assert captured == {"since_minutes": 1440, "severity": None, "limit": 50}


# --------------------------------------------------------------------------- #
# Validation bounds — these are explicit `Query(ge=, le=)` promises.
# --------------------------------------------------------------------------- #

def test_since_minutes_rejects_zero(monkeypatch):
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?since_minutes=0")
    assert r.status_code == 422


def test_since_minutes_rejects_above_30_days(monkeypatch):
    """30 days = 43200 minutes is the documented ceiling; 43201 must 422.
    Without this cap a caller could ask for a years-long scan that
    drags Neon to its knees."""
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?since_minutes=43201")
    assert r.status_code == 422


def test_limit_rejects_above_500(monkeypatch):
    """`limit=500` is the contract maximum. 501 must 422 — protects
    Neon row-budget and the response payload size for analysts on
    metered links."""
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?limit=501")
    assert r.status_code == 422


def test_limit_rejects_zero(monkeypatch):
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?limit=0")
    assert r.status_code == 422


def test_severity_rejects_unknown_value(monkeypatch):
    """`severity` is a Literal of five strings. Anything else (e.g. a
    SQL-injection attempt or a typo like "Hgih") must 422 from
    pydantic, never reaching the SQL builder.
    """
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    r = client.get("/v1/reports?severity=Hgih")
    assert r.status_code == 422


def test_severity_accepts_all_documented_levels(monkeypatch):
    """All five Literal values must be accepted. A regression that
    dropped one (e.g. 'informational') would break dashboards filtered
    on it without an obvious symptom."""
    async def _fake(**_):
        return []
    monkeypatch.setattr(reports_module, "list_reports", _fake)

    for sev in ("informational", "low", "medium", "high", "critical"):
        r = client.get(f"/v1/reports?severity={sev}")
        assert r.status_code == 200, f"{sev} unexpectedly rejected: {r.text}"
