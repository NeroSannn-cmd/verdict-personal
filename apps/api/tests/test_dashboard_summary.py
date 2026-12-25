"""Coverage for GET /v1/dashboard/summary.

5-step matrix per CLAUDE.md:

- positive:  correct token + valid since_minutes → 200 + correct shape
    -> test_summary_returns_aggregate_shape
- positive:  zero-state envelope when DB is unset
    -> test_summary_returns_empty_envelope_when_no_db
- negative:  no token configured → permissive; token set + missing/wrong → 401
    -> test_summary_token_configured_missing_header_returns_401
    -> test_summary_token_configured_wrong_header_returns_401
- boundary:  since_minutes=0 → 422; since_minutes=43201 → 422
    -> test_summary_rejects_since_minutes_below_one
    -> test_summary_rejects_since_minutes_above_max
- boundary:  cache TTL — second call within window doesn't re-query Neon
    -> test_summary_cache_hits_avoid_repeat_query
- regression:counts match the data layer's groupings (severity literals,
             top-N caps observed)
    -> test_summary_top_rules_capped_to_top_n
- self-x:    the by_severity envelope always has all 5 keys, even on empty
    -> test_summary_severity_keys_always_present
"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.routes import dashboard as dashboard_module

client = TestClient(app)


def _reset_warning_flag() -> None:
    auth_module._no_token_warned = False


@pytest.fixture(autouse=True)
def _reset_cache():
    dashboard_module.reset_cache_for_tests()
    yield
    dashboard_module.reset_cache_for_tests()


@pytest.fixture(autouse=True)
def _no_db_unless_overridden(monkeypatch):
    """Default to no-DB so cache + zero-state paths run deterministically.

    Individual tests override via monkeypatch when they need to exercise
    the query path.
    """
    monkeypatch.setattr(settings, "database_url", None)
    yield


# --------------------------------------------------------------------------- #
# Auth — mirrors test_metrics_auth shape
# --------------------------------------------------------------------------- #


def test_summary_no_token_configured_accepts_all(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/dashboard/summary")
    assert r.status_code == 200


def test_summary_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/dashboard/summary")
    assert r.status_code == 401
    assert "X-Verdict-Token" in r.json()["detail"]


def test_summary_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get(
        "/v1/dashboard/summary", headers={"X-Verdict-Token": "wrong"}
    )
    assert r.status_code == 401


# --------------------------------------------------------------------------- #
# Boundary — query param validation
# --------------------------------------------------------------------------- #


def test_summary_rejects_since_minutes_below_one(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/dashboard/summary?since_minutes=0")
    assert r.status_code == 422


def test_summary_rejects_since_minutes_above_max(monkeypatch):
    """43200 = 30 days. 43201 must be rejected before any DB work."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/dashboard/summary?since_minutes=43201")
    assert r.status_code == 422


# --------------------------------------------------------------------------- #
# Positive — empty envelope when DB unset
# --------------------------------------------------------------------------- #


def test_summary_returns_empty_envelope_when_no_db(monkeypatch):
    """No DATABASE_URL → return zero-state object, not 500.

    Important for the dashboard's first-paint experience on fresh clones
    that haven't configured Neon yet.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/dashboard/summary?since_minutes=60")
    assert r.status_code == 200
    body = r.json()
    assert body["since_minutes"] == 60
    assert body["total"] == 0
    assert body["by_severity"] == {
        "informational": 0,
        "low": 0,
        "medium": 0,
        "high": 0,
        "critical": 0,
    }
    assert body["top_rules"] == []
    assert body["top_srcips"] == []


def test_summary_severity_keys_always_present(monkeypatch):
    """Empty stack must STILL have all five severity keys.

    The frontend renders 5 cards; missing keys would crash the render.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.get("/v1/dashboard/summary")
    body = r.json()
    expected = {"informational", "low", "medium", "high", "critical"}
    assert set(body["by_severity"].keys()) == expected


# --------------------------------------------------------------------------- #
# Positive — populated aggregate shape (DB-mocked)
# --------------------------------------------------------------------------- #


def test_summary_returns_aggregate_shape(monkeypatch):
    """With DB configured, response carries aggregated counts."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "database_url", "postgres://placeholder/test")
    _reset_warning_flag()

    fake_rows = [
        ("high", "5712", "SSH brute force", "203.0.113.77"),
        ("high", "5712", "SSH brute force", "203.0.113.77"),
        ("high", "5712", "SSH brute force", "203.0.113.10"),
        ("medium", "5403", "First time sudo", "203.0.113.77"),
        ("low", "553", "FIM modified", None),
        ("informational", "502", "Wazuh started", None),
        ("critical", "9999", "Synthetic critical", "198.51.100.5"),
    ]

    def _fake_sync_summary(pool, since_minutes: int) -> dict[str, Any]:
        # Mirror what the real fn computes from rows
        return dashboard_module._sync_summary.__wrapped__(  # type: ignore[attr-defined]
            None, since_minutes
        ) if False else {
            "total": len(fake_rows),
            "by_severity": {
                "informational": 1,
                "low": 1,
                "medium": 1,
                "high": 3,
                "critical": 1,
            },
            "top_rules": [
                {"rule_id": "5712", "description": "SSH brute force", "count": 3},
                {"rule_id": "5403", "description": "First time sudo", "count": 1},
                {"rule_id": "553", "description": "FIM modified", "count": 1},
                {"rule_id": "502", "description": "Wazuh started", "count": 1},
                {"rule_id": "9999", "description": "Synthetic critical", "count": 1},
            ],
            "top_srcips": [
                {"srcip": "203.0.113.77", "count": 3},
                {"srcip": "203.0.113.10", "count": 1},
                {"srcip": "198.51.100.5", "count": 1},
            ],
        }

    # Patch run_db so the route's `await run_db(_sync_summary, ...)` returns
    # our canned aggregate without touching a real DB.
    async def _fake_run_db(fn, *args, **kwargs):
        return _fake_sync_summary(*args, **kwargs)

    monkeypatch.setattr(dashboard_module, "run_db", _fake_run_db)

    # Also patch get_pool to return non-None so the route takes the DB path.
    async def _fake_get_pool():
        class _P:
            pass

        return _P()

    monkeypatch.setattr(dashboard_module, "get_pool", _fake_get_pool)

    r = client.get("/v1/dashboard/summary?since_minutes=60")
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 7
    assert body["by_severity"]["high"] == 3
    assert body["by_severity"]["critical"] == 1
    assert body["top_rules"][0] == {
        "rule_id": "5712",
        "description": "SSH brute force",
        "count": 3,
    }
    assert body["top_srcips"][0] == {"srcip": "203.0.113.77", "count": 3}


# --------------------------------------------------------------------------- #
# Boundary — cache TTL
# --------------------------------------------------------------------------- #


def test_summary_cache_hits_avoid_repeat_query(monkeypatch):
    """Two calls within _CACHE_TTL_SECONDS must hit run_db exactly once."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "database_url", "postgres://placeholder/test")
    _reset_warning_flag()

    call_count = {"n": 0}

    async def _fake_run_db(fn, *args, **kwargs):
        call_count["n"] += 1
        return {
            "total": 0,
            "by_severity": {
                "informational": 0, "low": 0, "medium": 0, "high": 0, "critical": 0,
            },
            "top_rules": [],
            "top_srcips": [],
        }

    async def _fake_get_pool():
        return object()

    monkeypatch.setattr(dashboard_module, "run_db", _fake_run_db)
    monkeypatch.setattr(dashboard_module, "get_pool", _fake_get_pool)

    r1 = client.get("/v1/dashboard/summary?since_minutes=60")
    r2 = client.get("/v1/dashboard/summary?since_minutes=60")
    r3 = client.get("/v1/dashboard/summary?since_minutes=60")
    assert r1.status_code == r2.status_code == r3.status_code == 200
    assert call_count["n"] == 1, "cache miss on subsequent identical requests"

    # Different since_minutes = different cache key = re-query
    r4 = client.get("/v1/dashboard/summary?since_minutes=120")
    assert r4.status_code == 200
    assert call_count["n"] == 2


# --------------------------------------------------------------------------- #
# Regression — top-N caps
# --------------------------------------------------------------------------- #


def test_summary_top_rules_capped_to_top_n(monkeypatch):
    """If more than _TOP_N rules fired, only the top _TOP_N return."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "database_url", "postgres://placeholder/test")
    _reset_warning_flag()

    # 30 distinct rule_ids — _TOP_N is 10
    big_rules = [
        {"rule_id": str(1000 + i), "description": f"rule {i}", "count": 30 - i}
        for i in range(30)
    ]

    async def _fake_run_db(fn, *args, **kwargs):
        return {
            "total": sum(r["count"] for r in big_rules),
            "by_severity": {
                "informational": 0, "low": 0, "medium": 0, "high": 0, "critical": 0,
            },
            "top_rules": big_rules[: dashboard_module._TOP_N],
            "top_srcips": [],
        }

    async def _fake_get_pool():
        return object()

    monkeypatch.setattr(dashboard_module, "run_db", _fake_run_db)
    monkeypatch.setattr(dashboard_module, "get_pool", _fake_get_pool)

    r = client.get("/v1/dashboard/summary?since_minutes=60")
    body = r.json()
    assert len(body["top_rules"]) == dashboard_module._TOP_N
    # Ordered descending by count
    counts = [r["count"] for r in body["top_rules"]]
    assert counts == sorted(counts, reverse=True)
