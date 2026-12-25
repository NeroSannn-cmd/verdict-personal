"""Coverage for GET /v1/me — identity + quota for the signed-in user.

The bug this guards against
===========================
`/v1/me` is frequently the FIRST authenticated call a brand-new signup
makes: the account page loads (and fetches quota) before the user has run
a single analysis. The handler called ``get_quota_state`` directly, but
that function RAISES when the user has no DB row yet ("call upsert_user
before get_quota_state"). Result: every brand-new user got a 500 on the
account page ("Quota unavailable. Refresh in a moment.") until they
happened to run an analysis (the analyze route DOES upsert first).

The fix mirrors analyze.py: upsert the user on demand, THEN read quota.
These tests assert (a) the ordering and (b) that a first-time user — whose
quota read would raise without a prior upsert — now gets a clean 200.

Auth posture: /v1/me requires a *user* principal (service tokens get 403),
so we override ``verify_user_or_token`` to inject one. The auth gate itself
is covered by test_auth_dual.py.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.main import app
from verdict_api.routes import me as me_module

client = TestClient(app)


def _as_user(user_id: str = "user_new", email: str | None = "new@example.com"):
    """Install a user-principal override for verify_user_or_token."""
    app.dependency_overrides[verify_user_or_token] = lambda: Principal(
        kind="user", user_id=user_id, email=email
    )


@pytest.fixture(autouse=True)
def _clear_overrides():
    yield
    app.dependency_overrides.pop(verify_user_or_token, None)


def _quota_state(tier: str = "researcher", used: int = 0, limit: int = 20) -> dict:
    return {
        "tier": tier,
        "analyses_today": used,
        "analyses_today_reset_at": datetime(2026, 6, 4, tzinfo=UTC) + timedelta(days=1),
        "quota_limit": limit,
        "remaining": max(0, limit - used),
    }


def test_me_new_user_upserts_then_returns_quota(monkeypatch):
    """Regression for the new-signup 500: a user with no row yet must be
    upserted on demand and get a clean 200 — not a 500 from get_quota_state
    raising 'not in DB'. Also asserts upsert happens BEFORE the quota read."""
    created: set[str] = set()
    order: list[str] = []

    async def fake_upsert(*, clerk_user_id: str, email: str | None) -> None:
        order.append("upsert")
        created.add(clerk_user_id)

    async def fake_quota(uid: str) -> dict:
        order.append("quota")
        if uid not in created:
            # Faithfully reproduce the real function's contract.
            raise RuntimeError(
                f"get_quota_state: user {uid!r} not in DB — "
                "call upsert_user before get_quota_state"
            )
        return _quota_state()

    monkeypatch.setattr(me_module, "upsert_user", fake_upsert)
    monkeypatch.setattr(me_module, "get_quota_state", fake_quota)
    _as_user(user_id="user_brandnew", email="brandnew@example.com")

    r = client.get("/v1/me")
    assert r.status_code == 200, r.text
    assert order == ["upsert", "quota"]  # upsert MUST precede the quota read
    body = r.json()
    assert body["tier"] == "researcher"
    assert body["clerk_user_id"] == "user_brandnew"
    assert body["remaining"] == 20


def test_me_upsert_failure_does_not_block_existing_user(monkeypatch):
    """upsert_user swallows its own DB errors (last_seen isn't load-bearing).
    For a user whose row already exists, a degraded upsert must not turn the
    quota read into a 500 — /v1/me still returns the existing state."""
    async def fake_upsert(*, clerk_user_id: str, email: str | None) -> None:
        # Mirrors the real upsert_user, which logs+swallows on DB error.
        return None

    async def fake_quota(uid: str) -> dict:
        return _quota_state(tier="community", used=1, limit=1)

    monkeypatch.setattr(me_module, "upsert_user", fake_upsert)
    monkeypatch.setattr(me_module, "get_quota_state", fake_quota)
    _as_user()

    r = client.get("/v1/me")
    assert r.status_code == 200, r.text
    assert r.json()["tier"] == "community"
    assert r.json()["remaining"] == 0


def test_me_service_principal_gets_403(monkeypatch):
    """A service token has no tier/quota — /v1/me must 403 rather than
    fabricate a placeholder. upsert/quota must never even be reached."""
    async def must_not_run(*a, **k):
        raise AssertionError("service principal must short-circuit before DB")

    monkeypatch.setattr(me_module, "upsert_user", must_not_run)
    monkeypatch.setattr(me_module, "get_quota_state", must_not_run)
    app.dependency_overrides[verify_user_or_token] = lambda: Principal(
        kind="service", user_id=None, email=None
    )

    r = client.get("/v1/me")
    assert r.status_code == 403
