"""Coverage for ``verdict_api.auth.verify_user_or_token``.

Five scenarios pulled straight from the locked plan:
  1. Service token only      → Principal(kind="service").
  2. Clerk JWT only          → Principal(kind="user", user_id=sub).
  3. Both headers            → service token wins.
  4. Neither + production    → 401.
  5. Neither + dev + no token configured → permissive service principal.

We mock ``verify_clerk_jwt`` at the seam rather than running the full
JWKS path — that's already covered by test_clerk_auth.py. Here we only
care about which branch of the dual-auth resolver runs.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from verdict_api import auth as auth_module
from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.config import settings

_SERVICE_TOKEN = "test-service-token-aaaaaaaaaaaaaaaaaaaa"
_TEST_SUB = "user_2pK_TEST_SUB"
_TEST_EMAIL = "user@example.com"


@pytest.fixture(autouse=True)
def _reset_warn_flag():
    auth_module._no_token_warned = False
    auth_module._no_dual_auth_warned = False
    yield


@pytest.fixture
def mock_clerk_verify(monkeypatch):
    """Patch verify_clerk_jwt to return canned claims for a sentinel token."""

    async def _fake_verify(token: str):
        if token == "GOOD_JWT":
            return {"sub": _TEST_SUB, "email": _TEST_EMAIL, "iss": "https://x"}
        if token == "NO_EMAIL_JWT":
            return {"sub": _TEST_SUB, "iss": "https://x"}
        raise HTTPException(status_code=401, detail="jwt: bad signature")

    monkeypatch.setattr(auth_module, "verify_clerk_jwt", _fake_verify)


# --------------------------------------------------------------------------- #
# Tests                                                                       #
# --------------------------------------------------------------------------- #


async def test_service_token_only_returns_service_principal(monkeypatch, mock_clerk_verify):
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "production")
    p = await verify_user_or_token(
        x_verdict_token=_SERVICE_TOKEN,
        authorization=None,
    )
    assert isinstance(p, Principal)
    assert p.kind == "service"
    assert p.user_id is None
    assert p.email is None


async def test_clerk_jwt_only_returns_user_principal(monkeypatch, mock_clerk_verify):
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "production")
    p = await verify_user_or_token(
        x_verdict_token=None,
        authorization="Bearer GOOD_JWT",
    )
    assert p.kind == "user"
    assert p.user_id == _TEST_SUB
    assert p.email == _TEST_EMAIL


async def test_clerk_jwt_no_email_claim_returns_user_with_none_email(
    monkeypatch, mock_clerk_verify
):
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "production")
    p = await verify_user_or_token(
        x_verdict_token=None,
        authorization="Bearer NO_EMAIL_JWT",
    )
    assert p.kind == "user"
    assert p.user_id == _TEST_SUB
    assert p.email is None


async def test_both_headers_service_token_wins(monkeypatch, mock_clerk_verify):
    """Locked plan: service token wins. Bearer is NOT consulted when a
    valid service token is present — preserves Wazuh + testbed paths."""
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "production")
    p = await verify_user_or_token(
        x_verdict_token=_SERVICE_TOKEN,
        authorization="Bearer GOOD_JWT",
    )
    assert p.kind == "service"
    assert p.user_id is None


async def test_neither_header_in_production_raises_401(monkeypatch, mock_clerk_verify):
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "production")
    with pytest.raises(HTTPException) as ei:
        await verify_user_or_token(x_verdict_token=None, authorization=None)
    assert ei.value.status_code == 401


async def test_neither_header_in_dev_no_token_configured_is_permissive(
    monkeypatch, mock_clerk_verify
):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "environment", "development")
    p = await verify_user_or_token(x_verdict_token=None, authorization=None)
    assert p.kind == "service"
    assert p.user_id is None


async def test_neither_header_in_dev_token_configured_raises(monkeypatch, mock_clerk_verify):
    """If a service token IS configured even on dev, we should require it
    rather than silently allowing anonymous traffic — keeps dev close to
    prod behaviour."""
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "development")
    with pytest.raises(HTTPException) as ei:
        await verify_user_or_token(x_verdict_token=None, authorization=None)
    assert ei.value.status_code == 401


async def test_wrong_service_token_does_not_fall_through_to_bearer(
    monkeypatch, mock_clerk_verify
):
    """A wrong X-Verdict-Token must 401, NOT silently retry as a Bearer."""
    monkeypatch.setattr(settings, "alerts_ingest_token", _SERVICE_TOKEN)
    monkeypatch.setattr(settings, "environment", "production")
    with pytest.raises(HTTPException) as ei:
        await verify_user_or_token(
            x_verdict_token="WRONG",
            authorization="Bearer GOOD_JWT",
        )
    assert ei.value.status_code == 401
    assert "X-Verdict-Token" in ei.value.detail


async def test_malformed_authorization_header_raises(monkeypatch, mock_clerk_verify):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "environment", "production")
    with pytest.raises(HTTPException) as ei:
        await verify_user_or_token(x_verdict_token=None, authorization="NotBearer xyz")
    assert ei.value.status_code == 401


async def test_bearer_with_bad_jwt_propagates_clerk_401(monkeypatch, mock_clerk_verify):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "environment", "production")
    with pytest.raises(HTTPException) as ei:
        await verify_user_or_token(x_verdict_token=None, authorization="Bearer BAD_JWT")
    assert ei.value.status_code == 401
    assert "jwt:" in ei.value.detail
