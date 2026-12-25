"""Auth / tier / ownership coverage for GET /v1/detections/{sha256}.

The endpoint is a paid Researcher+ deliverable over an ownership-scoped
report. These tests assert the gates that keep it that way:

* Community tier → 403 (and the cache is never even read).
* Researcher / Pro → 200 with a real pack.
* Service principal (testbed / integrator) → 200, no tier gate.
* A hash the caller doesn't own (cache miss) → 404.
* Malformed sha256 → 422 at the path-validation layer.

The IOC/rule generation itself is covered by test_detections_build.py; here
we let the real builder run end-to-end against a faked cached analysis.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.main import app
from verdict_api.routes import detections as det_module
from verdict_api.schemas.analysis import (
    AnalysisResult,
    FileType,
    IocBundle,
    LlmVerdict,
)

client = TestClient(app)

_SHA = "b" * 64


@pytest.fixture(autouse=True)
def _clear_overrides():
    yield
    app.dependency_overrides.pop(verify_user_or_token, None)


def _as_user(user_id: str = "user_x", email: str | None = "x@example.com"):
    app.dependency_overrides[verify_user_or_token] = lambda: Principal(
        kind="user", user_id=user_id, email=email
    )


def _as_service():
    app.dependency_overrides[verify_user_or_token] = lambda: Principal(
        kind="service", user_id=None, email=None
    )


def _malicious_result(sha: str = _SHA) -> AnalysisResult:
    return AnalysisResult(
        sha256=sha,
        size_bytes=10,
        filename="m.bin",
        received_at=datetime.now(UTC),
        file_type=FileType(detected="pe", magic_hex="4d5a", confidence="certain"),
        iocs=IocBundle(domains=["evil.example.com"], urls=["http://evil.example.com/x"]),
        verdict=LlmVerdict(label="likely_malicious", confidence=0.9, summary="t"),
        latency_ms=1,
    )


def _patch(monkeypatch, *, tier: str | None, cached: AnalysisResult | None):
    calls: list[str] = []

    async def fake_upsert(*, clerk_user_id: str, email: str | None) -> None:
        calls.append("upsert")

    async def fake_quota(uid: str) -> dict:
        calls.append("quota")
        return {
            "tier": tier,
            "analyses_today": 0,
            "analyses_today_reset_at": datetime.now(UTC),
            "quota_limit": 20,
            "remaining": 20,
        }

    async def fake_get_cached(sha: str, *, principal=None, **kw) -> AnalysisResult | None:
        calls.append("cache")
        return cached

    monkeypatch.setattr(det_module, "upsert_user", fake_upsert)
    monkeypatch.setattr(det_module, "get_quota_state", fake_quota)
    monkeypatch.setattr(det_module, "get_cached", fake_get_cached)
    return calls


# --------------------------------------------------------------------------- #
# Tier gating                                                                 #
# --------------------------------------------------------------------------- #


def test_researcher_gets_pack(monkeypatch):
    _patch(monkeypatch, tier="researcher", cached=_malicious_result())
    _as_user()
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["available"] is True
    assert {x["format"] for x in body["rules"]} >= {"yara", "spl", "kql", "sentinel"}


def test_pro_gets_pack(monkeypatch):
    _patch(monkeypatch, tier="pro", cached=_malicious_result())
    _as_user()
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 200, r.text


def test_community_is_forbidden_and_cache_not_read(monkeypatch):
    calls = _patch(monkeypatch, tier="community", cached=_malicious_result())
    _as_user()
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 403
    body = r.json()
    assert body["detail"]["error"] == "tier_required"
    # The tier gate must short-circuit BEFORE the cache (no data leak path).
    assert "cache" not in calls


def test_service_principal_skips_tier_and_db(monkeypatch):
    calls = _patch(monkeypatch, tier="researcher", cached=_malicious_result())
    _as_service()
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 200, r.text
    # service path must never touch the users table
    assert "upsert" not in calls and "quota" not in calls
    assert "cache" in calls


# --------------------------------------------------------------------------- #
# Ownership / not-found                                                       #
# --------------------------------------------------------------------------- #


def test_unknown_hash_returns_404(monkeypatch):
    _patch(monkeypatch, tier="researcher", cached=None)
    _as_user()
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 404


def test_clean_verdict_returns_200_empty_pack(monkeypatch):
    clean = _malicious_result()
    clean = clean.model_copy(
        update={"verdict": LlmVerdict(label="clean", confidence=0.8, summary="ok")}
    )
    _patch(monkeypatch, tier="researcher", cached=clean)
    _as_user()
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["available"] is False
    assert body["rules"] == []


# --------------------------------------------------------------------------- #
# Input validation                                                            #
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("bad", ["short", "g" * 64, "A" * 64, "b" * 63])
def test_malformed_sha256_rejected(monkeypatch, bad):
    _patch(monkeypatch, tier="researcher", cached=_malicious_result())
    _as_user()
    r = client.get(f"/v1/detections/{bad}")
    assert r.status_code == 422  # path pattern / length rejects it
