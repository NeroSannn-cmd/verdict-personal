"""Coverage for the shared-secret auth on POST /v1/analyze.

Mirrors `test_alerts_auth.py` exactly — both endpoints share the same
`verify_alerts_token` dependency, so coverage parity is intentional. The
only differences are the route, the payload shape (multipart upload),
and the assertion style for the happy path.

Five scenarios, fully isolated via ``monkeypatch`` on ``settings``:
  1. No token configured → all requests accepted (testbed mode).
  2. Empty-string token configured → also accepted (defensive: a half-set
     env var must not break the endpoint with "401 — no acceptable token").
  3. Token configured, header missing → 401.
  4. Token configured, header wrong → 401.
  5. Token configured, header matches → accepted (200 with a stub envelope).

Why this matters before #19 lands: an unauthenticated `/v1/analyze` with
the M2 LLM chain on the other side is a direct money-burn vector. We
gate now, before the chain is wired, so there is never a window where
the endpoint is reachable + LLM-backed + unauthenticated at the same time.
"""

from __future__ import annotations

import io

from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.main import app

client = TestClient(app)

# Tiny non-empty payload — `/v1/analyze` rejects empty uploads with 400, so
# we use 14 bytes to cleanly separate auth failures (401) from upload-shape
# failures (400/413).
_FILES = {"file": ("greeting.txt", io.BytesIO(b"hello, verdict"), "text/plain")}


def _reset_warning_flag() -> None:
    # Ensure the one-shot startup warning flag doesn't leak between tests.
    auth_module._no_token_warned = False


def _fresh_files() -> dict:
    # TestClient consumes the BytesIO body each call; rebuild for every test.
    return {"file": ("greeting.txt", io.BytesIO(b"hello, verdict"), "text/plain")}


def test_analyze_no_token_configured_accepts_all(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    r = client.post("/v1/analyze", files=_fresh_files())
    assert r.status_code != 401, r.text


def test_analyze_empty_token_configured_accepts_all(monkeypatch):
    # Defensive: empty-string should behave like None, not "strict with no
    # acceptable token". A half-configured deployment must not soft-brick
    # the endpoint into permanent 401s.
    monkeypatch.setattr(settings, "alerts_ingest_token", "")
    _reset_warning_flag()

    r = client.post("/v1/analyze", files=_fresh_files())
    assert r.status_code != 401, r.text


def test_analyze_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.post("/v1/analyze", files=_fresh_files())
    assert r.status_code == 401
    # M2-UI: /v1/analyze migrated from `verify_alerts_token` (single-secret)
    # to `verify_user_or_token` (dual: service token OR Clerk JWT). The
    # missing-header path now emits the dual-auth "authentication required"
    # detail with a Bearer challenge, not the service-token-specific
    # "missing X-Verdict-Token". The token-still-required behaviour is
    # otherwise preserved (test_alerts_auth.py keeps the single-gate
    # contract for the Wazuh ingest path).
    assert r.json()["detail"] == "authentication required"
    assert r.headers.get("WWW-Authenticate", "").lower().startswith("bearer")


def test_analyze_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.post(
        "/v1/analyze",
        files=_fresh_files(),
        headers={"X-Verdict-Token": "wrong-value"},
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid X-Verdict-Token"


def test_analyze_auth_short_circuits_before_streaming_read(monkeypatch):
    """Boundary: when auth fails, the path handler must not run — meaning
    the streaming SHA-256 loop never executes. An oversized payload from
    an unauthenticated caller (token configured, header missing) must
    return 401, NOT 413, even though the body bytes exceed MAX_UPLOAD_BYTES.

    This proves the route-level `Depends(verify_user_or_token)`
    short-circuits BEFORE the path function (and therefore before any
    LLM-calling extraction work that #18-19 will add). An ungated 401
    here = an ungated LLM call once the chain lands = a money-burn
    vector. (Pre-M2-UI this dep was `verify_alerts_token`; the dual-auth
    swap preserves the short-circuit property.)
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    # 26 MiB > MAX_UPLOAD_BYTES (25 MiB) — would 413 if the handler ran.
    payload = b"x" * (26 * 1024 * 1024)
    r = client.post(
        "/v1/analyze",
        files={"file": ("big.bin", io.BytesIO(payload), "application/octet-stream")},
    )
    assert r.status_code == 401, (
        f"Expected 401 (auth-first), got {r.status_code} — handler ran "
        f"despite missing token. Detail: {r.text[:200]}"
    )


def test_analyze_token_configured_correct_header_accepts(monkeypatch):
    token = "s3cret-token-value"
    monkeypatch.setattr(settings, "alerts_ingest_token", token)
    _reset_warning_flag()

    r = client.post(
        "/v1/analyze",
        files=_fresh_files(),
        headers={"X-Verdict-Token": token},
    )
    # Auth passes AND the live pipeline returns a fully-shaped AnalysisResult
    # for a non-empty upload — so we can assert 200 here, not just "not 401".
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["sha256"] == __import__("hashlib").sha256(b"hello, verdict").hexdigest()
    assert body["size_bytes"] == len(b"hello, verdict")
    assert "file_type" in body
    assert body["cached"] in (True, False)
