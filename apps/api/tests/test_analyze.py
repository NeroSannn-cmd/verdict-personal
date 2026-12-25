"""Smoke tests for the live /v1/analyze pipeline.

Auth coverage lives in test_analyze_auth.py. Per-extractor coverage lives
in the dedicated test_pe / test_office / test_pdf / test_strings /
test_yara_scan / test_ioc_extract / test_detect files. This file pins the
ROUTE contract:

  - Happy path returns a fully-shaped AnalysisResult.
  - Empty upload → 400.
  - Oversized upload → 413.
  - Malformed content_type is sanitised to None, not echoed back.
  - cached flag is False on the first request for a given sha.

We don't touch the cache layer's DB behaviour here — that's tested in
test_cache.py. We also don't pin specific extractor outputs (those are in
each analyser's own test file). Goal here is "the route stitches them
together correctly and never 500s on a legitimate upload".
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import os

from fastapi.testclient import TestClient

from verdict_api.config import settings
from verdict_api.db.cache import _delete_for_test
from verdict_api.main import app
from verdict_api.ratelimit import reset_analyze_limiter

client = TestClient(app)


def _reset_state(monkeypatch) -> None:
    """Clear cross-test state: auth-off + fresh rate limiter."""
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    reset_analyze_limiter()


def _evict_cache_row(sha256: str) -> None:
    """Best-effort DELETE of one analyses row by sha. Used to neutralise
    cross-run state when the test is exercised against a shared dev DSN
    (the `cached=False on first request` assertion otherwise flakes any
    time the deterministic-payload row from a prior run is still around).

    Silently no-ops if DATABASE_URL is unset (CI without a DB) or if the
    row doesn't exist (typical first-run case). Pure idempotence.
    """
    # DB unreachable / column doesn't exist yet / etc. The test still
    # runs against an in-memory cache miss; if a stale row IS there
    # and we can't delete it, the assertion will fail and surface the
    # real issue.
    with contextlib.suppress(Exception):
        asyncio.run(_delete_for_test(sha256))


def test_analyze_returns_full_envelope_shape(monkeypatch):
    _reset_state(monkeypatch)
    payload = b"hello, verdict - a tiny plaintext sample for the smoke test."
    expected = hashlib.sha256(payload).hexdigest()
    # Neutralise any stale cache row from a previous run on the same DSN.
    # The test asserts `cached is False` on the first request — that
    # assertion is structurally incompatible with a shared dev DB unless
    # we wipe the row first. F15.
    _evict_cache_row(expected)

    r = client.post(
        "/v1/analyze",
        files={"file": ("greeting.txt", io.BytesIO(payload), "text/plain")},
    )
    assert r.status_code == 200, r.text
    body = r.json()

    # Identity block
    assert body["sha256"] == expected
    assert body["size_bytes"] == len(payload)
    assert body["filename"] == "greeting.txt"
    assert body["content_type"] == "text/plain"
    assert "received_at" in body

    # File-type detector ran
    assert "file_type" in body
    assert body["file_type"]["detected"] in ("text", "unknown")

    # Sub-blocks default-empty (no PE/OLE/PDF in this payload)
    assert body["pe"] is None
    assert body["ole"] is None
    assert body["pdf"] is None

    # Cross-cutting blocks always present, shaped as lists / IocBundle dict
    assert isinstance(body["strings"], list)
    assert isinstance(body["yara_hits"], list)
    assert isinstance(body["cti_hits"], list)
    assert isinstance(body["iocs"], dict)
    for key in ("ipv4", "ipv6", "urls", "hashes", "domains", "emails"):
        assert key in body["iocs"]
        assert isinstance(body["iocs"][key], list)

    # Operational
    assert isinstance(body["latency_ms"], int)
    assert body["latency_ms"] >= 0
    assert body["cached"] is False  # first request for this sha
    assert isinstance(body["errors"], list)

    # #19 verdict block: ``None`` when no ANTHROPIC_API_KEY is set in the
    # test env (the common CI case), or a populated LlmVerdict shape when
    # a real-or-faked client is wired up. The route never raises and never
    # blocks on the LLM chain — both shapes are contract-compliant.
    assert body["verdict"] is None or isinstance(body["verdict"], dict)


def test_analyze_rejects_empty_upload(monkeypatch):
    _reset_state(monkeypatch)
    r = client.post(
        "/v1/analyze",
        files={"file": ("empty.bin", io.BytesIO(b""), "application/octet-stream")},
    )
    assert r.status_code == 400


def test_analyze_rejects_oversized_upload(monkeypatch):
    _reset_state(monkeypatch)
    payload = b"x" * (26 * 1024 * 1024)
    r = client.post(
        "/v1/analyze",
        files={"file": ("big.bin", io.BytesIO(payload), "application/octet-stream")},
    )
    assert r.status_code == 413


def test_analyze_sanitises_malformed_content_type(monkeypatch):
    """L1 audit finding: a tampered multipart content-type must NOT be
    echoed back unsanitised. Schema validator rejects malformed shapes;
    the route drops them to None instead of bubbling a 400 — a tampered
    MIME header on an otherwise legitimate upload shouldn't refuse service.
    """
    _reset_state(monkeypatch)
    payload = b"some bytes"

    r = client.post(
        "/v1/analyze",
        files={
            "file": (
                "x.bin",
                io.BytesIO(payload),
                "<script>alert(1)</script>",
            )
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    # The tampered MIME must not appear in the response body anywhere.
    assert body["content_type"] is None
    # And the rest of the envelope still landed correctly.
    assert body["sha256"] == hashlib.sha256(payload).hexdigest()


def test_analyze_handles_missing_filename(monkeypatch):
    """Some multipart clients omit the filename; the route must still 200."""
    _reset_state(monkeypatch)
    r = client.post(
        "/v1/analyze",
        files={"file": ("", io.BytesIO(b"bytes-without-name"), "application/octet-stream")},
    )
    # FastAPI/starlette may or may not call this filename None vs. "".
    # Either way, we must not 500.
    assert r.status_code in (200, 422)


def test_analyze_sanitises_filename_in_response(monkeypatch):
    """FIX #4 (route integration): an HTML-meta filename is defanged before it
    lands in the response body (and the analyses row / dashboard downstream).
    Angle brackets are stripped; the rest of the name survives."""
    _reset_state(monkeypatch)
    payload = b"filename-sanitise-probe-" + os.urandom(8)
    _evict_cache_row(hashlib.sha256(payload).hexdigest())
    r = client.post(
        "/v1/analyze",
        files={"file": ("<script>alert(1)</script>.txt", io.BytesIO(payload), "text/plain")},
    )
    assert r.status_code == 200, r.text
    name = r.json()["filename"]
    assert "<" not in name and ">" not in name
    assert name == "scriptalert(1)/script.txt"


def test_analyze_service_daily_cap_returns_429(monkeypatch):
    """FIX #2 (route integration): when the per-IP daily service ceiling is
    exceeded on a cache MISS, the route returns 429 with the documented
    detail shape + a 1-hour Retry-After. Auth is off in tests → principal is
    None → the service-path branch runs."""
    _reset_state(monkeypatch)
    monkeypatch.setattr(settings, "analyze_service_daily_ip_cap", 500)

    async def _capped(_ip: str):
        return (False, 777)

    monkeypatch.setattr("verdict_api.routes.analyze.bump_service_daily_ip", _capped)

    payload = b"service-cap-probe-" + os.urandom(8)
    _evict_cache_row(hashlib.sha256(payload).hexdigest())
    r = client.post(
        "/v1/analyze",
        files={"file": ("x.bin", io.BytesIO(payload), "application/octet-stream")},
    )
    assert r.status_code == 429, r.text
    detail = r.json()["detail"]
    assert detail["error"] == "service_daily_cap_exceeded"
    assert detail["cap"] == 500
    assert detail["used"] == 777
    assert r.headers.get("Retry-After") == "3600"


def test_analyze_service_path_admits_under_cap(monkeypatch):
    """FIX #2 (route integration): when the ceiling admits (the fail-open /
    under-cap case), the route proceeds to a normal 200 envelope."""
    _reset_state(monkeypatch)

    async def _admit(_ip: str):
        return (True, 1)

    monkeypatch.setattr("verdict_api.routes.analyze.bump_service_daily_ip", _admit)

    payload = b"service-admit-probe-" + os.urandom(8)
    _evict_cache_row(hashlib.sha256(payload).hexdigest())
    r = client.post(
        "/v1/analyze",
        files={"file": ("ok.txt", io.BytesIO(payload), "text/plain")},
    )
    assert r.status_code == 200, r.text
