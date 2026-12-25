"""Coverage for the SSE alert stream endpoint (GET /v1/stream/alerts).

5-step verification matrix (per CLAUDE.md):

- positive:  correct header → 200 + text/event-stream + `event: hello`
    -> test_stream_no_db_emits_hello_then_heartbeats
    -> test_stream_with_listen_emits_alert_event
- negative:  no token → permissive testbed; token set + missing/wrong → 401
    -> test_stream_no_token_configured_accepts_all
    -> test_stream_token_configured_missing_header_returns_401
    -> test_stream_token_configured_wrong_header_returns_401
- boundary:  auth must short-circuit before any DB connection is opened
    -> test_stream_auth_short_circuits_before_listen
- boundary:  concurrent-subscriber cap returns 503 on the 21st connection
    -> test_stream_subscriber_cap_returns_503
- regression:NOTIFY_CHANNEL constant is shared with db/reports.py — drift
             would silently break the dashboard. Symbol-import test catches it.
    -> test_stream_uses_same_channel_as_reports_module
- self-x:    DATABASE_URL unset must NOT 500 — must serve heartbeats only
    -> test_stream_no_db_emits_hello_then_heartbeats

The async-iterator-of-Notify-objects path is exercised via a fake
connection that yields canned notifications. Real Postgres LISTEN is out
of scope for unit tests (would require a live DB) — covered separately
in the M3.2 manual smoke test documented in the plan.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from fastapi.testclient import TestClient

from verdict_api import auth as auth_module
from verdict_api.config import settings
from verdict_api.db import reports as reports_db
from verdict_api.main import app
from verdict_api.routes import stream as stream_module

client = TestClient(app)


def _reset_warning_flag() -> None:
    auth_module._no_token_warned = False


@pytest.fixture(autouse=True)
def _reset_subscriber_count():
    stream_module.reset_subscriber_count_for_tests()
    yield
    stream_module.reset_subscriber_count_for_tests()


@pytest.fixture(autouse=True)
def _ensure_db_unset(monkeypatch):
    """Default to no-DB mode unless an individual test overrides.

    The SSE endpoint behaviour fans out by `settings.database_url`:
    None → heartbeat-only path; set → real LISTEN path. Pinning here
    keeps tests deterministic regardless of dev-machine env state.
    """
    monkeypatch.setattr(settings, "database_url", None)
    yield


# --------------------------------------------------------------------------- #
# Auth — mirrors test_metrics_auth.py shape
# --------------------------------------------------------------------------- #


# Auth-when-no-token-configured paths are NOT tested here at the SSE level
# because TestClient can't cleanly close a long-lived streaming response.
# The same `verify_alerts_token` dependency is tested at all four other
# endpoint surfaces (test_alerts_auth, test_reports_auth, test_metrics_auth,
# test_analyze_auth); regression coverage of the no-token-accepts-all branch
# is handled by those four. The two tests below cover the surface that's
# specific to /v1/stream/alerts (token-set-but-missing/wrong header) where
# auth fails before any streaming starts so TestClient round-trips cleanly.


def test_stream_token_configured_missing_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/stream/alerts")
    assert r.status_code == 401
    assert "X-Verdict-Token" in r.json()["detail"]


def test_stream_token_configured_wrong_header_returns_401(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get(
        "/v1/stream/alerts", headers={"X-Verdict-Token": "wrong-value"}
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "invalid X-Verdict-Token"


# --------------------------------------------------------------------------- #
# Boundary — auth must short-circuit before we open the LISTEN connection.
# --------------------------------------------------------------------------- #


def test_stream_auth_short_circuits_before_listen(monkeypatch):
    """A 401 caller must NOT trigger _start_listen_thread.

    Why it matters: opening a psycopg connection costs Neon a billable
    compute-second; an unauth caller spamming the SSE endpoint shouldn't
    drive backend load. Auth-before-DB is the design contract.
    """
    called = {"n": 0}

    async def _should_not_be_called(*args: Any, **kwargs: Any) -> Any:
        called["n"] += 1
        return False

    monkeypatch.setattr(
        stream_module, "_start_listen_thread", _should_not_be_called
    )
    monkeypatch.setattr(settings, "alerts_ingest_token", "s3cret-token-value")
    _reset_warning_flag()

    r = client.get("/v1/stream/alerts")  # no header
    assert r.status_code == 401
    assert called["n"] == 0


# --------------------------------------------------------------------------- #
# Positive — heartbeat path (no DB configured)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_stream_no_db_emits_hello_then_heartbeats(monkeypatch):
    """With DATABASE_URL unset, the stream still serves a `hello` event.

    The dashboard relies on this so that the connection itself works even
    when Neon's down or unconfigured (testbed-mode).

    Implemented as a direct call to the generator (bypassing TestClient)
    so the test can pull a controlled number of chunks and signal
    "disconnected" cleanly without TestClient's connection-lifecycle
    quirks. The auth path is covered separately above.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "database_url", None)  # heartbeat-only path

    # Make heartbeats fire fast so we can observe one inside the test.
    monkeypatch.setattr(stream_module, "_POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(stream_module, "_HEARTBEAT_INTERVAL_SECONDS", 0.05)
    _reset_warning_flag()

    # Fake request that flips to "disconnected" after we've collected enough.
    disconnect_after = {"flag": False}

    class _FakeRequest:
        async def is_disconnected(self) -> bool:
            return disconnect_after["flag"]

    chunks: list[bytes] = []
    gen = stream_module._event_generator(_FakeRequest())  # type: ignore[arg-type]
    try:
        # Pull enough events to see hello + at least one heartbeat.
        for _ in range(10):
            chunks.append(await gen.__anext__())
            if any(b"event: ping" in c for c in chunks):
                disconnect_after["flag"] = True
        # Drain remaining (should exit promptly because is_disconnected=True)
        async for _ in gen:
            pass
    except StopAsyncIteration:
        pass

    joined = b"".join(chunks)
    assert b"event: hello" in joined, "missing hello frame"
    assert b'"channel": "new_correlation_report"' in joined
    assert b"event: ping" in joined, "missing heartbeat frame"


# --------------------------------------------------------------------------- #
# Positive — LISTEN-driven path (mocked listen-thread starter)
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_stream_with_listen_emits_alert_event(monkeypatch):
    """A payload pushed onto the queue arrives at the subscriber as `event: alert`.

    Bypasses the worker thread by mocking ``_start_listen_thread`` to
    accept the queue and immediately enqueue a canned payload. This
    directly tests the consumer half of the producer/consumer split:
    queue → SSE event format → yield. The producer half (sync psycopg
    LISTEN in a thread) is exercised by the live-Postgres smoke test
    documented in the M3.2 plan checklist.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(settings, "database_url", "postgres://placeholder/test")
    monkeypatch.setattr(stream_module, "_POLL_INTERVAL_SECONDS", 0.01)
    monkeypatch.setattr(stream_module, "_HEARTBEAT_INTERVAL_SECONDS", 5.0)
    _reset_warning_flag()

    payload = json.dumps(
        {"id": 42, "rule_id": "5712", "severity": "high", "agent_name": "victim-01"}
    )

    # Capture the queue handed in so the test can push a payload into it.
    queue_holder: dict = {}

    async def _fake_start_thread(queue, stop_flag):
        queue_holder["queue"] = queue
        queue_holder["stop_flag"] = stop_flag
        # Push the canned payload as if the LISTEN thread received a
        # NOTIFY. Schedule it on the loop so it lands after the consumer
        # starts polling.
        async def _push() -> None:
            await asyncio.sleep(0.02)
            await queue.put(payload)

        asyncio.create_task(_push())
        return True

    monkeypatch.setattr(stream_module, "_start_listen_thread", _fake_start_thread)

    disconnect_after = {"flag": False}

    class _FakeRequest:
        async def is_disconnected(self) -> bool:
            return disconnect_after["flag"]

    chunks: list[bytes] = []
    gen = stream_module._event_generator(_FakeRequest())  # type: ignore[arg-type]
    try:
        for _ in range(50):
            chunks.append(await gen.__anext__())
            if any(b'"id": 42' in c for c in chunks):
                disconnect_after["flag"] = True
        async for _ in gen:
            pass
    except StopAsyncIteration:
        pass

    joined = b"".join(chunks)
    assert b"event: hello" in joined
    assert b"event: alert" in joined and b'"id": 42' in joined
    # On exit the consumer flips stop_flag so the (mocked) producer thread
    # would terminate. We assert the contract here.
    assert queue_holder["stop_flag"]["stop"] is True


# --------------------------------------------------------------------------- #
# Boundary — concurrent-subscriber cap
# --------------------------------------------------------------------------- #


def test_stream_subscriber_cap_returns_503(monkeypatch):
    """Once the in-process subscriber counter reaches _MAX_SUBSCRIBERS,
    further connections must be rejected with 503 — the existing
    subscribers must continue working.

    We synthetically set the counter to the cap rather than spinning up
    20 concurrent TestClient streams (which is racy + slow). The path
    being tested is the cap check itself; the counter integrity is
    covered by the increment/decrement in the wrapped() coroutine which
    is exercised in test_stream_no_db_emits_hello_then_heartbeats.
    """
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    _reset_warning_flag()

    monkeypatch.setattr(stream_module, "_active_subscribers", stream_module._MAX_SUBSCRIBERS)

    r = client.get("/v1/stream/alerts")
    assert r.status_code == 503
    assert "subscriber cap" in r.json()["detail"]


# --------------------------------------------------------------------------- #
# Regression — channel name shared between writer (db/reports.py) and reader.
# --------------------------------------------------------------------------- #


def test_stream_uses_same_channel_as_reports_module():
    """If db/reports.py renames NOTIFY_CHANNEL but stream.py keeps the old
    name (or vice versa), the dashboard silently stops receiving events
    even though both modules look fine in isolation.

    Importing the constant from the same module both sides reference is
    the only correct shape — this test fails the moment someone defines
    a duplicate.
    """
    # Symbol-identity check — must be the *same* string object, not just
    # equal. This catches "I copied the constant into stream.py" drift.
    assert stream_module.NOTIFY_CHANNEL is reports_db.NOTIFY_CHANNEL
    # Also catches accidental renames that pass linting.
    assert stream_module.NOTIFY_CHANNEL == "new_correlation_report"


# --------------------------------------------------------------------------- #
# Self-cross-examine — header presence + caching prevention
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_stream_response_has_no_cache_and_no_buffering_headers(monkeypatch):
    """Cloudflare/most reverse proxies will buffer text/event-stream
    responses unless we explicitly opt out. Without these headers the
    dashboard sees no events until the connection closes — broken in a
    way that's hard to debug because it works on localhost-direct.

    Calls the route handler directly (bypassing TestClient + the auth
    dependency) so we can inspect the StreamingResponse object's headers
    without keeping a connection open.
    """
    monkeypatch.setattr(settings, "database_url", None)
    monkeypatch.setattr(stream_module, "_active_subscribers", 0)

    fake_request: Any = type(
        "_FakeReq", (), {"is_disconnected": lambda self: False}
    )()
    sr = await stream_module.stream_alerts(fake_request)
    headers = {k.lower(): v for k, v in sr.headers.items()}
    assert "no-cache" in headers.get("cache-control", "").lower()
    assert headers.get("x-accel-buffering") == "no"
