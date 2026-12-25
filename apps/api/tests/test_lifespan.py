"""Coverage for the FastAPI lifespan handler in main.py.

The lifespan exists to warm the DB pool on app boot so the first
/v1/analyze (or any DB-touching route) doesn't pay psycopg pool
construction + Neon wake-up latency in serial on the user request path.

Contract (F19, closed 2026-05-22):
1. Successful probe (``SELECT 1`` returns 1) → INFO line with
   ``warm-up complete (SELECT 1 ok)`` and the app yields.
2. ``DATABASE_URL`` unset → ``probe_pool`` returns ``(True, None)`` but
   no DSN configured → INFO line with ``skipping pool warm-up``.
3. Probe failure (Neon down, bad credentials, network blip, etc.) →
   ``probe_pool`` returns ``(False, error_class_name)`` → WARNING line
   with ``warm-up FAILED`` + the class name, app STILL boots, request
   path is unaffected (caches and DB routes already handle pool=None).
4. The WARNING message must be specific enough that a future on-call
   reading ``fly logs`` doesn't chase a downstream ``PoolTimeout`` as
   the root cause — pre-F19, the misleadingly-green
   ``warm-up complete`` line ate 30+ minutes of debug time on the
   2026-05-20 outage. The new line names the failing class AND tells
   the operator what NOT to chase.

Tests use ``LifespanManager``-equivalent semantics via Starlette's
``TestClient`` context manager (``with TestClient(app) as client:``) —
that's the only invocation pattern that actually triggers lifespan.
The bare ``TestClient(app)`` used elsewhere does NOT trigger lifespan,
which is why the rest of the suite doesn't accidentally hit Neon on
every test import.

Capture strategy: ``main._verdict_logger`` has ``propagate=False`` and a
StreamHandler bound to the import-time ``sys.stderr`` — that defeats
both ``caplog`` (no propagation to root) and ``capfd`` (default pytest
capture drains the stream first). We attach a local list-based handler
directly to the verdict logger for each test instead.
"""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient

from verdict_api import main as main_module
from verdict_api.config import settings


class _ListHandler(logging.Handler):
    """Captures every record emitted on the verdict logger into a list."""

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    @property
    def messages(self) -> list[str]:
        # Use getMessage() so %-formatted args land in the captured text.
        return [r.getMessage() for r in self.records]

    @property
    def warnings(self) -> list[logging.LogRecord]:
        return [r for r in self.records if r.levelno >= logging.WARNING]


@pytest.fixture
def verdict_log() -> _ListHandler:
    """Attach a list handler to the verdict logger for the duration of the test."""
    handler = _ListHandler()
    main_module._verdict_logger.addHandler(handler)
    try:
        yield handler
    finally:
        main_module._verdict_logger.removeHandler(handler)


def test_lifespan_logs_probe_success_with_select_1(monkeypatch, verdict_log):
    """Successful probe path: probe_pool returns (True, None) AND a DSN is
    configured → INFO line names SELECT 1 specifically so future log-readers
    know the warm-up actually executed a query, not just opened a pool object."""

    async def fake_probe():
        return True, None

    monkeypatch.setattr(main_module, "probe_pool", fake_probe)
    monkeypatch.setattr(settings, "database_url", "postgresql://test/test")

    with TestClient(main_module.app):
        pass

    msgs = verdict_log.messages
    assert any("warm-up complete" in m and "SELECT 1 ok" in m for m in msgs), (
        f"missing SELECT-1-naming warm-up log; captured: {msgs!r}"
    )


def test_lifespan_skips_when_database_url_unset(monkeypatch, verdict_log):
    """No DSN configured → probe returns (True, None) but settings.database_url
    is empty → we log skip, not warm-up-complete. Dev/CI without a DB stays
    quiet, no false-positive 'SELECT 1 ok' message."""

    async def fake_probe():
        return True, None

    monkeypatch.setattr(main_module, "probe_pool", fake_probe)
    monkeypatch.setattr(settings, "database_url", "")

    with TestClient(main_module.app):
        pass

    msgs = verdict_log.messages
    assert any("skipping pool warm-up" in m for m in msgs), (
        f"missing skip log; captured: {msgs!r}"
    )
    # And specifically NOT the success line — that would be the F19 bug class.
    assert not any("SELECT 1 ok" in m for m in msgs), (
        f"unexpected success log when DSN unset: {msgs!r}"
    )


def test_lifespan_warns_loud_on_probe_failure_with_error_class(monkeypatch, verdict_log):
    """Probe failure surfaces the error class name in a WARNING level log,
    with a hint that downstream PoolTimeout should NOT be chased as root
    cause. This is the entire point of F19 — the previous warm-up logged
    'complete' even with a bad DSN, masking the 2026-05-20 outage."""

    async def fake_probe():
        return False, "OperationalError"

    monkeypatch.setattr(main_module, "probe_pool", fake_probe)

    # App still boots — fail-loud, not fail-fatal.
    with TestClient(main_module.app) as client:
        r = client.get("/health")
        assert r.status_code == 200

    warnings = verdict_log.warnings
    assert warnings, f"expected WARNING-level log on probe failure; got: {verdict_log.messages!r}"
    text = " ".join(r.getMessage() for r in warnings)
    assert "FAILED" in text, f"expected FAILED keyword in warning: {text!r}"
    assert "OperationalError" in text, f"missing error class name in warning: {text!r}"
    # The hint that exists so a future on-call doesn't repeat 2026-05-20.
    assert "PoolTimeout" in text or "root cause" in text, (
        f"warning must hint at don't-chase-downstream-PoolTimeout: {text!r}"
    )


def test_lifespan_does_not_break_health_route(monkeypatch):
    """End-to-end smoke: a healthy probe path leaves /health serving 200."""

    async def fake_probe():
        return True, None

    monkeypatch.setattr(main_module, "probe_pool", fake_probe)

    with TestClient(main_module.app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"


def test_lifespan_health_route_survives_probe_failure(monkeypatch):
    """Boundary: even when the probe genuinely failed, /health must still
    serve — operators need a way to confirm the process is alive even when
    Neon is down. Pre-F19 behaviour was the same; this regression-pins it."""

    async def fake_probe():
        return False, "ConnectionRefusedError"

    monkeypatch.setattr(main_module, "probe_pool", fake_probe)

    with TestClient(main_module.app) as client:
        r = client.get("/health")
        assert r.status_code == 200
