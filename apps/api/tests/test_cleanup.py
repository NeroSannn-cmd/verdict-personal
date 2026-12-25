"""Tests for the in-process retention-cleanup loop (db/cleanup.py).

The loop's job is to run the migrations' ``cleanup_*()`` functions on an
interval from the always-on API (pg_cron is unavailable on Neon's managed
``postgres`` DB). The invariants that matter without a live DB:

  1. fail-open with no DB — in dev/test ``get_pool()`` returns None, so a
     sweep must be a clean no-op, never an error;
  2. fail-open on error — if the pool/query raises, the sweep swallows it
     (a retention sweep must never crash the app or a request path);
  3. the loop is cancellable — shutdown cancels the task cleanly.
"""

from __future__ import annotations

import asyncio
import logging

import pytest

from verdict_api.db import cleanup


@pytest.mark.asyncio
async def test_run_cleanup_once_no_db_is_noop() -> None:
    # No DATABASE_URL in the test env => get_pool() returns None => no-op.
    # Must complete without raising.
    await cleanup.run_cleanup_once()


@pytest.mark.asyncio
async def test_run_cleanup_once_swallows_pool_error(monkeypatch) -> None:
    async def _boom_pool():
        raise RuntimeError("neon is down")

    monkeypatch.setattr(cleanup, "get_pool", _boom_pool)
    # Fail-open: a pool error must be swallowed, not propagated.
    await cleanup.run_cleanup_once()


@pytest.mark.asyncio
async def test_run_cleanup_once_swallows_sweep_error(monkeypatch) -> None:
    class _FakePool:
        pass

    async def _ok_pool():
        return _FakePool()

    async def _boom_run_db(*_a, **_k):
        raise RuntimeError("advisory lock blew up")

    monkeypatch.setattr(cleanup, "get_pool", _ok_pool)
    monkeypatch.setattr(cleanup, "run_db", _boom_run_db)
    await cleanup.run_cleanup_once()


@pytest.mark.asyncio
async def test_run_cleanup_once_logs_deletions(monkeypatch, caplog) -> None:
    async def _ok_pool():
        return object()

    async def _fake_run_db(_fn, _pool):
        return {
            "cleanup_rate_limit_buckets": 3,
            "cleanup_error_events": 0,
            "cleanup_processed_stripe_events": 0,
            "cleanup_analyze_daily_counters": 0,
        }

    monkeypatch.setattr(cleanup, "get_pool", _ok_pool)
    monkeypatch.setattr(cleanup, "run_db", _fake_run_db)
    # main.py (imported by other tests in a full-suite run) sets the parent
    # "verdict" logger's propagate=False, which stops child records reaching
    # caplog's root handler. Re-enable it for the duration of this test so the
    # assertion holds whether or not main has been imported.
    monkeypatch.setattr(logging.getLogger("verdict"), "propagate", True)
    with caplog.at_level("INFO", logger="verdict.db.cleanup"):
        await cleanup.run_cleanup_once()
    # Only non-zero deletions are surfaced.
    assert any("cleanup_rate_limit_buckets" in r.message for r in caplog.records)
    assert any("3" in r.message for r in caplog.records)


@pytest.mark.asyncio
async def test_run_cleanup_once_skips_when_lock_held(monkeypatch) -> None:
    async def _ok_pool():
        return object()

    async def _none_run_db(_fn, _pool):
        return None  # another machine holds the advisory lock

    monkeypatch.setattr(cleanup, "get_pool", _ok_pool)
    monkeypatch.setattr(cleanup, "run_db", _none_run_db)
    # Must complete cleanly (the skip path), no raise.
    await cleanup.run_cleanup_once()


@pytest.mark.asyncio
async def test_cleanup_loop_is_cancellable(monkeypatch) -> None:
    calls = 0

    async def _count():
        nonlocal calls
        calls += 1

    monkeypatch.setattr(cleanup, "run_cleanup_once", _count)
    monkeypatch.setattr(cleanup, "CLEANUP_INTERVAL_SECONDS", 0.01)

    task = asyncio.create_task(cleanup.cleanup_loop())
    await asyncio.sleep(0.05)  # let it tick a few times
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert calls >= 1
