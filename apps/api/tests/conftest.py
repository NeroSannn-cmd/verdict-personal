"""Pytest fixtures shared across all test modules.

Why this file exists
====================

`verdict_api.db.pool._pool` is a module-level singleton. The audit found that
`test_dashboard_summary.py` failed with psycopg pool-exhaustion errors when
run *after* `test_alerts_auth.py` (3 reproducible failures, captured in
`docs/security/2026-05-15-pentest-audit.md`). Root cause: the success-path
ingest test in `test_alerts_auth.py::test_ingest_token_configured_correct_header_accepts`
caused production code to construct a real `ConnectionPool`, and that
singleton leaked into every subsequent test module — handing out closed or
exhausted connections to downstream tests that *thought* they were running
against a clean state because their fixtures monkeypatched `settings.database_url`
(which has no effect on an already-constructed pool — the constructor runs
exactly once per process).

Two singletons leak this way:

- `verdict_api.db.pool._pool` (psycopg ConnectionPool)
- `verdict_api.correlation.pipeline._anthropic_client` (AsyncAnthropic)

Both get nulled out at MODULE boundaries below — see the fixture docstring
for why module-scope and not function-scope. Within a module the singletons
behave as production does (lazy, reusable). Between modules they get reset
so a test module that thinks it starts clean actually does.
"""

from __future__ import annotations

import contextlib

import pytest


@pytest.fixture(autouse=True)
def _force_inprocess_ratelimit(monkeypatch):
    """Pin the /v1/analyze + /v1/alerts/ingest rate limiter to its in-process
    fallback for the whole suite.

    Since the F1 fix (2026-06-04) the limiter is Neon-backed and the per-IP
    sliding-minute counter PERSISTS in ``rate_limit_buckets`` across requests.
    Under ``TestClient`` every request shares the peer host ``testclient``, so
    the shared bucket ``analyze:testclient`` accumulates across otherwise
    unrelated tests and trips a 429 after 30 calls within the 60s window — a
    cross-test coupling that has nothing to do with what each test asserts
    (and that depends on whether the dev shell has DATABASE_URL set). Forcing
    ``verdict_api.ratelimit.get_pool`` → None here routes the limiter through
    the in-process :class:`SlidingWindowLimiter`, which each route test already
    resets per-test via ``reset_analyze_limiter()``. This is the EXACT
    pre-F1 behaviour for the route tests.

    DB-path limiter behaviour (the shared counter + the service daily ceiling)
    is covered directly in ``test_ratelimit.py`` with a fake pool, whose
    per-test monkeypatch re-overrides ``get_pool`` after this fixture runs.
    Only the rate-limit module's ``get_pool`` reference is touched — the cache
    / quota / correlation layers keep their own real-DB ``get_pool``, so tests
    that need Neon still get it. Test-only; production is unaffected.
    """
    import verdict_api.ratelimit as _rl

    async def _no_pool():
        return None

    monkeypatch.setattr(_rl, "get_pool", _no_pool)
    # Fresh in-process limiter per test so no file can leak a near-cap
    # "analyze:testclient" bucket into the next test within the 60s window.
    # (Previously each route-test file had to remember to reset; centralising
    # it here removes that footgun.)
    _rl.reset_analyze_limiter()
    _rl._reset_daily_gc_counter()
    yield
    _rl.reset_analyze_limiter()
    _rl._reset_daily_gc_counter()


@pytest.fixture(autouse=True, scope="module")
def _reset_module_singletons():
    """Reset process-global state at MODULE boundaries, not per-test.

    Scope rationale
    ---------------
    The audit failure was cross-MODULE leak: `test_alerts_auth.py` constructed
    a real ConnectionPool, then `test_dashboard_summary.py` inherited the
    exhausted/closed singleton from it. WITHIN a module, tests are written
    to share the pool happily (their fixtures monkeypatch settings and
    expect the pool to either not exist yet or be reusable).

    A function-scoped reset would null the pool BEFORE every test in
    `test_alerts_auth.py`, forcing a real Neon TLS handshake per test when
    a developer has DATABASE_URL pointing at prod — ~5–10s × N tests is a
    suite-killer. Module scope means: reuse within a module (fast), reset
    between modules (correct).

    Before+after pattern: defensive on entry in case a previous module
    failed mid-teardown, then clean exit so the next module starts fresh.
    """
    _null_out_singletons()
    yield
    _null_out_singletons()


def _null_out_singletons() -> None:
    # Pool — close cleanly if open, then drop the reference.
    try:
        from verdict_api.db import pool as _pool_mod

        existing = getattr(_pool_mod, "_pool", None)
        if existing is not None:
            # Pool may already be in a bad state (e.g. closed by a previous
            # teardown). Suppressing here is the whole point of the reset —
            # we just want the reference dropped so the next test gets a
            # fresh construction.
            with contextlib.suppress(Exception):
                existing.close()
        _pool_mod._pool = None
    except ImportError:
        pass

    # AsyncAnthropic client — just drop the reference; SDK has no close().
    try:
        from verdict_api.correlation import pipeline as _pipeline_mod

        _pipeline_mod._anthropic_client = None
    except ImportError:
        pass

    # Same shape for the alerts-route and analyze-chain singletons.
    try:
        from verdict_api.routes import alerts as _alerts_mod

        _alerts_mod._anthropic_client = None
    except ImportError:
        pass

    try:
        from verdict_api.llm import analyze_chain as _chain_mod

        _chain_mod._anthropic_client = None
    except ImportError:
        pass
