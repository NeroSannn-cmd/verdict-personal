"""Direct coverage for ``verdict_api.db.pool.probe_pool``.

The lifespan handler delegates to ``probe_pool`` for the F19 fail-loud
warm-up — these tests pin the helper's contract independently so the
lifespan tests can stay focused on logging behaviour.

Contract:
1. ``get_pool() is None`` (DSN unset) → ``(True, None)``. Same shape as
   probe-success because the caller distinguishes "nothing to probe"
   from "probe failed" via the configured-DSN check, not the return.
2. ``SELECT 1`` returns ``[1]`` → ``(True, None)``.
3. ``SELECT 1`` raises any exception → ``(False, error_class_name)``.
   The error MESSAGE is never returned (psycopg embeds connection-string
   fragments in some error messages — class name is the safe surface).
4. ``SELECT 1`` returns an unexpected value (None, wrong shape) →
   ``(False, "RuntimeError")``. Defense against a Neon outage that
   returns half-formed cursor state.
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any

from verdict_api.db import pool as pool_module


class _FakeCursor:
    def __init__(self, *, raise_on_execute: BaseException | None = None,
                 fetch_result: Any = (1,)) -> None:
        self._raise = raise_on_execute
        self._fetch = fetch_result

    def execute(self, sql: str) -> None:
        if self._raise is not None:
            raise self._raise
        assert "SELECT 1" in sql.upper()

    def fetchone(self) -> Any:
        return self._fetch

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *exc) -> None:
        return None


class _FakeConn:
    def __init__(self, cursor: _FakeCursor) -> None:
        self._cursor = cursor

    def cursor(self) -> _FakeCursor:
        return self._cursor

    def __enter__(self) -> _FakeConn:
        return self

    def __exit__(self, *exc) -> None:
        return None


class _FakePool:
    def __init__(self, cursor: _FakeCursor) -> None:
        self._cursor = cursor

    @contextmanager
    def connection(self):
        yield _FakeConn(self._cursor)


async def test_probe_pool_returns_true_none_when_no_dsn(monkeypatch):
    """No DSN → probe should not pretend to probe. Caller distinguishes
    this from probe-success via the settings.database_url check."""

    async def fake_get_pool():
        return None

    monkeypatch.setattr(pool_module, "get_pool", fake_get_pool)
    ok, err = await pool_module.probe_pool()
    assert (ok, err) == (True, None)


async def test_probe_pool_returns_true_none_on_select_1_ok(monkeypatch):
    """Happy path: SELECT 1 returns 1 → probe passes."""
    cursor = _FakeCursor(fetch_result=(1,))
    fake_pool = _FakePool(cursor)

    async def fake_get_pool():
        return fake_pool

    monkeypatch.setattr(pool_module, "get_pool", fake_get_pool)
    ok, err = await pool_module.probe_pool()
    assert (ok, err) == (True, None)


async def test_probe_pool_returns_class_name_on_psycopg_failure(monkeypatch):
    """Bad credentials / Neon down → probe returns (False, class_name)
    with NO leak of the underlying error message (which may include a
    DSN fragment)."""

    class _FakeOperationalError(Exception):
        pass

    cursor = _FakeCursor(
        raise_on_execute=_FakeOperationalError(
            "password authentication failed for user 'neondb_owner' "
            "@ db-primary.example.com"
        )
    )
    fake_pool = _FakePool(cursor)

    async def fake_get_pool():
        return fake_pool

    monkeypatch.setattr(pool_module, "get_pool", fake_get_pool)
    ok, err = await pool_module.probe_pool()
    assert ok is False
    assert err == "_FakeOperationalError"
    # And critically the DSN fragment did NOT come back through.
    assert err is not None
    assert "neondb_owner" not in err
    assert "example.com" not in err


async def test_probe_pool_treats_unexpected_select_result_as_failure(monkeypatch):
    """Boundary: cursor returns None (or anything not [1]) → treat as
    probe failure. Guards against a half-broken Neon path that returns
    OK-shaped-but-wrong cursor state."""
    cursor = _FakeCursor(fetch_result=None)
    fake_pool = _FakePool(cursor)

    async def fake_get_pool():
        return fake_pool

    monkeypatch.setattr(pool_module, "get_pool", fake_get_pool)
    ok, err = await pool_module.probe_pool()
    assert ok is False
    assert err == "RuntimeError"


async def test_probe_pool_treats_wrong_value_as_failure(monkeypatch):
    """Boundary: cursor returns [0] instead of [1] (man-in-the-middle or
    half-broken proxy) → probe fails. Cheap defense-in-depth check."""
    cursor = _FakeCursor(fetch_result=(0,))
    fake_pool = _FakePool(cursor)

    async def fake_get_pool():
        return fake_pool

    monkeypatch.setattr(pool_module, "get_pool", fake_get_pool)
    ok, err = await pool_module.probe_pool()
    assert ok is False
    assert err == "RuntimeError"


async def test_probe_pool_handles_connection_acquisition_failure(monkeypatch):
    """The pool object exists but pool.connection() itself raises (e.g.
    PoolTimeout when min_size=0 and Neon refuses the first checkout).
    Must still return (False, class_name), not bubble."""

    class _FakePoolTimeout(Exception):
        pass

    class _ExplodingPool:
        @contextmanager
        def connection(self):
            raise _FakePoolTimeout("pool refused checkout")
            yield  # unreachable

    async def fake_get_pool():
        return _ExplodingPool()

    monkeypatch.setattr(pool_module, "get_pool", fake_get_pool)
    ok, err = await pool_module.probe_pool()
    assert ok is False
    assert err == "_FakePoolTimeout"
