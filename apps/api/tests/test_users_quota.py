"""Coverage for ``verdict_api.db.users``.

Two layers of tests:

1. **Logic-layer tests using an in-memory fake pool.** The fake pool
   models the subset of psycopg behaviour our sync workers use (
   ``connection().cursor().execute(sql, params)``, ``fetchone()``,
   ``transaction()``). It is NOT a SQL engine — it pattern-matches on
   the SQL strings the module emits and updates a dict-backed row store.
   This covers: upsert behaviour, lazy-reset, the 0..18 / 19 / 20
   boundary, quota_for_tier mapping, error propagation.

2. **Concurrency at counter=19.** The locked plan calls for an
   asyncio.gather of 5 concurrent bumps to assert exactly-one-succeeds
   under the advisory lock. That requires a real Postgres (the fake
   doesn't model row-level serialisation), so it is gated on a
   ``VERDICT_TEST_DATABASE_URL`` env var. Skipped with a clear reason
   otherwise — pytest output makes the skip visible so we don't forget
   to run it pre-launch against Neon dev.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
import pytest

from verdict_api.db import users as users_module
from verdict_api.db.users import (
    COMMUNITY_DAILY_QUOTA,
    PRO_DAILY_QUOTA,
    RESEARCHER_DAILY_QUOTA,
    bump_quota,
    get_quota_state,
    quota_for_tier,
    upsert_user,
)

# --------------------------------------------------------------------------- #
# In-memory fake of the psycopg pool                                          #
# --------------------------------------------------------------------------- #


class _FakeCursor:
    def __init__(self, store: dict[str, dict[str, Any]]):
        self.store = store
        self._result: Any = None

    def execute(self, sql: str, params: dict[str, Any] | None = None) -> None:
        params = params or {}
        # Crude SQL pattern matcher — only the statements users.py emits.
        sql_norm = " ".join(sql.split())

        if sql_norm.startswith("INSERT INTO users"):
            uid = params["clerk_user_id"]
            email = params.get("email")
            if uid in self.store:
                row = self.store[uid]
                row["last_seen_at"] = _now()
                if email and not row.get("email"):
                    row["email"] = email
            else:
                self.store[uid] = {
                    "clerk_user_id": uid,
                    # Mirrors the real DB default since migration 009:
                    # a fresh signup lands on the free Community tier and
                    # is only promoted by the Stripe webhook.
                    "tier": "community",
                    "email": email,
                    "analyses_today": 0,
                    "analyses_today_reset_at": _now() + timedelta(days=1),
                    "last_seen_at": _now(),
                }
            self._result = None
            return

        if sql_norm.startswith("SELECT pg_advisory_xact_lock"):
            # No-op in the fake — concurrency test is gated on real PG.
            self._result = None
            return

        if sql_norm.startswith("UPDATE users SET analyses_today = 0"):
            uid = params["clerk_user_id"]
            row = self.store.get(uid)
            if row is None:
                self._result = None
                return
            if row["analyses_today_reset_at"] <= _now():
                row["analyses_today"] = 0
                row["analyses_today_reset_at"] = _now() + timedelta(days=1)
                self._result = (
                    row["tier"],
                    row["analyses_today"],
                    row["analyses_today_reset_at"],
                )
            else:
                self._result = None
            return

        if sql_norm.startswith("SELECT tier, analyses_today, analyses_today_reset_at FROM users"):
            uid = params["clerk_user_id"]
            row = self.store.get(uid)
            if row is None:
                self._result = None
                return
            self._result = (
                row["tier"],
                row["analyses_today"],
                row["analyses_today_reset_at"],
            )
            return

        if sql_norm.startswith("UPDATE users SET analyses_today = analyses_today + 1"):
            uid = params["clerk_user_id"]
            row = self.store[uid]
            row["analyses_today"] += 1
            row["last_seen_at"] = _now()
            self._result = (
                row["tier"],
                row["analyses_today"],
                row["analyses_today_reset_at"],
            )
            return

        raise AssertionError(f"_FakeCursor: unrecognised SQL: {sql_norm[:80]!r}")

    def fetchone(self) -> Any:
        return self._result

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *exc_info: Any) -> None:
        return None


def _now() -> datetime:
    return datetime.now(UTC)


class _FakeConn:
    def __init__(self, store: dict[str, dict[str, Any]]):
        self.store = store

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self.store)

    @contextlib.contextmanager
    def transaction(self):
        # No real isolation; the fake doesn't model rollback. The sentinel
        # _QuotaExceeded path propagates out, simulating rollback for the
        # test's purposes (no increment SQL was emitted).
        yield


class _FakePool:
    def __init__(self) -> None:
        self.store: dict[str, dict[str, Any]] = {}
        # How many times connection() has been entered. Lets a test assert
        # that a denied bump did NOT retry (sentinel must not be retried).
        self.connection_calls = 0

    @contextlib.contextmanager
    def connection(self):
        self.connection_calls += 1
        yield _FakeConn(self.store)


class _FlakyPool:
    """Wraps a :class:`_FakePool`; the first ``fail_times`` ``connection()``
    acquisitions raise ``psycopg.OperationalError`` to simulate Neon closing
    an idle socket on compute auto-suspend (the real ``AdminShutdown:
    terminating connection due to administrator command`` we saw in prod).
    Subsequent acquisitions delegate to the wrapped fake, so a single retry
    succeeds against the SAME backing store.
    """

    def __init__(self, inner: _FakePool, fail_times: int = 1) -> None:
        self.inner = inner
        self.fail_times = fail_times
        self.connection_calls = 0

    @contextlib.contextmanager
    def connection(self):
        self.connection_calls += 1
        if self.connection_calls <= self.fail_times:
            raise psycopg.OperationalError(
                "terminating connection due to administrator command"
            )
        with self.inner.connection() as conn:
            yield conn

    @property
    def store(self) -> dict[str, dict[str, Any]]:
        return self.inner.store


def _install_pool(monkeypatch, pool) -> None:
    """Point users_module at ``pool`` and run its sync workers inline."""

    async def fake_get_pool():
        return pool

    async def fake_run_db(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(users_module, "get_pool", fake_get_pool)
    monkeypatch.setattr(users_module, "run_db", fake_run_db)


@pytest.fixture
def fake_pool(monkeypatch):
    pool = _FakePool()

    async def fake_get_pool():
        return pool

    monkeypatch.setattr(users_module, "get_pool", fake_get_pool)

    # run_db wraps a sync callable. In the test we just call it inline.
    async def fake_run_db(fn, *args, **kwargs):
        return fn(*args, **kwargs)

    monkeypatch.setattr(users_module, "run_db", fake_run_db)
    return pool


# --------------------------------------------------------------------------- #
# quota_for_tier mapping                                                      #
# --------------------------------------------------------------------------- #


def test_quota_for_tier_community():
    assert quota_for_tier("community") == COMMUNITY_DAILY_QUOTA == 1


def test_quota_for_tier_researcher():
    assert quota_for_tier("researcher") == RESEARCHER_DAILY_QUOTA == 20


def test_quota_for_tier_pro():
    assert quota_for_tier("pro") == PRO_DAILY_QUOTA == 100


def test_quota_for_tier_unknown_fails_closed_to_community():
    # Post-migration-009: unknown / None / not-yet-sold tiers fall back to
    # the COMMUNITY floor (least privilege), NOT researcher. A misconfig
    # must never hand out a paid quota for free.
    assert quota_for_tier("enterprise") == COMMUNITY_DAILY_QUOTA
    assert quota_for_tier("team") == COMMUNITY_DAILY_QUOTA
    assert quota_for_tier(None) == COMMUNITY_DAILY_QUOTA
    assert quota_for_tier("totally-made-up") == COMMUNITY_DAILY_QUOTA


# --------------------------------------------------------------------------- #
# upsert_user                                                                 #
# --------------------------------------------------------------------------- #


async def test_upsert_inserts_then_idempotent(fake_pool):
    await upsert_user(clerk_user_id="user_alice", email="alice@example.com")
    assert "user_alice" in fake_pool.store
    first_seen = fake_pool.store["user_alice"]["last_seen_at"]
    tier_before = fake_pool.store["user_alice"]["tier"]
    assert tier_before == "community"  # DB default since migration 009

    # Re-upsert with no email — tier preserved, email preserved, last_seen bumped
    # (fake records "bump" by overwriting timestamp on every call).
    await asyncio.sleep(0.001)
    await upsert_user(clerk_user_id="user_alice", email=None)
    assert fake_pool.store["user_alice"]["tier"] == "community"
    assert fake_pool.store["user_alice"]["email"] == "alice@example.com"
    assert fake_pool.store["user_alice"]["last_seen_at"] >= first_seen


async def test_upsert_backfills_missing_email(fake_pool):
    """Initial upsert without an email; subsequent upsert WITH email
    should backfill the column."""
    await upsert_user(clerk_user_id="user_bob", email=None)
    assert fake_pool.store["user_bob"]["email"] is None
    await upsert_user(clerk_user_id="user_bob", email="bob@example.com")
    assert fake_pool.store["user_bob"]["email"] == "bob@example.com"


async def test_upsert_does_not_overwrite_tier(fake_pool):
    """Tier upgrade happens via a separate admin path; upsert_user must
    never overwrite a manually-set tier."""
    await upsert_user(clerk_user_id="user_carol", email="c@example.com")
    fake_pool.store["user_carol"]["tier"] = "pro"
    await upsert_user(clerk_user_id="user_carol", email="c@example.com")
    assert fake_pool.store["user_carol"]["tier"] == "pro"


async def test_upsert_empty_user_id_is_noop(fake_pool):
    await upsert_user(clerk_user_id="", email="x@example.com")
    assert fake_pool.store == {}


async def test_upsert_pool_unavailable_is_noop(monkeypatch):
    async def no_pool():
        return None

    monkeypatch.setattr(users_module, "get_pool", no_pool)

    async def must_not_run(*a, **kw):
        raise AssertionError("run_db must not be called when pool is None")

    monkeypatch.setattr(users_module, "run_db", must_not_run)
    # Must not raise.
    await upsert_user(clerk_user_id="user_x", email="x@example.com")


# --------------------------------------------------------------------------- #
# get_quota_state                                                             #
# --------------------------------------------------------------------------- #


async def test_get_quota_state_community_default(fake_pool):
    # A fresh signup defaults to community (1/day) post-migration-009 —
    # NOT researcher. This is the regression guard for the free-quota leak.
    await upsert_user(clerk_user_id="user_alice", email="a@example.com")
    state = await get_quota_state("user_alice")
    assert state["tier"] == "community"
    assert state["quota_limit"] == COMMUNITY_DAILY_QUOTA == 1
    assert state["analyses_today"] == 0
    assert state["remaining"] == COMMUNITY_DAILY_QUOTA


async def test_get_quota_state_researcher_tier(fake_pool):
    await upsert_user(clerk_user_id="user_res", email="r@example.com")
    fake_pool.store["user_res"]["tier"] = "researcher"  # promoted by webhook
    state = await get_quota_state("user_res")
    assert state["tier"] == "researcher"
    assert state["quota_limit"] == RESEARCHER_DAILY_QUOTA
    assert state["remaining"] == RESEARCHER_DAILY_QUOTA


async def test_get_quota_state_pro_tier(fake_pool):
    await upsert_user(clerk_user_id="user_pro", email=None)
    fake_pool.store["user_pro"]["tier"] = "pro"
    state = await get_quota_state("user_pro")
    assert state["tier"] == "pro"
    assert state["quota_limit"] == PRO_DAILY_QUOTA
    assert state["remaining"] == PRO_DAILY_QUOTA


async def test_get_quota_state_missing_user_raises(fake_pool):
    with pytest.raises(RuntimeError, match="not in DB"):
        await get_quota_state("ghost-user")


async def test_get_quota_state_empty_id_raises(fake_pool):
    with pytest.raises(ValueError):
        await get_quota_state("")


# --------------------------------------------------------------------------- #
# bump_quota — boundary at 19/20                                              #
# --------------------------------------------------------------------------- #


async def test_bump_quota_under_limit_returns_allowed(fake_pool):
    await upsert_user(clerk_user_id="user_q", email=None)
    fake_pool.store["user_q"]["tier"] = "researcher"  # exercise the 20/day boundary
    for i in range(RESEARCHER_DAILY_QUOTA):
        allowed, state = await bump_quota("user_q")
        assert allowed is True, f"bump {i} should succeed"
        assert state["analyses_today"] == i + 1
        assert state["remaining"] == RESEARCHER_DAILY_QUOTA - (i + 1)


async def test_bump_quota_at_limit_returns_denied(fake_pool):
    """20 bumps succeed, 21st fails. Acceptance criteria."""
    await upsert_user(clerk_user_id="user_q", email=None)
    fake_pool.store["user_q"]["tier"] = "researcher"
    for _ in range(RESEARCHER_DAILY_QUOTA):
        allowed, _ = await bump_quota("user_q")
        assert allowed is True

    allowed, state = await bump_quota("user_q")
    assert allowed is False
    assert state["analyses_today"] == RESEARCHER_DAILY_QUOTA
    assert state["remaining"] == 0


async def test_bump_quota_at_19_then_20_then_21(fake_pool):
    """Locked-plan acceptance: 20th call returns True, 21st returns False."""
    await upsert_user(clerk_user_id="user_q", email=None)
    fake_pool.store["user_q"]["tier"] = "researcher"
    # Force counter to 19.
    fake_pool.store["user_q"]["analyses_today"] = 19

    allowed_20, state_20 = await bump_quota("user_q")
    assert allowed_20 is True
    assert state_20["analyses_today"] == 20

    allowed_21, state_21 = await bump_quota("user_q")
    assert allowed_21 is False
    assert state_21["analyses_today"] == 20  # NOT incremented on denial


async def test_bump_quota_missing_user_raises(fake_pool):
    with pytest.raises(RuntimeError, match="call upsert_user"):
        await bump_quota("ghost-user")


# --------------------------------------------------------------------------- #
# Lazy reset                                                                  #
# --------------------------------------------------------------------------- #


async def test_lazy_reset_after_boundary(fake_pool):
    """Bump to limit, force reset_at into the past, next bump resets to 1."""
    await upsert_user(clerk_user_id="user_lr", email=None)
    fake_pool.store["user_lr"]["tier"] = "researcher"
    fake_pool.store["user_lr"]["analyses_today"] = RESEARCHER_DAILY_QUOTA

    # Confirm denied at limit pre-reset.
    allowed, state = await bump_quota("user_lr")
    assert allowed is False
    assert state["analyses_today"] == RESEARCHER_DAILY_QUOTA

    # Advance the clock past the reset boundary (simulates "next day").
    fake_pool.store["user_lr"]["analyses_today_reset_at"] = _now() - timedelta(seconds=1)

    allowed2, state2 = await bump_quota("user_lr")
    assert allowed2 is True
    assert state2["analyses_today"] == 1
    assert state2["remaining"] == RESEARCHER_DAILY_QUOTA - 1


async def test_get_quota_state_triggers_lazy_reset(fake_pool):
    """get_quota_state alone (no bump) should also lazy-reset."""
    await upsert_user(clerk_user_id="user_lr2", email=None)
    fake_pool.store["user_lr2"]["tier"] = "researcher"
    fake_pool.store["user_lr2"]["analyses_today"] = 15
    fake_pool.store["user_lr2"]["analyses_today_reset_at"] = _now() - timedelta(seconds=5)

    state = await get_quota_state("user_lr2")
    assert state["analyses_today"] == 0
    assert state["remaining"] == RESEARCHER_DAILY_QUOTA


# --------------------------------------------------------------------------- #
# Concurrency at counter=19 — needs real Postgres for the advisory lock       #
# --------------------------------------------------------------------------- #


_REAL_PG_DSN = os.environ.get("VERDICT_TEST_DATABASE_URL")


@pytest.mark.skipif(
    not _REAL_PG_DSN,
    reason=(
        "concurrent bump_quota under pg_advisory_xact_lock needs a real Postgres. "
        "Set VERDICT_TEST_DATABASE_URL to a disposable Neon branch DSN to run."
    ),
)
async def test_concurrent_bumps_at_19_exactly_one_succeeds(monkeypatch):
    """Locked-plan acceptance test: 5 concurrent bumps at counter=19 ⇒
    exactly 1 returns True, 4 return False.

    Requires migration 005 applied to the target DB.
    """
    # Use the real DB pool for this test — don't monkeypatch get_pool.
    from verdict_api.config import settings as live_settings
    from verdict_api.db import pool as pool_module

    monkeypatch.setattr(live_settings, "database_url", _REAL_PG_DSN)
    pool_module._pool = None  # force re-construction against the test DSN

    user_id = "user_concurrent_test_" + os.urandom(4).hex()
    await upsert_user(clerk_user_id=user_id, email="concurrent@example.com")

    # Seed the counter to 19 directly. Promote to researcher too — a fresh
    # row defaults to community (1/day) since migration 009, which would
    # make the 19→20 boundary meaningless.
    real_pool = await pool_module.get_pool()
    assert real_pool is not None
    with real_pool.connection() as conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE users SET tier = 'researcher', analyses_today = 19 "
            "WHERE clerk_user_id = %(uid)s",
            {"uid": user_id},
        )

    results = await asyncio.gather(*(bump_quota(user_id) for _ in range(5)))
    successes = [r for r in results if r[0]]
    failures = [r for r in results if not r[0]]
    assert len(successes) == 1, f"expected 1 success, got {len(successes)}"
    assert len(failures) == 4

    # Cleanup.
    with real_pool.connection() as conn, conn.cursor() as cur:
        cur.execute("DELETE FROM users WHERE clerk_user_id = %(uid)s", {"uid": user_id})


# --------------------------------------------------------------------------- #
# Stale-connection retry (Neon auto-suspend → AdminShutdown). Regression for  #
# the prod 500: the first request after an idle window got a dead socket from #
# the pool's keep-warm set and users.py (unlike cache.py/reports.py) had no   #
# retry, so /v1/me and /v1/analyze 500'd.                                     #
# --------------------------------------------------------------------------- #


async def test_get_quota_state_retries_once_on_stale_connection(monkeypatch):
    """A single dead-on-arrival connection must be retried, not surfaced as
    a 500. After one OperationalError the function re-acquires and returns
    the correct state."""
    inner = _FakePool()
    inner.store["user_stale"] = {
        "clerk_user_id": "user_stale",
        "tier": "researcher",
        "email": "s@example.com",
        "analyses_today": 3,
        "analyses_today_reset_at": _now() + timedelta(days=1),
        "last_seen_at": _now(),
    }
    flaky = _FlakyPool(inner, fail_times=1)
    _install_pool(monkeypatch, flaky)

    state = await get_quota_state("user_stale")
    assert flaky.connection_calls == 2  # failed once, succeeded on retry
    assert state["tier"] == "researcher"
    assert state["analyses_today"] == 3
    assert state["remaining"] == RESEARCHER_DAILY_QUOTA - 3


async def test_get_quota_state_raises_when_both_attempts_fail(monkeypatch):
    """Two consecutive stale connections (a genuine outage, not a blip) must
    still propagate — we degrade to a 503 at the route, never silent-OK."""
    flaky = _FlakyPool(_FakePool(), fail_times=2)
    _install_pool(monkeypatch, flaky)
    with pytest.raises(psycopg.OperationalError):
        await get_quota_state("user_whoever")
    assert flaky.connection_calls == 2  # exactly two attempts, then give up


async def test_bump_quota_retries_once_and_increments_exactly_once(monkeypatch):
    """The correctness-critical case: a stale connection on the bump path
    must retry AND increment exactly once (no double-charge)."""
    inner = _FakePool()
    inner.store["user_b"] = {
        "clerk_user_id": "user_b",
        "tier": "researcher",
        "email": None,
        "analyses_today": 5,
        "analyses_today_reset_at": _now() + timedelta(days=1),
        "last_seen_at": _now(),
    }
    flaky = _FlakyPool(inner, fail_times=1)
    _install_pool(monkeypatch, flaky)

    allowed, state = await bump_quota("user_b")
    assert allowed is True
    assert flaky.connection_calls == 2
    assert state["analyses_today"] == 6  # incremented exactly once, not twice
    assert inner.store["user_b"]["analyses_today"] == 6


async def test_bump_quota_denied_does_not_retry(monkeypatch):
    """The _QuotaExceeded sentinel is expected control flow, NOT a transient
    error: a denied bump must run the locked transaction exactly once. If it
    retried, every over-quota user would double-acquire the advisory lock."""
    pool = _FakePool()
    pool.store["user_full"] = {
        "clerk_user_id": "user_full",
        "tier": "researcher",
        "email": None,
        "analyses_today": RESEARCHER_DAILY_QUOTA,  # at limit
        "analyses_today_reset_at": _now() + timedelta(days=1),
        "last_seen_at": _now(),
    }
    _install_pool(monkeypatch, pool)

    allowed, state = await bump_quota("user_full")
    assert allowed is False
    assert state["remaining"] == 0
    assert pool.connection_calls == 1  # NO retry on the sentinel path


async def test_upsert_retries_once_on_stale_connection(monkeypatch):
    """A first-time user's row must still get created when the first
    connection is dead — otherwise /v1/me's upsert-then-quota would find no
    row and 500 anyway. The UPSERT is idempotent, so retry is safe."""
    inner = _FakePool()
    flaky = _FlakyPool(inner, fail_times=1)
    _install_pool(monkeypatch, flaky)

    await upsert_user(clerk_user_id="user_new", email="new@example.com")
    assert flaky.connection_calls == 2
    assert "user_new" in inner.store
    assert inner.store["user_new"]["email"] == "new@example.com"
