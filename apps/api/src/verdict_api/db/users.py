"""Clerk user CRUD + per-user daily quota state (sync psycopg via asyncio.to_thread).

Mirrors the access pattern in :mod:`verdict_api.db.cache` — sync ConnectionPool
from :mod:`verdict_api.db.pool`, queries dispatched via
:func:`verdict_api.db.pool.run_db` (= asyncio.to_thread).

Tier policy
-----------

Tier values are CHECK-constrained in migration 005 to::

    community | researcher | pro | team | enterprise

Daily quotas are decided in code (not the DB) so a tier-quota rebalance
doesn't need a migration. Unknown / None tier strings fall back to
COMMUNITY (the least-privilege tier) — fail-CLOSED, so a misconfigured
or briefly-null tier column hands out the smallest budget, never a paid
one. (Pre-migration-009 this fell back to RESEARCHER, which combined
with a 'researcher' column default meant every free signup silently got
the paid 20/day quota — the leak 009 closes.)

Quota correctness
-----------------

Unlike :mod:`db.cache` (a perf cache that gracefully degrades on DB
unavailable), THIS module is a correctness gate: a 100-tier user must
not get 1000 analyses by exploiting a flaky DB. So:

  * ``upsert_user`` may degrade silently (last_seen tracking isn't
    load-bearing for security).
  * ``get_quota_state`` and ``bump_quota`` propagate DB errors. The
    route layer is responsible for returning 503 on quota DB failure
    rather than letting the user through.

Concurrency: ``pg_advisory_xact_lock(hashtext(clerk_user_id))``
---------------------------------------------------------------

Without serialisation, five concurrent ``bump_quota`` calls at
counter=19 could all read 19, all check 19 < 20, all increment, and the
user ends up at 24/20 — a 25% breach of the quota gate. The advisory
xact lock binds ALL concurrent transactions for the SAME user_id to a
single-file queue at the lock-acquire step; differet users hash to
different lock IDs so they don't block each other.

``hashtext()`` collapses the user_id string to a 32-bit int (Postgres'
native advisory-lock key type). Hash collisions DO exist (birthday
bound ≈ 65k users), and on collision two unrelated users would
serialise unnecessarily — measurable as latency in a busy population,
but never as a quota correctness bug. Acceptable for M2.

The lock is released automatically on COMMIT or ROLLBACK (xact lock,
not session lock). Critically: the same-transaction read+write means
the "decision" and the "increment" happen under the same lock — no
TOCTOU window.
"""

from __future__ import annotations

import logging
from typing import Any

from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.db.users")


# -- Quota policy ---------------------------------------------------------- #

# Daily caps per tier. Community = free entry tier (1 fresh analysis/day,
# matches the /pricing copy). Researcher = $29 paid entry. Pro = $49.
# team/enterprise quotas land when those tiers actually sell (mailto-only
# today) — until then they fall through to the COMMUNITY floor via
# `quota_for_tier`, which is the safe (least-privilege) direction.
COMMUNITY_DAILY_QUOTA = 1
RESEARCHER_DAILY_QUOTA = 20
PRO_DAILY_QUOTA = 100

# Tier → daily-quota map. NOT exhaustive (team/enterprise are TBD);
# `quota_for_tier` falls back to COMMUNITY for anything not listed.
_TIER_QUOTAS: dict[str, int] = {
    "community": COMMUNITY_DAILY_QUOTA,
    "researcher": RESEARCHER_DAILY_QUOTA,
    "pro": PRO_DAILY_QUOTA,
}


def quota_for_tier(tier: str | None) -> int:
    """Return the daily analysis quota for ``tier``.

    Unknown / None / unset tier → :data:`COMMUNITY_DAILY_QUOTA` (fail
    CLOSED — hand out the smallest budget when the tier column is briefly
    null mid-upsert or names a tier this module hasn't learned yet, so a
    misconfiguration can never accidentally grant a paid quota for free).
    """
    if tier is None:
        return COMMUNITY_DAILY_QUOTA
    return _TIER_QUOTAS.get(tier, COMMUNITY_DAILY_QUOTA)


# -- SQL ------------------------------------------------------------------- #

# Idempotent upsert. On every authenticated request we call this to bump
# last_seen_at and (optionally) backfill an email that wasn't known on
# first sign-in. Tier is NEVER overwritten here — a tier upgrade is a
# separate path (admin / Stripe webhook).
_UPSERT_SQL = """
INSERT INTO users (clerk_user_id, email)
VALUES (%(clerk_user_id)s, %(email)s)
ON CONFLICT (clerk_user_id) DO UPDATE SET
  last_seen_at = now(),
  email        = COALESCE(EXCLUDED.email, users.email)
"""

# Lazy reset: if the reset boundary has passed, drop the counter to 0 and
# roll the boundary forward by 24h, RETURNING the post-reset row. If the
# boundary hasn't passed yet, the WHERE clause matches no rows and we fall
# through to a plain SELECT. One transaction, no race between "check
# boundary" and "reset counter".
#
# Implemented as two statements (UPDATE...RETURNING for the reset path,
# SELECT for the no-reset path) to keep the SQL portable — Postgres CTEs
# could compress this but the two-step form is easier to reason about.
_RESET_AND_FETCH_SQL = """
UPDATE users
   SET analyses_today          = 0,
       analyses_today_reset_at = now() + INTERVAL '1 day'
 WHERE clerk_user_id = %(clerk_user_id)s
   AND analyses_today_reset_at <= now()
RETURNING tier, analyses_today, analyses_today_reset_at
"""

_FETCH_SQL = """
SELECT tier, analyses_today, analyses_today_reset_at
  FROM users
 WHERE clerk_user_id = %(clerk_user_id)s
"""

# Locks ALL concurrent transactions for the SAME user to a queue. Different
# users hash to (usually) different lock IDs and don't block each other.
# Released on COMMIT/ROLLBACK.
_ADVISORY_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext(%(clerk_user_id)s))"

_BUMP_SQL = """
UPDATE users
   SET analyses_today = analyses_today + 1,
       last_seen_at   = now()
 WHERE clerk_user_id = %(clerk_user_id)s
RETURNING tier, analyses_today, analyses_today_reset_at
"""


# -- Sync workers ---------------------------------------------------------- #


def _sync_upsert(pool, clerk_user_id: str, email: str | None) -> None:
    """One-shot UPSERT. Autocommit pool, no explicit transaction needed.

    Retries once on a stale/closed connection. Neon's serverless tier
    closes idle sockets when it auto-suspends the compute, so the FIRST
    request after an idle window can be handed a dead connection from the
    pool's ``min_size`` keep-warm set and fail with
    ``AdminShutdown: terminating connection due to administrator command``.
    The UPSERT is idempotent (``ON CONFLICT DO UPDATE``), so re-running it
    after a dead-on-arrival connection is safe. Same idiom as
    :mod:`db.cache` / :mod:`db.reports`.
    """
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    _UPSERT_SQL, {"clerk_user_id": clerk_user_id, "email": email}
                )
            return
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc


def _sync_get_quota_state(pool, clerk_user_id: str) -> dict[str, Any] | None:
    """Lazy-reset-then-fetch under a single transaction.

    Returns None when the user row doesn't exist (caller is expected to
    upsert first; this is a "weird state, surface it" signal rather than
    a silent zero).
    """
    # The pool is autocommit=True at construction time. Explicit transaction
    # block so the reset+fetch is atomic — otherwise a concurrent bump
    # between the UPDATE and the SELECT could give us a stale row.
    # `conn.transaction()` opens a real BEGIN under autocommit. Same
    # pattern psycopg's docs recommend for "I need a multi-statement
    # transaction inside an autocommit pool".
    #
    # Retries once on a stale/closed connection (Neon auto-suspend closes
    # idle sockets — see _sync_upsert). The reset+fetch is read-mostly and
    # idempotent: a dead-on-arrival connection commits nothing, so re-running
    # it is safe. The "user not in DB" return (None) is a real result, NOT an
    # error, so it returns immediately without consuming a retry.
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with (
                pool.connection() as conn,
                conn.transaction(),
                conn.cursor() as cur,
            ):
                cur.execute(_RESET_AND_FETCH_SQL, {"clerk_user_id": clerk_user_id})
                row = cur.fetchone()
                if row is not None:
                    tier, analyses_today, reset_at = row
                else:
                    cur.execute(_FETCH_SQL, {"clerk_user_id": clerk_user_id})
                    row = cur.fetchone()
                    if row is None:
                        return None
                    tier, analyses_today, reset_at = row

            limit = quota_for_tier(tier)
            return {
                "tier": tier,
                "analyses_today": analyses_today,
                "analyses_today_reset_at": reset_at,
                "quota_limit": limit,
                "remaining": max(0, limit - analyses_today),
            }
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc
    return None  # unreachable: loop either returns or sets last_exc


def _sync_bump_quota(pool, clerk_user_id: str) -> tuple[bool, dict[str, Any]]:
    """Advisory-locked check-and-bump.

    Lock + lazy-reset + read + (maybe) bump all in one transaction. The
    advisory xact lock is what makes the "concurrent at 19" acceptance
    test pass: five concurrent goroutines see exactly one increment, four
    rollbacks.

    Returns (allowed, state_after):
      * allowed=True  → counter was incremented and the transaction
        committed. ``state_after.analyses_today`` reflects the post-bump
        value.
      * allowed=False → quota was already at or above the limit. The
        transaction is rolled back (counter is unchanged on disk).
        ``state_after`` reflects the read-only view.

    Raises (does NOT swallow) on DB error. Quota is a correctness gate.

    Stale-connection retry
    ----------------------
    Retries ONCE on a transient connection failure (Neon auto-suspend
    closing an idle socket → ``AdminShutdown``). The whole locked
    transaction is re-run on a fresh connection. This is safe because a
    dead-on-arrival connection commits nothing — the advisory lock, the
    lazy reset, and the increment all live in one transaction, so if the
    connection dies before COMMIT the counter is untouched and the retry
    increments exactly once.

    Two exceptions are deliberately NOT retried:
      * ``_QuotaExceeded`` — expected control flow (quota hit → rollback).
        Re-raised immediately so we never run the locked transaction twice
        for a legitimately-denied bump (which would double-acquire the
        advisory lock for nothing).
      * ``RuntimeError`` ("user not in DB") — deterministic; a retry can't
        conjure the missing row.

    Residual risk: if the connection died AFTER a successful server-side
    COMMIT but before the client read the result, the retry would
    double-increment (charge 2 analyses for 1 request). Neon's
    ``AdminShutdown`` fires on the FIRST statement of a reused idle socket,
    not mid-COMMIT, so this window is vanishingly small; the same residual
    is accepted by db.cache / db.reports. A spurious +1 self-corrects at
    the next daily reset and is strictly preferable to a 500.
    """
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with (
                pool.connection() as conn,
                conn.transaction(),
                conn.cursor() as cur,
            ):
                # 1. Serialise concurrent bumps for this user_id.
                cur.execute(_ADVISORY_LOCK_SQL, {"clerk_user_id": clerk_user_id})

                # 2. Lazy reset INSIDE the lock. A reset crossing the boundary
                # mid-burst is fine — the next bump will see counter=0.
                cur.execute(_RESET_AND_FETCH_SQL, {"clerk_user_id": clerk_user_id})
                row = cur.fetchone()
                if row is not None:
                    tier, analyses_today, reset_at = row
                else:
                    cur.execute(_FETCH_SQL, {"clerk_user_id": clerk_user_id})
                    row = cur.fetchone()
                    if row is None:
                        # No user row to bump. Caller forgot to upsert; surface
                        # rather than silently bumping zero.
                        raise RuntimeError(
                            f"bump_quota: user {clerk_user_id!r} not in DB — "
                            "call upsert_user before bump_quota"
                        )
                    tier, analyses_today, reset_at = row

                limit = quota_for_tier(tier)

                # 3. Decision: at-or-above limit → rollback, read-only state.
                if analyses_today >= limit:
                    state = {
                        "tier": tier,
                        "analyses_today": analyses_today,
                        "analyses_today_reset_at": reset_at,
                        "quota_limit": limit,
                        "remaining": 0,
                    }
                    # Rollback so the lazy-reset (if any) isn't persisted as a
                    # side-effect of a rejected bump. The conn.transaction()
                    # context manager only commits on clean exit; we raise a
                    # sentinel that we catch immediately to force the rollback.
                    raise _QuotaExceeded(state)

                # 4. Increment + commit.
                cur.execute(_BUMP_SQL, {"clerk_user_id": clerk_user_id})
                row = cur.fetchone()
                assert row is not None  # UPDATE...RETURNING on existing row
                tier, analyses_today, reset_at = row
                state = {
                    "tier": tier,
                    "analyses_today": analyses_today,
                    "analyses_today_reset_at": reset_at,
                    "quota_limit": limit,
                    "remaining": max(0, limit - analyses_today),
                }
            return True, state
        except _QuotaExceeded:
            raise  # expected control flow — never retry a denied bump
        except RuntimeError:
            raise  # deterministic "user not in DB" — retry can't help
        except Exception as e:  # noqa: BLE001 — transient stale conn → retry once
            last_exc = e
    if last_exc:
        raise last_exc
    # Unreachable: each iteration returns, re-raises, or sets last_exc.
    raise RuntimeError("bump_quota: retry loop exited without a result")


class _QuotaExceeded(Exception):
    """Internal sentinel to force a rollback when the quota is exhausted.

    Caught at the public boundary and converted to (False, state)."""

    def __init__(self, state: dict[str, Any]) -> None:
        self.state = state
        super().__init__("quota exceeded")


# -- Public API ------------------------------------------------------------ #


async def upsert_user(*, clerk_user_id: str, email: str | None) -> None:
    """Insert-or-update a user row. Safe to call on every authenticated request.

    On insert: tier defaults to ``'community'`` (DB default since
    migration 009), counters default to 0, reset_at = now() + 1 day (DB
    default). A paid tier is only ever set by the Stripe webhook.

    On update: ``last_seen_at`` bumped, ``email`` backfilled if the
    INSERT side carries one and the existing row's column is NULL
    (COALESCE pattern — never *overwrites* a known email with NULL).
    Tier is NEVER touched here.

    Degrades silently on DB unavailable — last_seen tracking isn't
    load-bearing for security. Quota correctness lives in
    :func:`bump_quota` instead.
    """
    if not clerk_user_id:
        logger.warning("upsert_user called with empty clerk_user_id; skipping")
        return

    pool = await get_pool()
    if pool is None:
        logger.debug("upsert_user: no DB pool; skipping")
        return

    try:
        await run_db(_sync_upsert, pool, clerk_user_id, email)
    except Exception as e:  # noqa: BLE001
        # Last_seen tracking isn't worth a 500 to the user. Log and move on.
        logger.warning(
            "upsert_user(%s) failed: %s", clerk_user_id[:12], e.__class__.__name__
        )


async def get_quota_state(clerk_user_id: str) -> dict[str, Any]:
    """Return current quota state for ``clerk_user_id``.

    Returns a dict with keys::

        tier                      — str
        analyses_today            — int (post-lazy-reset)
        analyses_today_reset_at   — datetime (post-lazy-reset)
        quota_limit               — int (derived from tier)
        remaining                 — int (max 0, limit - analyses_today)

    Performs a lazy reset inside the same transaction: if
    ``now() >= analyses_today_reset_at``, counter goes to 0 and the
    reset boundary rolls forward 24h before the row is read.

    Raises on DB error / missing user — see module docstring's
    correctness-vs-perf note. Caller should ``upsert_user`` first.
    """
    if not clerk_user_id:
        raise ValueError("get_quota_state requires a non-empty clerk_user_id")

    pool = await get_pool()
    if pool is None:
        raise RuntimeError("get_quota_state: DB pool unavailable")

    state = await run_db(_sync_get_quota_state, pool, clerk_user_id)
    if state is None:
        raise RuntimeError(
            f"get_quota_state: user {clerk_user_id!r} not in DB — "
            "call upsert_user before get_quota_state"
        )
    return state


async def bump_quota(clerk_user_id: str) -> tuple[bool, dict[str, Any]]:
    """Atomically check-and-bump the user's daily analysis counter.

    Returns ``(allowed, state_after)``:

    * ``(True, state_after)`` — counter was incremented; commit happened;
      caller MAY proceed with the analysis.
    * ``(False, state_after)`` — quota exhausted; transaction rolled back;
      caller MUST refuse the request (typically 429).

    Atomicity guarantee
    -------------------

    The whole sequence — advisory-lock acquire, lazy-reset, read counter,
    decide, (maybe) increment — runs inside ONE Postgres transaction
    under ``pg_advisory_xact_lock(hashtext(clerk_user_id))``. Five
    concurrent calls at counter=19 will serialise: the first wins
    (commits at 20), the next four read 20, see ``>= limit``, roll
    back. This is the acceptance test from the locked plan.

    Raises on DB error (correctness gate — see module docstring).
    """
    if not clerk_user_id:
        raise ValueError("bump_quota requires a non-empty clerk_user_id")

    pool = await get_pool()
    if pool is None:
        raise RuntimeError("bump_quota: DB pool unavailable")

    try:
        return await run_db(_sync_bump_quota, pool, clerk_user_id)
    except _QuotaExceeded as e:
        # Sentinel raised inside the tx to force a rollback. The state
        # snapshot was captured BEFORE the raise — surface it to the caller.
        return False, e.state


__all__ = [
    "PRO_DAILY_QUOTA",
    "RESEARCHER_DAILY_QUOTA",
    "bump_quota",
    "get_quota_state",
    "quota_for_tier",
    "upsert_user",
]
