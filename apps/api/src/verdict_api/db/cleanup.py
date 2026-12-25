"""Periodic retention cleanup for the bounded-by-construction tables.

Why this lives in the app and not the DB
----------------------------------------
Migrations 007/010/011 each ship a ``cleanup_*()`` function and migration 007
*tried* to self-schedule them via ``pg_cron``. On our Neon project that never
took: ``pg_cron`` is available but its background worker reads jobs only from
the managed ``postgres`` database, and our app role lacks ``CREATE`` there
(``permission denied to create extension "pg_cron"``). Enabling it needs a
Neon-console step we don't want as a launch dependency.

So the always-on Fly API runs the cleanups itself on an interval from a single
background task (started in ``main.lifespan``). Three load-bearing properties:

  * **Deduplicated across machines.** We run >=2 Fly machines; without a guard
    each would sweep every tick. A cluster-wide Postgres *advisory lock* means
    exactly one machine sweeps per tick (the others no-op). The DELETEs are
    idempotent anyway, so a missed lock is harmless — the lock just avoids
    pointless duplicate work.
  * **Fail-open.** A sweep error (Neon blip, lock contention) is swallowed with
    a WARNING and the loop keeps going. Cleanup must never crash the app or a
    request path.
  * **Identifier-safe SQL.** Function names come from a fixed internal tuple,
    never user input, and are still interpolated via ``psycopg.sql.Identifier``
    rather than an f-string — defence-in-depth, audit-clean.
"""

from __future__ import annotations

import asyncio
import logging

from psycopg import sql

from verdict_api.config import settings
from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.db.cleanup")

# Cluster-wide advisory-lock key ("CLEAN" in hex) — distinct from the quota
# path's per-user hashed keyspace, so the two never contend.
_CLEANUP_LOCK_KEY = 0x434C45414E  # 289805377614

# Retention functions, tightest-churn first. rate_limit_buckets has a 5-minute
# retention so it benefits most from frequent sweeps; the rest are 2-day /
# 30-day retention and are cheap no-ops on most ticks.
_FUNCS: tuple[str, ...] = (
    "cleanup_rate_limit_buckets",
    "cleanup_error_events",
    "cleanup_processed_stripe_events",
    "cleanup_analyze_daily_counters",
)

# 10 min keeps rate_limit_buckets bounded to ~15 min worst case (5 min
# retention + one interval) while the 30-day/2-day tables stay trivially small.
CLEANUP_INTERVAL_SECONDS = 600


def _sync_run_cleanup(pool) -> dict[str, int] | None:
    """Run every cleanup function under a single advisory lock.

    Returns the per-function deleted-row counts, or ``None`` if another
    machine holds the lock this tick. Runs on a worker thread via ``run_db``.
    """
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute("SELECT pg_try_advisory_lock(%s)", (_CLEANUP_LOCK_KEY,))
        got = cur.fetchone()[0]
        if not got:
            return None  # another machine is sweeping this tick
        try:
            results: dict[str, int] = {}
            for fn in _FUNCS:
                cur.execute(sql.SQL("SELECT {}()").format(sql.Identifier(fn)))
                row = cur.fetchone()
                results[fn] = int(row[0]) if row and row[0] is not None else 0
            return results
        finally:
            # Always release, even if a function errored mid-sweep — otherwise
            # the lock leaks until the connection is recycled (max_idle=30s),
            # silently skipping cleanup on every machine in the meantime.
            cur.execute("SELECT pg_advisory_unlock(%s)", (_CLEANUP_LOCK_KEY,))


async def run_cleanup_once() -> None:
    """Run all retention cleanups once. Never raises (fail-open)."""
    try:
        pool = await get_pool()
        if pool is None:
            return  # no DATABASE_URL (dev/test) — nothing to clean
        results = await run_db(_sync_run_cleanup, pool)
        if results is None:
            logger.debug("cleanup: skipped — another machine holds the lock")
            return
        deleted = {k: v for k, v in results.items() if v}
        if deleted:
            logger.info("cleanup: deleted %s", deleted)
        else:
            logger.debug("cleanup: nothing to delete")
    except Exception:  # noqa: BLE001 — a retention sweep must never crash the app
        logger.warning("cleanup: sweep failed (swallowed)", exc_info=True)


async def cleanup_loop() -> None:
    """Background loop: sweep, then sleep. Cancelled on app shutdown."""
    logger.info(
        "cleanup loop started (interval=%ss, env=%s)",
        CLEANUP_INTERVAL_SECONDS,
        settings.environment,
    )
    try:
        while True:
            await run_cleanup_once()
            await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
    except asyncio.CancelledError:
        logger.info("cleanup loop stopped")
        raise
