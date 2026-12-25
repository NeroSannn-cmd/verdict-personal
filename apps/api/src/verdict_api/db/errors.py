"""Best-effort persistence of unhandled API errors to Neon for beta support.

When a request raises an unhandled exception (a 500), we persist a durable,
queryable record — independent of Fly log retention — so that when a beta
tester reports "it broke at 14:32" we can pull the exact failure by its
``error_id`` in seconds. See migration 011_error_events.sql for the table
and the privacy rationale.

Design invariants (all load-bearing):
  * Fires ONLY on the 500 path (the global Exception handler in main.py),
    never on the happy path or on normal 4xx.
  * Best-effort + fail-open: every failure mode (no DATABASE_URL, Neon down,
    table missing) is swallowed with a WARNING and the request still returns
    its 500. An observability sink must never become a new failure mode.
  * Stores no request body, no headers, no auth token, no user PII — only
    method, path, exception type, a truncated message, status, env, id.
"""

from __future__ import annotations

import logging

from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.db.errors")

# Exception messages are operator diagnostics; cap them so a pathological
# message can't bloat the row. Path is capped too (defence against a crafted
# long URL).
_MAX_MSG = 2000
_MAX_PATH = 500

_INSERT_SQL = """
INSERT INTO error_events
  (error_id, method, path, status, exc_type, exc_message, env)
VALUES
  (%(error_id)s, %(method)s, %(path)s, %(status)s, %(exc_type)s, %(exc_message)s, %(env)s)
ON CONFLICT (error_id) DO NOTHING
"""


def _sync_insert(pool, params: dict) -> None:
    # psycopg3 connection context commits on clean block exit.
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(_INSERT_SQL, params)


async def record_error_event(
    *,
    error_id: str,
    method: str,
    path: str,
    status: int,
    exc_type: str,
    exc_message: str,
    env: str,
) -> None:
    """Persist one error row. Never raises — all failures are swallowed."""
    try:
        pool = await get_pool()
        if pool is None:
            # No DATABASE_URL (dev/test) — nothing to persist to, not an error.
            return
        params = {
            "error_id": error_id,
            "method": method,
            "path": (path or "")[:_MAX_PATH],
            "status": status,
            "exc_type": exc_type,
            "exc_message": (exc_message or "")[:_MAX_MSG],
            "env": env,
        }
        await run_db(_sync_insert, pool, params)
    except Exception:  # noqa: BLE001 — sink must never raise into the handler
        logger.warning(
            "error sink: failed to persist error_event %s", error_id, exc_info=True
        )
