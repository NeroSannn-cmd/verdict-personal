"""Persistence for user "wrong verdict" feedback (P2 #13).

POST /v1/feedback writes one row here per submission. See
migration 013_verdict_feedback.sql for the table + privacy rationale.

Design invariants (mirroring db/reports.py + db/errors.py):
  * Sync psycopg over ``asyncio.to_thread`` (the pool refuses async on
    Windows' ProactorEventLoop — see db/pool.py).
  * Parameterised ``%(name)s`` dict-style queries ONLY. ``reason`` is
    untrusted free text and is NEVER interpolated into SQL.
  * The route is the validation boundary (sha256 shape, reason cap); this
    layer applies the SAME caps defensively so a future caller of
    ``record_feedback`` that skips the route can't store an oversized
    ``reason`` or an over-long ``submitted_by``.
  * Returns the new row id + created_at on success, ``None`` when there is
    no DATABASE_URL (dev/test) — the route turns that into an honest ack
    that says it was accepted-but-not-persisted, never a 500.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.db.feedback")

# Defence-in-depth caps. The route validates first; these are the last line
# before storage so a non-route caller can't bypass them.
_MAX_REASON = 2000
_MAX_SUBMITTED_BY = 256

_INSERT_SQL = """
INSERT INTO verdict_feedback
  (sha256, report_id, verdict_wrong, reason, submitted_by)
VALUES
  (%(sha256)s, %(report_id)s, %(verdict_wrong)s, %(reason)s, %(submitted_by)s)
RETURNING id, created_at
"""


def _sync_insert(pool, params: dict) -> dict[str, Any] | None:
    # autocommit pool (db/pool.py) — the INSERT commits on clean block exit.
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(_INSERT_SQL, params)
        row = cur.fetchone()
        if row is None:
            return None
        cols = [c.name for c in cur.description]
        return dict(zip(cols, row, strict=True))


async def record_feedback(
    *,
    sha256: str | None,
    report_id: int | None,
    verdict_wrong: bool,
    reason: str | None,
    submitted_by: str | None,
) -> dict[str, Any] | None:
    """Persist one verdict-feedback row.

    Returns ``{"id": int, "created_at": datetime}`` on success, or ``None`` when
    DATABASE_URL is unset (no DB to write to — the route still acks). Raises on a
    genuine DB error so the route can surface a 503-style "accepted but not
    stored" path rather than silently dropping feedback.
    """
    pool = await get_pool()
    if pool is None:
        return None

    params = {
        "sha256": sha256,
        "report_id": report_id,
        "verdict_wrong": verdict_wrong,
        # Defensive cap — the route already enforces <= _MAX_REASON, but never
        # trust a single layer with an untrusted string.
        "reason": (reason[:_MAX_REASON] if isinstance(reason, str) else None),
        "submitted_by": (
            submitted_by[:_MAX_SUBMITTED_BY] if isinstance(submitted_by, str) else None
        ),
    }
    result = await run_db(_sync_insert, pool, params)
    if result is not None and isinstance(result.get("created_at"), datetime):
        return result
    return result
