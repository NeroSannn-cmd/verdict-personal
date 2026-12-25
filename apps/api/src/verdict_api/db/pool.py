"""Shared sync psycopg connection pool, queried via asyncio.to_thread.

Rationale: psycopg's AsyncConnectionPool refuses to run on Windows'
ProactorEventLoop, and uvicorn creates its loop before we can swap the policy.
Using the sync pool + asyncio.to_thread is event-loop-agnostic and portable.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from psycopg_pool import ConnectionPool

from verdict_api.config import settings

logger = logging.getLogger("verdict.db")

_pool: ConnectionPool | None = None
_pool_init_lock = asyncio.Lock()


def _dsn_fingerprint(dsn: str) -> str:
    """Return ``host[:port]/dbname`` for the DSN with credentials stripped.

    Logged once at pool-open so a DATABASE_URL divergence between the web
    Worker and this API — the 2026-05-31 split-DB ~10h outage class, where
    the two services silently pointed at different Neon branches and
    ``/reports`` came back empty for days before anyone noticed — is visible
    as a single grep-able line in ``fly logs`` (and comparable against the
    web Worker's own startup fingerprint), instead of surfacing only as a
    confusing "my analyses vanished" user report later.

    NEVER includes userinfo: ``urlsplit().hostname`` deliberately excludes
    the ``user:password@`` segment, and we read only ``hostname`` / ``port``
    / ``path`` — so the password can never reach a log line even if the DSN
    is malformed. The Neon endpoint id (e.g. ``ep-…-amlqfmjc``) embedded in
    the host IS the fingerprint we want: it's exactly what differs between
    the prod branch and a dev/copy-on-write branch, and it is not a secret
    (it's a public DNS name).

    Critically, we ONLY emit a fingerprint when the parse produced a real
    ``hostname`` (an authority component was present). A URL with no authority
    — e.g. ``x:secret@/`` (no ``//``) — parses ``secret@/`` into ``path``, so
    echoing the path there WOULD leak the password. Gating on ``hostname``
    closes that hole: a genuine ``scheme://user:pass@host/db`` DSN always has
    a hostname and keeps the password out of the path.
    """
    try:
        parts = urlsplit(dsn)
        # No authority => nothing in this parse is trustworthy (userinfo may
        # have spilled into the path). Refuse rather than risk leaking it.
        if not parts.hostname:
            return "?/?"
        port = f":{parts.port}" if parts.port else ""
        db = parts.path.lstrip("/") or "?"
        return f"{parts.hostname}{port}/{db}"
    except Exception:  # noqa: BLE001 — a log helper must never raise.
        return "?/?"


def _construct() -> ConnectionPool:
    dsn = settings.database_url
    assert dsn, "database_url must be set before constructing the pool"
    # max_idle=30s aggressively recycles connections so we don't hand back a
    # socket Neon has already closed. The per-query retry in reports.py covers
    # the remaining race where Neon closes between check-out and query-execute.
    # connect_timeout=5: bounds the worst-case socket-establish time. Without
    # this, psycopg inherits libpq's OS-level default (~21s on Linux). That
    # default interacts badly with two failure modes that matter at user scale:
    #   1. Neon cold-start collision under a Fly auto-suspend wake — the
    #      probe_pool() lifespan call could stall longer than the Fly
    #      grace_period and flap the deploy under HA (Agent 2 audit
    #      2026-05-22 finding).
    #   2. A request path that opens a fresh connection (e.g. quota bump in
    #      users.py) parking a worker thread for 21s if Neon is mid-failover,
    #      starving the other concurrent users on the same machine.
    # 5s is generous against Neon's median wake (~hundreds of ms) and tight
    # enough that a real outage surfaces fast.
    #
    # Pool sizing (2026-05-30 — multi-user readiness):
    #   max_size=16 per machine × 2 Fly machines = 32 concurrent DB ops in
    #   the cluster. /v1/analyze fans out: cache lookup + quota bump (advisory
    #   xact lock) + analysis row insert + ratelimit bucket bump. With the old
    #   max_size=4, the SECOND concurrent paying user could already be
    #   waiting on pool.connection() while the FIRST held a connection across
    #   the advisory-lock window inside _sync_bump_quota — completely below
    #   any reasonable beta threshold.
    #   Neon Launch tier allows ~10k connections cluster-wide so 32 leaves
    #   massive headroom. Pool sits idle under no load (max_idle=30s) so
    #   the warmup tax is only paid during real traffic.
    #
    #   min_size=2: keeps two sockets hot per machine so the FIRST request
    #   after Fly wakes the machine doesn't pay the full Neon TLS+handshake
    #   cost (~150-300ms) before bump_quota lands. With min_size=0 the
    #   credential-drift incident on 2026-05-29 (stale Fly DATABASE_URL)
    #   surfaced only on the first user request rather than at boot —
    #   probe_pool() now opens at least one socket immediately, but
    #   min_size=2 gives a second hot connection so a single bad socket
    #   doesn't serialise every incoming request behind a reconnect.
    pool = ConnectionPool(
        conninfo=dsn,
        min_size=2,
        max_size=16,
        open=True,
        max_idle=30.0,
        kwargs={"autocommit": True, "connect_timeout": 5},
    )
    logger.info(
        "db pool opened (min=2 max=16, sync+to_thread) target=%s",
        _dsn_fingerprint(dsn),
    )
    return pool


async def get_pool() -> ConnectionPool | None:
    """Return the process-wide pool, constructing it on first call.

    Returns None if DATABASE_URL is unset.
    """
    global _pool
    if _pool is not None:
        return _pool
    if not settings.database_url:
        return None
    async with _pool_init_lock:
        if _pool is None:
            # ConnectionPool constructor touches sockets; run in thread.
            _pool = await asyncio.to_thread(_construct)
    return _pool


async def run_db[T](fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a blocking DB callable on a worker thread."""
    return await asyncio.to_thread(fn, *args, **kwargs)


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None
        logger.info("db pool closed")


async def probe_pool() -> tuple[bool, str | None]:
    """Genuinely validate the pool by executing ``SELECT 1``.

    The plain ``get_pool()`` warm-up in ``main.lifespan`` constructed the
    pool but did NOT execute a query — psycopg's ``ConnectionPool(open=True,
    min_size=0)`` opens the pool object without touching a socket, so the
    constructor succeeds even when the DSN's credentials are wrong. The
    2026-05-20 Fly outage burned through 30+ minutes of debugging exactly
    because the "warm-up complete" log line was misleadingly green for the
    entire broken-credentials window — every request later timed out in
    ``bump_quota`` with ``PoolTimeout`` masking an underlying
    ``password authentication failed for user 'neondb_owner'``.

    This probe forces a real DB round-trip on startup so credential drift
    surfaces in ONE specific log line at boot, not in a cascade of opaque
    failures on the first user request. Returns
    ``(True, None)`` on success or ``(False, error_class_name)`` on
    failure — caller logs accordingly. Does NOT raise: a transient Neon
    blip at deploy time must not exit the app process (lazy reinit will
    pick it up on first request), but it MUST log loudly enough that
    on-call sees the truth in ``fly logs``.

    Multi-user durability: every paying user's first request after a
    boot-time pool failure pays the reconnect cost. With this probe, the
    on-call knows that BEFORE the first user complains. Pre-probe, the
    misleadingly-green log made post-mortems start from the wrong
    hypothesis. F19 (med severity) closed 2026-05-22.
    """
    pool = await get_pool()
    if pool is None:
        # DATABASE_URL unset — distinct case from probe failure. The
        # caller (main.lifespan) treats this as info, not warning.
        return True, None

    def _probe() -> None:
        with pool.connection() as conn, conn.cursor() as cur:
            cur.execute("SELECT 1")
            row = cur.fetchone()
            if row is None or row[0] != 1:
                raise RuntimeError(f"unexpected SELECT 1 result: {row!r}")

    try:
        await run_db(_probe)
    except Exception as e:  # noqa: BLE001
        # Surface only the class name — never the message, which on
        # psycopg can include the connection string fragment.
        return False, e.__class__.__name__
    return True, None
