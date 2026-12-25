"""Per-IP sliding-window rate limiter for /v1/analyze.

Built primarily as a **billing tripwire** for #19 — once the LLM chain lands
on /v1/analyze, an attacker who knows the auth token (or a customer with a
buggy retry loop) can run up the Anthropic bill in seconds. A per-IP rate
limit is the last cheap brake before that money leaves the building.

Algorithm: classic sliding-window counter. For each key we keep a deque of
request timestamps inside the window. ``check()`` drops timestamps older
than ``now - window_seconds`` off the left, then admits or rejects based on
deque length vs. ``max_requests``. Worst-case work per check is bounded by
``max_requests`` (the deque can never grow longer than that).

Cross-machine sharing (pentest F1 fix, 2026-06-04)
--------------------------------------------------
The live ``/v1/analyze`` limiter is **Neon-backed** so the cap is shared
across all Fly machines. We run 2 machines (``fly.toml`` auto-start) and were
about to add more; a purely in-process counter meant the effective cluster
limit was ``machines × 30/min`` (≈2× loose today, and growing with every
machine added) — exactly the "rate limiting for unexpected mass analysis" gap
the pentest flagged (F1, HIGH). The shared counter lives in the
``rate_limit_buckets`` table (migration 007 — same atomic
``INSERT … ON CONFLICT DO UPDATE`` sliding-minute idiom the Stripe-checkout
limiter already uses), namespaced ``analyze:<ip>`` alongside ``checkout:<user>``.
Its retention is already operationalised by ``cleanup_rate_limit_buckets()``
+ the external cron (``apps/web/app/api/cron/cleanup``), so no new sweep is
introduced.

The in-process :class:`SlidingWindowLimiter` below is **retained as the
graceful-degradation fallback**: if the DB pool is unavailable (DATABASE_URL
unset in a testbed) or a query errors, the limiter falls back to per-machine
in-process counting — still a real brake (never worse than the pre-fix
behaviour), just not cluster-shared for the duration of the outage. So the
limiter is strictly tighter than before when the DB is up and no looser than
before when it is down.

Concurrency: an ``asyncio.Lock`` per limiter protects the keys dict. Verdict
serves on uvicorn single-process so loop-level locking is sufficient. The
lock window is microseconds — deque pop+append only. The DB path needs no
app-level lock — the atomic UPSERT serialises on the row in Postgres.

Eviction: keys whose deque is empty after expiry are GC-ed when the dict
grows past ``_KEY_GC_THRESHOLD``. This caps memory at O(distinct_active_ips)
+ a soft headroom instead of O(distinct_ever_seen).

Trust posture for client IP:
- Default: ``request.client.host`` (immediate peer). Safe behind no proxy.
- ``trust_proxy_headers=True``: honour first hop of ``X-Forwarded-For``.
  Only enable this when the API is behind a proxy you control (Fly proxy,
  Cloudflare). Trusting XFF without that is a free bypass — any client
  spoofs the header to dodge the limiter.

Logs at ``info`` on a reject (rate-limit events are operationally interesting
but not errors). Sensitive: the client IP IS logged on reject — necessary
for ops triage. Truncated to /24 to keep PII footprint minimal.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass
from typing import Final

from fastapi import HTTPException, Request, status

from verdict_api.config import settings
from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.ratelimit")


# --------------------------------------------------------------------------- #
# Tunables                                                                    #
# --------------------------------------------------------------------------- #


# Default: 30 req/min/IP. Headroom for a human analyst on the dashboard
# clicking around + a customer's CI pipeline submitting samples sequentially,
# tight enough that a runaway loop trips it within seconds.
DEFAULT_MAX_REQUESTS: Final[int] = 30
DEFAULT_WINDOW_SECONDS: Final[int] = 60

# Soft cap on the keys dict. When we cross this, sweep empty entries. Picked
# so a healthy cluster of analysts (≤ ~5k distinct IPs/day) never triggers
# the sweep, but a probe/scan that touches 100k IPs doesn't OOM us.
_KEY_GC_THRESHOLD: Final[int] = 10_000

# When the limiter's pool is None (testbed: env var unset), it admits
# everything. We log a one-time warning at construction so the operator
# notices in deploy logs.
_NOOP_WARNING_EMITTED = False


# --------------------------------------------------------------------------- #
# Decision shape                                                              #
# --------------------------------------------------------------------------- #


@dataclass(slots=True, frozen=True)
class RateLimitDecision:
    """One pass through the limiter.

    ``retry_after_seconds`` is rounded up; it's the wait time after which the
    NEXT request would succeed assuming no further traffic from this key.
    Surfaced as the ``Retry-After`` header on a 429.
    """

    allowed: bool
    remaining: int
    retry_after_seconds: int


# --------------------------------------------------------------------------- #
# Limiter                                                                     #
# --------------------------------------------------------------------------- #


class SlidingWindowLimiter:
    """Per-key sliding-window-counter limiter.

    Not goroutine-safe across processes. Designed for single-uvicorn-worker
    deploys, gated by an ``asyncio.Lock``.
    """

    __slots__ = ("max_requests", "window_seconds", "_keys", "_lock")

    def __init__(
        self,
        max_requests: int = DEFAULT_MAX_REQUESTS,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
    ) -> None:
        if max_requests <= 0:
            raise ValueError("max_requests must be > 0")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._keys: dict[str, deque[float]] = {}
        self._lock = asyncio.Lock()

    async def check(self, key: str) -> RateLimitDecision:
        """Admit-or-reject one request keyed on ``key`` (typically client IP).

        Atomically appends ``now`` to the per-key deque on admit. The deque
        is bounded to ``max_requests`` entries by construction (we reject
        before appending past the cap).
        """
        if not key:
            # An empty key means we couldn't identify the client — admit but
            # log. Returning 429 on every unidentifiable peer is a worse DoS
            # than the one we're defending against.
            logger.debug("ratelimit.check: empty key, admitting")
            return RateLimitDecision(
                allowed=True,
                remaining=self.max_requests,
                retry_after_seconds=0,
            )

        now = time.monotonic()
        cutoff = now - self.window_seconds

        async with self._lock:
            bucket = self._keys.get(key)
            if bucket is None:
                bucket = deque()
                self._keys[key] = bucket
            # Pop expired entries off the left. Bounded by max_requests.
            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            if len(bucket) >= self.max_requests:
                oldest = bucket[0]
                # Time until oldest entry slides out → next admission opens.
                retry = max(1, int(self.window_seconds - (now - oldest)) + 1)
                return RateLimitDecision(
                    allowed=False,
                    remaining=0,
                    retry_after_seconds=retry,
                )

            bucket.append(now)
            remaining = self.max_requests - len(bucket)

            # Opportunistic eviction. O(n) sweep, runs at most once per
            # _KEY_GC_THRESHOLD-sized growth — amortised O(1) per check.
            if len(self._keys) > _KEY_GC_THRESHOLD:
                self._gc(cutoff)

        return RateLimitDecision(allowed=True, remaining=remaining, retry_after_seconds=0)

    def _gc(self, cutoff: float) -> None:
        """Drop keys whose entire deque has expired. Caller holds the lock."""
        stale = [k for k, dq in self._keys.items() if not dq or dq[-1] < cutoff]
        for k in stale:
            self._keys.pop(k, None)
        logger.debug("ratelimit.gc: swept %d stale keys, %d remain", len(stale), len(self._keys))

    def snapshot(self) -> dict[str, int]:
        """Test/ops introspection: current per-key request counts.

        NOT thread-safe vs concurrent ``check()`` — call from a quiescent
        state (tests) or accept point-in-time fuzz (ops debug).
        """
        return {k: len(dq) for k, dq in self._keys.items()}


# --------------------------------------------------------------------------- #
# Process-wide limiter for /v1/analyze                                        #
# --------------------------------------------------------------------------- #


_analyze_limiter: SlidingWindowLimiter | None = None


def get_analyze_limiter() -> SlidingWindowLimiter:
    """Return the process-wide limiter, constructing it on first call.

    A module-level singleton (vs. an attribute on ``app.state``) keeps tests
    able to reset it cheaply via ``reset_analyze_limiter()``.
    """
    global _analyze_limiter
    if _analyze_limiter is None:
        _analyze_limiter = SlidingWindowLimiter()
    return _analyze_limiter


def reset_analyze_limiter() -> None:
    """Test hook — drop the singleton so each test starts clean."""
    global _analyze_limiter
    _analyze_limiter = None


# --------------------------------------------------------------------------- #
# Neon-backed shared limiter (cross-machine) — the live path                  #
# --------------------------------------------------------------------------- #


# Sliding-minute counter in rate_limit_buckets (migration 007). Same atomic
# idiom as apps/web/app/api/checkout/route.ts: the window resets in-place when
# window_started_at falls outside the window, else count increments. RETURNING
# also computes retry-after (seconds until the current window expires) in SQL
# so we don't need a second round-trip or a client clock. ``make_interval``
# parameterises the window so this works for any window_seconds while matching
# the checkout limiter's 1-minute window for the default.
_DB_MINUTE_SQL = """
INSERT INTO rate_limit_buckets (bucket_key, count, window_started_at)
VALUES (%(key)s, 1, now())
ON CONFLICT (bucket_key) DO UPDATE SET
  count = CASE
    WHEN rate_limit_buckets.window_started_at < now() - make_interval(secs => %(window)s)
      THEN 1
    ELSE rate_limit_buckets.count + 1
  END,
  window_started_at = CASE
    WHEN rate_limit_buckets.window_started_at < now() - make_interval(secs => %(window)s)
      THEN now()
    ELSE rate_limit_buckets.window_started_at
  END
RETURNING
  count,
  GREATEST(1, CEIL(EXTRACT(EPOCH FROM
    (window_started_at + make_interval(secs => %(window)s) - now()))))::int AS retry_after
"""


def _sync_db_minute_check(
    pool, key: str, max_requests: int, window_seconds: int
) -> RateLimitDecision:
    """Atomic shared sliding-minute check against rate_limit_buckets.

    Autocommit pool → the single UPSERT is its own transaction and serialises
    on the row, so no app-level lock is needed. Retries ONCE on a stale/closed
    connection (Neon auto-suspend closes idle sockets — same idiom as
    db.users / db.cache). The UPSERT is a counter increment; a dead-on-arrival
    connection commits nothing, so re-running it counts the request exactly
    once.
    """
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(_DB_MINUTE_SQL, {"key": key, "window": window_seconds})
                row = cur.fetchone()
            count = int(row[0]) if row else 1
            retry_after = int(row[1]) if row and row[1] is not None else window_seconds
            allowed = count <= max_requests
            return RateLimitDecision(
                allowed=allowed,
                remaining=max(0, max_requests - count),
                retry_after_seconds=0 if allowed else max(1, retry_after),
            )
        except Exception as e:  # noqa: BLE001 — transient stale conn → retry once
            last_exc = e
    assert last_exc is not None
    raise last_exc


async def check_analyze_rate_limit(
    key: str,
    *,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> RateLimitDecision:
    """Shared (cross-machine) sliding-minute check, with in-process fallback.

    DB up   → authoritative cluster-wide counter (rate_limit_buckets).
    DB down / DATABASE_URL unset → per-machine in-process limiter (still a
    brake; never looser than the pre-F1 behaviour). Empty key admits.
    """
    if not key:
        return RateLimitDecision(allowed=True, remaining=max_requests, retry_after_seconds=0)
    pool = await get_pool()
    if pool is None:
        return await get_analyze_limiter().check(key)
    try:
        return await run_db(_sync_db_minute_check, pool, key, max_requests, window_seconds)
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "ratelimit: DB minute-check failed (%s); in-process fallback",
            e.__class__.__name__,
        )
        return await get_analyze_limiter().check(key)


# --------------------------------------------------------------------------- #
# Service-token per-IP daily ceiling (pentest F2)                             #
# --------------------------------------------------------------------------- #


# Atomic per-(IP, day) increment in analyze_daily_counters (migration 010).
_DB_DAILY_BUMP_SQL = """
INSERT INTO analyze_daily_counters (bucket_key, day, count)
VALUES (%(key)s, CURRENT_DATE, 1)
ON CONFLICT (bucket_key, day) DO UPDATE SET count = analyze_daily_counters.count + 1
RETURNING count
"""

# Keep one row per active key: drop this key's prior-day rows on write.
_DB_DAILY_PRUNE_KEY_SQL = (
    "DELETE FROM analyze_daily_counters WHERE bucket_key = %(key)s AND day < CURRENT_DATE"
)

# Opportunistic global sweep (idle keys never re-write, so they need a global
# GC). Mirrors cleanup_analyze_daily_counters() so the table stays bounded even
# if the external cleanup cron lapses.
_DB_DAILY_GC_SQL = "DELETE FROM analyze_daily_counters WHERE day < CURRENT_DATE - 1"

# Run the global sweep roughly every N service bumps — deterministic + testable,
# no external scheduler dependency.
_DAILY_GC_EVERY: Final[int] = 500
_daily_gc_counter = 0


def _should_run_daily_gc() -> bool:
    global _daily_gc_counter
    _daily_gc_counter += 1
    if _daily_gc_counter >= _DAILY_GC_EVERY:
        _daily_gc_counter = 0
        return True
    return False


def _reset_daily_gc_counter() -> None:
    """Test hook — reset the GC cadence counter between tests."""
    global _daily_gc_counter
    _daily_gc_counter = 0


def _sync_db_daily_bump(pool, key: str, do_gc: bool) -> int:
    """Atomically bump + return today's count for ``key``. Retries once on a
    stale connection (Neon auto-suspend). Per-key prune + optional global GC
    are best-effort cleanup, never block the count."""
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(_DB_DAILY_BUMP_SQL, {"key": key})
                row = cur.fetchone()
                count = int(row[0]) if row else 1
                cur.execute(_DB_DAILY_PRUNE_KEY_SQL, {"key": key})
                if do_gc:
                    cur.execute(_DB_DAILY_GC_SQL)
            return count
        except Exception as e:  # noqa: BLE001 — transient stale conn → retry once
            last_exc = e
    assert last_exc is not None
    raise last_exc


async def bump_service_daily_ip(ip: str) -> tuple[bool, int]:
    """Bump + check the per-source-IP daily fresh-analysis ceiling for the
    SERVICE-token path (pentest F2).

    Returns ``(allowed, count_after)``. ``allowed`` is False once the day's
    count for this IP exceeds ``settings.analyze_service_daily_ip_cap``.

    Fail-OPEN on DB-unavailable / cap-disabled / unidentifiable peer: the
    Anthropic workspace spend cap is the hard dollar backstop, and the
    per-minute limiter above still brakes the service path (in-process during a
    DB outage). Failing closed here would break the legit SIEM integrator on a
    transient Neon blip — the wrong trade for a defence-in-depth backstop.
    """
    cap = settings.analyze_service_daily_ip_cap
    if cap <= 0:
        return True, 0  # ceiling disabled (testbed escape hatch)
    if not ip:
        return True, 0  # can't key an unidentifiable peer; per-minute still applies
    pool = await get_pool()
    if pool is None:
        logger.warning("ratelimit: service daily cap — no DB pool; admit (fail-open)")
        return True, 0
    try:
        count = await run_db(_sync_db_daily_bump, pool, f"svc:{ip}", _should_run_daily_gc())
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "ratelimit: service daily cap DB error (%s); admit (fail-open)",
            e.__class__.__name__,
        )
        return True, 0
    return count <= cap, count


# --------------------------------------------------------------------------- #
# Client-IP extraction                                                        #
# --------------------------------------------------------------------------- #


def client_ip_for(request: Request, *, trust_proxy_headers: bool = False) -> str:
    """Resolve the client IP used as the rate-limit key.

    ``trust_proxy_headers`` defaults False — only flip when behind a known
    proxy (Fly proxy, Cloudflare). Trusting XFF in the open turns the
    limiter into a no-op for any peer that can set headers.

    When trust is on: take the FIRST hop of ``X-Forwarded-For`` (the
    original client per RFC 7239). Strip whitespace. Cap to 64 chars
    defensively. If empty/missing, fall back to ``request.client.host``.

    Returns "" when neither source yields anything — empty key triggers
    the admit-with-log path in ``check()``.
    """
    if trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            first = xff.split(",", 1)[0].strip()
            if first:
                # Defensive cap — XFF is client-supplied and could be huge.
                return first[:64]

    if request.client is not None and request.client.host:
        return request.client.host[:64]

    return ""


def _ip_for_log(ip: str) -> str:
    """Truncate IPv4 to /24 and IPv6 to /48 for log emission.

    The limiter logs an info-level line on every reject — useful for ops to
    spot abuse — but the full IP is PII under GDPR. /24 + /48 is the same
    granularity Cloudflare uses for analytics and matches our customer
    privacy posture (no per-individual tracking).
    """
    if not ip:
        return "?"
    if ":" in ip:
        # IPv6 — keep the first three hextets.
        parts = ip.split(":")
        return ":".join(parts[:3]) + "::/48"
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".0/24"
    return ip[:8] + "…"


# --------------------------------------------------------------------------- #
# FastAPI dependency — wire-up lands in commit 8                              #
# --------------------------------------------------------------------------- #


async def enforce_analyze_rate_limit(request: Request) -> None:
    """FastAPI dependency. Raises 429 with ``Retry-After`` on reject.

    Live path is the Neon-backed shared counter (cross-machine, pentest F1).
    Falls back to the in-process limiter when the DB pool is unavailable —
    see :func:`check_analyze_rate_limit`.
    """
    # In production we run behind Fly's edge proxy: request.client.host is
    # always the proxy IP, so trusting it would collapse every caller into
    # one shared bucket (security audit 2026-05-17, High). Fly sets
    # X-Forwarded-For with the real client as the first hop, so honour it
    # in prod. Outside prod we stay strict — XFF in the open is a bypass.
    trust_proxy = settings.environment == "production"
    key = client_ip_for(request, trust_proxy_headers=trust_proxy)
    # Namespace the bucket key so it coexists with checkout:<user> in the
    # shared rate_limit_buckets table (migration 007). Empty key (peer
    # unidentifiable) admits with a debug log inside the shared check.
    decision = await check_analyze_rate_limit(f"analyze:{key}" if key else "")

    if not decision.allowed:
        logger.info(
            "ratelimit: 429 client=%s retry_after=%ds",
            _ip_for_log(key),
            decision.retry_after_seconds,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate limit exceeded — slow down",
            headers={"Retry-After": str(decision.retry_after_seconds)},
        )


__all__ = [
    "DEFAULT_MAX_REQUESTS",
    "DEFAULT_WINDOW_SECONDS",
    "RateLimitDecision",
    "SlidingWindowLimiter",
    "bump_service_daily_ip",
    "check_analyze_rate_limit",
    "client_ip_for",
    "enforce_analyze_rate_limit",
    "get_analyze_limiter",
    "reset_analyze_limiter",
]
