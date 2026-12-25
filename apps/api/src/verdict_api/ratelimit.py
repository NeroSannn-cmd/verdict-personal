"""In-memory sliding-window rate limit for ``POST /v1/analyze``.

A brake on a runaway script, and on model spend when an API key is set. Keyed
on the peer address only: ``X-Forwarded-For`` is client-supplied and ignored.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass
from typing import Final

from fastapi import HTTPException, Request, status

logger = logging.getLogger("verdict.ratelimit")

DEFAULT_MAX_REQUESTS: Final[int] = 30
DEFAULT_WINDOW_SECONDS: Final[int] = 60

# Soft cap on the keys dict. When crossed, sweep expired entries.
_KEY_GC_THRESHOLD: Final[int] = 10_000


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

    In-process, gated by an ``asyncio.Lock``; one uvicorn worker is assumed.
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


_analyze_limiter: SlidingWindowLimiter | None = None


def get_analyze_limiter() -> SlidingWindowLimiter:
    """Return the process-wide limiter, constructing it on first call."""
    global _analyze_limiter
    if _analyze_limiter is None:
        _analyze_limiter = SlidingWindowLimiter()
    return _analyze_limiter


def reset_analyze_limiter() -> None:
    """Test hook: drop the singleton so each test starts clean."""
    global _analyze_limiter
    _analyze_limiter = None


async def enforce_analyze_rate_limit(request: Request) -> None:
    """FastAPI dependency. Raises 429 with ``Retry-After`` on reject."""
    key = request.client.host[:64] if request.client else ""
    decision = await get_analyze_limiter().check(key)
    if not decision.allowed:
        logger.info("ratelimit: 429 retry_after=%ds", decision.retry_after_seconds)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate limit exceeded: slow down",
            headers={"Retry-After": str(decision.retry_after_seconds)},
        )
