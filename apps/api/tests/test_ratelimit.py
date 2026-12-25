"""Coverage for ``verdict_api.ratelimit``.

The limiter is the last cheap brake before #19's LLM chain runs up the
Anthropic bill on /v1/analyze. Test contract:

- Admits up to the cap inside the window.
- Rejects the (cap+1)-th request, populates ``retry_after_seconds``.
- Recovers once the window slides past the oldest entry.
- Per-key isolation (one noisy IP doesn't punish a quiet neighbour).
- Empty key admits (we can't 429 someone we can't identify).
- XFF trust is OFF by default (otherwise the limiter is a free bypass).
- The FastAPI dependency raises 429 with a Retry-After header.

Time is faked via ``time.monotonic`` monkeypatch — keeps tests deterministic
and fast, no sleeps.
"""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from verdict_api import ratelimit as ratelimit_module
from verdict_api.ratelimit import (
    DEFAULT_MAX_REQUESTS,
    DEFAULT_WINDOW_SECONDS,
    RateLimitDecision,
    SlidingWindowLimiter,
    _ip_for_log,
    _reset_daily_gc_counter,
    _should_run_daily_gc,
    bump_service_daily_ip,
    check_analyze_rate_limit,
    client_ip_for,
    enforce_analyze_rate_limit,
    get_analyze_limiter,
    reset_analyze_limiter,
)

# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #


class _FakeClock:
    """Mutable monotonic clock substitute. Tests advance it explicitly."""

    def __init__(self, start: float = 1_000_000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def fake_clock(monkeypatch):
    clock = _FakeClock()
    monkeypatch.setattr(ratelimit_module.time, "monotonic", clock)
    return clock


@pytest.fixture(autouse=True)
def _reset_singleton(monkeypatch):
    """Drop the process-wide limiter between tests so state doesn't leak, and
    force the shared-DB path OFF by default.

    ``check_analyze_rate_limit`` (and the dependency that calls it) now consult
    ``get_pool()`` first. We pin it to ``None`` here so the existing in-process
    dependency tests deterministically exercise the FALLBACK limiter regardless
    of whether the dev shell has DATABASE_URL set — no test ever touches a real
    Neon. DB-path tests re-override ``get_pool`` with a fake pool (the later
    ``monkeypatch.setattr`` wins; both revert at teardown)."""
    reset_analyze_limiter()
    _reset_daily_gc_counter()

    async def _no_pool():
        return None

    monkeypatch.setattr(ratelimit_module, "get_pool", _no_pool)
    yield
    reset_analyze_limiter()
    _reset_daily_gc_counter()


class _FakeClient:
    def __init__(self, host: str) -> None:
        self.host = host


class _FakeRequest:
    """Minimal stand-in for starlette.Request — only the bits the limiter touches."""

    def __init__(self, host: str | None, headers: dict[str, str] | None = None) -> None:
        self.client = _FakeClient(host) if host is not None else None
        self.headers = headers or {}


# --------------------------------------------------------------------------- #
# Construction / validation                                                   #
# --------------------------------------------------------------------------- #


def test_constructor_rejects_nonpositive_max_requests():
    with pytest.raises(ValueError):
        SlidingWindowLimiter(max_requests=0)
    with pytest.raises(ValueError):
        SlidingWindowLimiter(max_requests=-1)


def test_constructor_rejects_nonpositive_window():
    with pytest.raises(ValueError):
        SlidingWindowLimiter(window_seconds=0)
    with pytest.raises(ValueError):
        SlidingWindowLimiter(window_seconds=-1)


def test_defaults_match_documented_values():
    assert DEFAULT_MAX_REQUESTS == 30
    assert DEFAULT_WINDOW_SECONDS == 60


# --------------------------------------------------------------------------- #
# Core admit / reject / recover                                               #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_admits_up_to_cap(fake_clock):
    limiter = SlidingWindowLimiter(max_requests=3, window_seconds=60)
    decisions = []
    for _ in range(3):
        decisions.append(await limiter.check("203.0.113.7"))
    assert all(d.allowed for d in decisions)
    # Remaining counts down: 2, 1, 0.
    assert [d.remaining for d in decisions] == [2, 1, 0]


@pytest.mark.asyncio
async def test_rejects_request_over_cap(fake_clock):
    limiter = SlidingWindowLimiter(max_requests=2, window_seconds=60)
    await limiter.check("ip-a")
    await limiter.check("ip-a")
    rejected = await limiter.check("ip-a")
    assert rejected.allowed is False
    assert rejected.remaining == 0
    # Retry-after should be close to the window since all entries are fresh.
    assert 55 <= rejected.retry_after_seconds <= 61


@pytest.mark.asyncio
async def test_window_recovers_after_slide(fake_clock):
    limiter = SlidingWindowLimiter(max_requests=2, window_seconds=10)
    await limiter.check("ip-a")
    await limiter.check("ip-a")
    rejected = await limiter.check("ip-a")
    assert not rejected.allowed

    # Slide past the window — all entries expire.
    fake_clock.advance(11)
    after_slide = await limiter.check("ip-a")
    assert after_slide.allowed
    assert after_slide.remaining == 1  # this request consumed 1 of 2


@pytest.mark.asyncio
async def test_partial_window_slide(fake_clock):
    """Only one entry slides out — bucket is at cap-1, so one admit succeeds."""
    limiter = SlidingWindowLimiter(max_requests=2, window_seconds=10)
    await limiter.check("ip-a")  # t=0
    fake_clock.advance(6)
    await limiter.check("ip-a")  # t=6
    rejected = await limiter.check("ip-a")  # t=6, full
    assert not rejected.allowed
    fake_clock.advance(5)  # t=11, t=0 entry expired
    admitted = await limiter.check("ip-a")  # bucket: [t=6, t=11], full
    assert admitted.allowed


# --------------------------------------------------------------------------- #
# Per-key isolation                                                           #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_keys_are_isolated(fake_clock):
    """One noisy IP must not punish a quiet neighbour."""
    limiter = SlidingWindowLimiter(max_requests=1, window_seconds=60)
    a1 = await limiter.check("ip-a")
    a2 = await limiter.check("ip-a")
    assert a1.allowed and not a2.allowed

    # Different key — still admitted up to its own cap.
    b1 = await limiter.check("ip-b")
    assert b1.allowed


# --------------------------------------------------------------------------- #
# Empty-key path                                                              #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_empty_key_is_admitted_with_no_state_change(fake_clock):
    limiter = SlidingWindowLimiter(max_requests=1, window_seconds=60)
    d = await limiter.check("")
    assert d.allowed
    # snapshot must not grow — the empty key is never indexed.
    assert "" not in limiter.snapshot()


# --------------------------------------------------------------------------- #
# Retry-after arithmetic                                                      #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_retry_after_shrinks_as_time_passes(fake_clock):
    limiter = SlidingWindowLimiter(max_requests=1, window_seconds=60)
    await limiter.check("ip-a")  # t=0
    r1 = await limiter.check("ip-a")  # t=0
    assert r1.retry_after_seconds >= 60

    fake_clock.advance(30)
    r2 = await limiter.check("ip-a")  # t=30
    assert r1.retry_after_seconds > r2.retry_after_seconds
    assert r2.retry_after_seconds >= 1


# --------------------------------------------------------------------------- #
# GC — eviction of stale keys                                                 #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_gc_evicts_keys_with_fully_expired_deques(fake_clock, monkeypatch):
    """Force GC by lowering the threshold and confirming stale keys are dropped."""
    monkeypatch.setattr(ratelimit_module, "_KEY_GC_THRESHOLD", 3)
    limiter = SlidingWindowLimiter(max_requests=1, window_seconds=10)

    for ip in ("a", "b", "c"):
        await limiter.check(ip)

    # All three keys present.
    assert set(limiter.snapshot().keys()) == {"a", "b", "c"}

    fake_clock.advance(11)  # everything expires

    # New key triggers GC (>3 keys after insertion).
    await limiter.check("d")
    snap = limiter.snapshot()
    # Stale a/b/c gone, fresh d remains.
    assert "d" in snap
    assert {"a", "b", "c"}.isdisjoint(snap.keys())


# --------------------------------------------------------------------------- #
# client_ip_for                                                               #
# --------------------------------------------------------------------------- #


def test_client_ip_uses_request_client_by_default():
    req = _FakeRequest(host="198.51.100.5", headers={"x-forwarded-for": "10.0.0.1"})
    # trust off by default — must NOT pick up XFF.
    assert client_ip_for(req) == "198.51.100.5"


def test_client_ip_honours_xff_first_hop_when_trusted():
    req = _FakeRequest(
        host="10.0.0.99",
        headers={"x-forwarded-for": "203.0.113.7, 198.51.100.1"},
    )
    assert client_ip_for(req, trust_proxy_headers=True) == "203.0.113.7"


def test_client_ip_falls_back_to_peer_when_xff_empty():
    req = _FakeRequest(host="198.51.100.5", headers={"x-forwarded-for": "  "})
    assert client_ip_for(req, trust_proxy_headers=True) == "198.51.100.5"


def test_client_ip_caps_length_defensively():
    huge = "a" * 500
    req = _FakeRequest(host=huge)
    out = client_ip_for(req)
    assert len(out) <= 64


def test_client_ip_returns_empty_when_no_source():
    req = _FakeRequest(host=None, headers={})
    assert client_ip_for(req) == ""


# --------------------------------------------------------------------------- #
# _ip_for_log — PII truncation                                                #
# --------------------------------------------------------------------------- #


def test_log_truncation_ipv4_to_slash_24():
    assert _ip_for_log("203.0.113.7") == "203.0.113.0/24"


def test_log_truncation_ipv6_to_slash_48():
    assert _ip_for_log("2001:db8:1234:5678::1") == "2001:db8:1234::/48"


def test_log_truncation_empty():
    assert _ip_for_log("") == "?"


def test_log_truncation_garbage_still_bounded():
    # Not a valid IP — still must not leak more than a fragment.
    out = _ip_for_log("totally-not-an-ip")
    assert len(out) <= 16


# --------------------------------------------------------------------------- #
# Process-wide singleton                                                      #
# --------------------------------------------------------------------------- #


def test_get_analyze_limiter_is_singleton():
    a = get_analyze_limiter()
    b = get_analyze_limiter()
    assert a is b


def test_reset_analyze_limiter_clears_singleton():
    a = get_analyze_limiter()
    reset_analyze_limiter()
    b = get_analyze_limiter()
    assert a is not b


# --------------------------------------------------------------------------- #
# FastAPI dependency                                                          #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_dependency_admits_when_under_cap(fake_clock):
    req = _FakeRequest(host="198.51.100.5")
    # Should not raise.
    await enforce_analyze_rate_limit(req)  # type: ignore[arg-type]


def _inject_singleton(max_requests: int, window_seconds: int = 60) -> None:
    """Replace the process-wide limiter with a tiny one for fast tests."""
    ratelimit_module._analyze_limiter = SlidingWindowLimiter(  # type: ignore[attr-defined]
        max_requests=max_requests,
        window_seconds=window_seconds,
    )


@pytest.mark.asyncio
async def test_dependency_raises_429_with_retry_after(fake_clock):
    # Tiny cap so the test only needs a couple of calls.
    _inject_singleton(max_requests=1)

    req = _FakeRequest(host="198.51.100.5")
    await enforce_analyze_rate_limit(req)  # type: ignore[arg-type]

    with pytest.raises(HTTPException) as exc:
        await enforce_analyze_rate_limit(req)  # type: ignore[arg-type]

    assert exc.value.status_code == 429
    assert "Retry-After" in (exc.value.headers or {})
    retry = int(exc.value.headers["Retry-After"])
    assert retry >= 1


@pytest.mark.asyncio
async def test_dependency_does_not_trust_xff_by_default(fake_clock):
    """Two peers behind the SAME proxy with DIFFERENT XFF must collide on the
    limiter (because we key on the peer IP, not the spoofable header).
    Documents the safe-by-default trust posture."""
    _inject_singleton(max_requests=1)

    proxy = "10.0.0.1"
    req_a = _FakeRequest(host=proxy, headers={"x-forwarded-for": "203.0.113.1"})
    req_b = _FakeRequest(host=proxy, headers={"x-forwarded-for": "203.0.113.2"})

    await enforce_analyze_rate_limit(req_a)  # type: ignore[arg-type]

    # Same peer IP → second request rejected, XFF ignored.
    with pytest.raises(HTTPException) as exc:
        await enforce_analyze_rate_limit(req_b)  # type: ignore[arg-type]
    assert exc.value.status_code == 429


@pytest.mark.asyncio
async def test_dependency_trusts_xff_in_production(fake_clock, monkeypatch):
    """In production we sit behind Fly's proxy → request.client.host is the
    proxy IP for every caller. The dependency MUST honour XFF first-hop in
    that mode, otherwise the per-IP limiter collapses to a global bucket
    (security audit 2026-05-17, High)."""
    from verdict_api import ratelimit as ratelimit_module_local

    monkeypatch.setattr(ratelimit_module_local.settings, "environment", "production")
    _inject_singleton(max_requests=1)

    proxy = "10.0.0.1"
    req_a = _FakeRequest(host=proxy, headers={"x-forwarded-for": "203.0.113.1"})
    req_b = _FakeRequest(host=proxy, headers={"x-forwarded-for": "203.0.113.2"})

    # Both behind the same Fly proxy IP but with distinct upstream clients —
    # both must be admitted under their own per-client bucket.
    await enforce_analyze_rate_limit(req_a)  # type: ignore[arg-type]
    await enforce_analyze_rate_limit(req_b)  # type: ignore[arg-type]

    # And same client repeats DO collide.
    with pytest.raises(HTTPException) as exc:
        await enforce_analyze_rate_limit(req_a)  # type: ignore[arg-type]
    assert exc.value.status_code == 429


# --------------------------------------------------------------------------- #
# RateLimitDecision dataclass surface                                         #
# --------------------------------------------------------------------------- #


def test_decision_is_frozen():
    d = RateLimitDecision(allowed=True, remaining=5, retry_after_seconds=0)
    # Frozen contract — exception type is impl-defined (FrozenInstanceError
    # for stdlib dataclasses, AttributeError for plain __slots__ classes,
    # ValidationError for pydantic). The promise we test is "cannot mutate",
    # not "raises a specific exception class".
    with pytest.raises(Exception):  # noqa: B017
        d.allowed = False  # type: ignore[misc]


# --------------------------------------------------------------------------- #
# Fake Neon pool — exercises the REAL _sync_db_* functions (incl. retry) over  #
# a stand-in that speaks the psycopg connection/cursor context-manager         #
# protocol. Stateful counters mimic the atomic UPSERT increment.               #
# --------------------------------------------------------------------------- #


class _FakeCursor:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool
        self._row: tuple | None = None

    def __enter__(self) -> _FakeCursor:
        return self

    def __exit__(self, *a) -> bool:
        return False

    def execute(self, sql: str, params: dict | None = None) -> None:
        self._pool.executed.append((sql, params))
        if "RETURNING" not in sql:
            self._row = None  # prune / global GC — no result row
            return
        key = params["key"] if params else "?"
        self._pool.counts[key] = self._pool.counts.get(key, 0) + 1
        if "GREATEST" in sql:  # minute check → (count, retry_after)
            self._row = (self._pool.counts[key], self._pool.retry_after)
        else:  # daily bump → (count,)
            self._row = (self._pool.counts[key],)

    def fetchone(self) -> tuple | None:
        return self._row


class _FakeConn:
    def __init__(self, pool: _FakePool) -> None:
        self._pool = pool

    def __enter__(self) -> _FakeConn:
        return self

    def __exit__(self, *a) -> bool:
        return False

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self._pool)


class _FakePool:
    """Minimal stand-in for psycopg ConnectionPool. ``fail_times`` simulates
    a Neon stale/closed socket on the first N ``connection()`` calls so the
    retry-once path can be exercised."""

    def __init__(self, retry_after: int = 42, fail_times: int = 0) -> None:
        self.counts: dict[str, int] = {}
        self.executed: list[tuple] = []
        self.retry_after = retry_after
        self.fail_times = fail_times
        self._fails = 0

    def connection(self) -> _FakeConn:
        if self._fails < self.fail_times:
            self._fails += 1
            raise RuntimeError("simulated stale connection")
        return _FakeConn(self)


def _use_pool(monkeypatch, pool) -> None:
    async def _ret():
        return pool

    monkeypatch.setattr(ratelimit_module, "get_pool", _ret)


# --------------------------------------------------------------------------- #
# check_analyze_rate_limit — DB-backed shared minute counter (FIX #1)         #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_db_minute_admits_then_rejects_over_cap(monkeypatch):
    pool = _FakePool(retry_after=37)
    _use_pool(monkeypatch, pool)
    key = "analyze:203.0.113.9"
    d1 = await check_analyze_rate_limit(key, max_requests=2, window_seconds=60)
    d2 = await check_analyze_rate_limit(key, max_requests=2, window_seconds=60)
    d3 = await check_analyze_rate_limit(key, max_requests=2, window_seconds=60)
    assert d1.allowed and d2.allowed
    assert d3.allowed is False
    assert d3.retry_after_seconds == 37  # surfaced from SQL RETURNING
    assert d3.remaining == 0


@pytest.mark.asyncio
async def test_db_minute_empty_key_admits_without_touching_pool(monkeypatch):
    pool = _FakePool()
    _use_pool(monkeypatch, pool)
    d = await check_analyze_rate_limit("", max_requests=1)
    assert d.allowed
    assert pool.executed == []  # never hit the DB


@pytest.mark.asyncio
async def test_db_minute_falls_back_to_in_process_when_no_pool(fake_clock):
    # autouse fixture already pins get_pool→None. The fallback uses the
    # process-wide singleton (default cap), so inject a tiny one to assert the
    # brake still bites on the same key.
    _inject_singleton(max_requests=1)
    d1 = await check_analyze_rate_limit("analyze:a")
    d2 = await check_analyze_rate_limit("analyze:a")
    assert d1.allowed and not d2.allowed


@pytest.mark.asyncio
async def test_db_minute_falls_back_on_db_error(fake_clock, monkeypatch):
    # connection() always raises → both retries exhaust → fall back in-process.
    _inject_singleton(max_requests=1)
    pool = _FakePool(fail_times=99)
    _use_pool(monkeypatch, pool)
    d1 = await check_analyze_rate_limit("analyze:b")
    d2 = await check_analyze_rate_limit("analyze:b")
    # In-process fallback still brakes: first admit, second reject.
    assert d1.allowed and not d2.allowed


@pytest.mark.asyncio
async def test_db_minute_retries_once_on_stale_connection(monkeypatch):
    pool = _FakePool(fail_times=1)  # first connection() raises, retry succeeds
    _use_pool(monkeypatch, pool)
    d = await check_analyze_rate_limit("analyze:c", max_requests=5)
    assert d.allowed
    assert pool.counts["analyze:c"] == 1  # counted EXACTLY once despite retry


# --------------------------------------------------------------------------- #
# bump_service_daily_ip — per-IP daily ceiling for the service path (FIX #2)  #
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_service_daily_admits_under_cap_then_rejects(monkeypatch):
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 2)
    pool = _FakePool()
    _use_pool(monkeypatch, pool)
    a1 = await bump_service_daily_ip("203.0.113.50")
    a2 = await bump_service_daily_ip("203.0.113.50")
    a3 = await bump_service_daily_ip("203.0.113.50")
    assert a1 == (True, 1)
    assert a2 == (True, 2)
    assert a3 == (False, 3)  # 3rd exceeds cap of 2
    # Key is namespaced svc:<ip>.
    assert pool.counts["svc:203.0.113.50"] == 3


@pytest.mark.asyncio
async def test_service_daily_prunes_prior_day_rows_per_key(monkeypatch):
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 10)
    pool = _FakePool()
    _use_pool(monkeypatch, pool)
    await bump_service_daily_ip("198.51.100.7")
    # The per-key prune DELETE must have run alongside the bump.
    assert any(
        "DELETE FROM analyze_daily_counters" in sql and params == {"key": "svc:198.51.100.7"}
        for sql, params in pool.executed
    )


@pytest.mark.asyncio
async def test_service_daily_cap_disabled_is_failopen_noop(monkeypatch):
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 0)
    pool = _FakePool()
    _use_pool(monkeypatch, pool)
    assert await bump_service_daily_ip("203.0.113.1") == (True, 0)
    assert pool.executed == []  # disabled → never touch DB


@pytest.mark.asyncio
async def test_service_daily_empty_ip_admits(monkeypatch):
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 1)
    pool = _FakePool()
    _use_pool(monkeypatch, pool)
    assert await bump_service_daily_ip("") == (True, 0)
    assert pool.executed == []


@pytest.mark.asyncio
async def test_service_daily_fail_open_when_no_pool(monkeypatch):
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 1)
    # autouse already pins get_pool→None.
    assert await bump_service_daily_ip("203.0.113.2") == (True, 0)


@pytest.mark.asyncio
async def test_service_daily_fail_open_on_db_error(monkeypatch):
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 1)
    pool = _FakePool(fail_times=99)  # always raises → fail-open
    _use_pool(monkeypatch, pool)
    assert await bump_service_daily_ip("203.0.113.3") == (True, 0)


# --------------------------------------------------------------------------- #
# Daily GC cadence                                                            #
# --------------------------------------------------------------------------- #


def test_should_run_daily_gc_fires_every_n(monkeypatch):
    monkeypatch.setattr(ratelimit_module, "_DAILY_GC_EVERY", 3)
    _reset_daily_gc_counter()
    assert _should_run_daily_gc() is False  # 1
    assert _should_run_daily_gc() is False  # 2
    assert _should_run_daily_gc() is True  # 3 → fires + resets
    assert _should_run_daily_gc() is False  # 1 again


@pytest.mark.asyncio
async def test_service_daily_global_gc_runs_on_cadence(monkeypatch):
    monkeypatch.setattr(ratelimit_module, "_DAILY_GC_EVERY", 1)  # GC every bump
    monkeypatch.setattr(ratelimit_module.settings, "analyze_service_daily_ip_cap", 10)
    _reset_daily_gc_counter()
    pool = _FakePool()
    _use_pool(monkeypatch, pool)
    await bump_service_daily_ip("203.0.113.4")
    # The global sweep (day < CURRENT_DATE - 1) must have executed.
    assert any("WHERE day < CURRENT_DATE - 1" in sql for sql, _ in pool.executed)
