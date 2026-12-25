"""Coverage for the sliding-window dedup state machine.

The module holds `_BY_KEY` at module scope, so we reset it between tests
via an autouse fixture. We also monkeypatch `_now` to control the clock
without ever sleeping — tests stay fast and deterministic.
"""
from __future__ import annotations

import pytest

from verdict_api.config import settings
from verdict_api.correlation import dedup

# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

@pytest.fixture(autouse=True)
def _reset_state():
    """Every test starts with a fresh dedup table."""
    dedup._BY_KEY.clear()
    yield
    dedup._BY_KEY.clear()


class FakeClock:
    """Drop-in replacement for `dedup._now` that we can advance manually."""

    def __init__(self) -> None:
        self.t = 1_000_000.0  # arbitrary monotonic baseline

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


@pytest.fixture
def clock(monkeypatch):
    c = FakeClock()
    monkeypatch.setattr(dedup, "_now", c)
    return c


# --------------------------------------------------------------------------- #
# First call / subsequent calls within window
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_first_call_runs_and_count_is_zero(clock):
    run, suppressed = await dedup.should_run("victim-01", "203.0.113.10")
    assert run is True
    assert suppressed == 0


@pytest.mark.asyncio
async def test_second_call_same_key_within_window_is_suppressed(clock):
    await dedup.should_run("victim-01", "203.0.113.10")
    clock.advance(30)  # well within the 10-min window
    run, suppressed = await dedup.should_run("victim-01", "203.0.113.10")
    assert run is False
    assert suppressed == 1


@pytest.mark.asyncio
async def test_many_calls_same_key_suppressed_count_grows(clock):
    await dedup.should_run("victim-01", "203.0.113.10")
    for expected_suppressed in range(1, 6):
        clock.advance(10)
        run, suppressed = await dedup.should_run("victim-01", "203.0.113.10")
        assert run is False
        assert suppressed == expected_suppressed


# --------------------------------------------------------------------------- #
# Window expiry
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_call_after_window_expires_runs_again(clock):
    # Default window is 10 min = 600s. Jump just past it.
    await dedup.should_run("victim-01", "203.0.113.10")
    clock.advance(settings.correlation_dedup_minutes * 60 + 1)
    run, suppressed = await dedup.should_run("victim-01", "203.0.113.10")
    assert run is True
    assert suppressed == 0  # window reset


@pytest.mark.asyncio
async def test_call_just_inside_window_still_suppressed(clock):
    await dedup.should_run("victim-01", "203.0.113.10")
    clock.advance(settings.correlation_dedup_minutes * 60 - 1)
    run, _ = await dedup.should_run("victim-01", "203.0.113.10")
    assert run is False


# --------------------------------------------------------------------------- #
# Key independence
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_different_agents_same_srcip_are_independent(clock):
    run1, _ = await dedup.should_run("victim-01", "203.0.113.10")
    run2, _ = await dedup.should_run("victim-02", "203.0.113.10")
    assert run1 is True
    assert run2 is True  # different agent → different key


@pytest.mark.asyncio
async def test_same_agent_different_srcip_are_independent(clock):
    run1, _ = await dedup.should_run("victim-01", "203.0.113.10")
    run2, _ = await dedup.should_run("victim-01", "198.51.100.50")
    assert run1 is True
    assert run2 is True


# --------------------------------------------------------------------------- #
# No-key path
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_no_correlation_key_always_runs(clock):
    # When both agent_name and srcip are missing, dedup can't form a key.
    # Policy: always run, never dedup — treat as unique each time.
    for _ in range(3):
        run, suppressed = await dedup.should_run(None, None)
        assert run is True
        assert suppressed == 0
    # And state table remains empty (no null-key row polluting memory).
    assert len(dedup._BY_KEY) == 0


@pytest.mark.asyncio
async def test_partial_key_is_enough_to_dedup(clock):
    # Only srcip, no agent — still forms a key "|203.0.113.10".
    run1, _ = await dedup.should_run(None, "203.0.113.10")
    run2, suppressed = await dedup.should_run(None, "203.0.113.10")
    assert run1 is True
    assert run2 is False
    assert suppressed == 1


# --------------------------------------------------------------------------- #
# sweep()
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_sweep_evicts_stale_entries(clock):
    await dedup.should_run("a", "203.0.113.1")
    await dedup.should_run("b", "203.0.113.2")
    assert len(dedup._BY_KEY) == 2

    # Advance past the window; both should be stale.
    clock.advance(settings.correlation_dedup_minutes * 60 + 5)
    evicted = await dedup.sweep()
    assert evicted == 2
    assert len(dedup._BY_KEY) == 0


@pytest.mark.asyncio
async def test_sweep_keeps_fresh_entries(clock):
    await dedup.should_run("a", "203.0.113.1")
    clock.advance(30)
    await dedup.should_run("b", "203.0.113.2")
    # Only 30s elapsed — well inside the window.
    evicted = await dedup.sweep()
    assert evicted == 0
    assert len(dedup._BY_KEY) == 2


# --------------------------------------------------------------------------- #
# (agent, rule.groups) campaign-level dedup — TODO #16, added 2026-05-17
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_campaign_rotating_srcip_against_one_agent_dedups(clock):
    """A brute-force campaign that rotates source IPs against one host should
    collapse to one report. Same agent + same rule.groups, different srcip."""
    groups = ["authentication_failed", "syslog", "sshd"]
    run1, _ = await dedup.should_run("victim-01", "203.0.113.10", groups)
    assert run1 is True
    clock.advance(60)
    # Different source IP, same agent + groups → campaign key suppresses.
    run2, suppressed = await dedup.should_run("victim-01", "198.51.100.50", groups)
    assert run2 is False
    assert suppressed == 1


@pytest.mark.asyncio
async def test_campaign_different_agents_still_independent(clock):
    """Same groups, different agents → still two reports. Campaign key
    pins to the agent."""
    groups = ["authentication_failed", "syslog", "sshd"]
    run1, _ = await dedup.should_run("victim-01", "203.0.113.10", groups)
    run2, _ = await dedup.should_run("victim-02", "203.0.113.10", groups)
    assert run1 is True
    assert run2 is True


@pytest.mark.asyncio
async def test_campaign_key_canonicalises_group_order(clock):
    """rule.groups list order is incidental — `[a,b]` and `[b,a]` should
    share the campaign key."""
    await dedup.should_run("victim-01", "203.0.113.10", ["authentication_failed", "sshd"])
    clock.advance(60)
    run, _ = await dedup.should_run("victim-01", "198.51.100.50", ["sshd", "authentication_failed"])
    assert run is False


@pytest.mark.asyncio
async def test_no_groups_falls_back_to_ip_only_behaviour(clock):
    """When rule_groups is absent or empty, behaviour is exactly the pre-#16
    IP-only semantics — different srcip means independent reports."""
    run1, _ = await dedup.should_run("victim-01", "203.0.113.10", None)
    run2, _ = await dedup.should_run("victim-01", "198.51.100.50", None)
    assert run1 is True
    assert run2 is True  # without a groups key, the IP-key path is independent


@pytest.mark.asyncio
async def test_empty_groups_list_is_treated_as_no_groups(clock):
    """An empty list or a list of empty strings must not collapse unrelated
    alerts under one bogus campaign key."""
    run1, _ = await dedup.should_run("victim-01", "203.0.113.10", [])
    run2, _ = await dedup.should_run("victim-01", "198.51.100.50", ["", None])  # type: ignore[list-item]
    assert run1 is True
    assert run2 is True


@pytest.mark.asyncio
async def test_groups_dedup_window_expires_independently(clock):
    """Campaign-key window expires on its own timer — after it expires, a
    new alert with the same groups against the same agent runs again."""
    groups = ["authentication_failed", "sshd"]
    await dedup.should_run("victim-01", "203.0.113.10", groups)
    clock.advance(settings.correlation_dedup_minutes * 60 + 1)
    run, suppressed = await dedup.should_run("victim-01", "198.51.100.50", groups)
    assert run is True
    assert suppressed == 0


@pytest.mark.asyncio
async def test_ip_key_takes_precedence_for_suppressed_count(clock):
    """When both keys would suppress, the ip-key's count is what we surface —
    preserves pre-#16 caller semantics for the common case (single attacker
    hammering one host)."""
    groups = ["authentication_failed", "sshd"]
    await dedup.should_run("victim-01", "203.0.113.10", groups)
    clock.advance(5)
    # Same agent+srcip+groups: ip-key matches first, returns its count.
    _, suppressed = await dedup.should_run("victim-01", "203.0.113.10", groups)
    assert suppressed == 1
