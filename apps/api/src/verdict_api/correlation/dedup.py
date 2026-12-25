"""In-memory sliding-window dedup for correlation reports.

Suppresses repeat Sonnet calls when the same alert pattern keeps firing inside
the dedup window. Two keys are tracked per alert:

  1. ``ip|<agent>|<srcip>`` — original per-source-IP key. Suppresses a single
     attacker hammering one host.
  2. ``grp|<agent>|<sorted-rule-groups>`` — added 2026-05-17 (TODO #16). A
     campaign that rotates through multiple source IPs against one host shares
     this key even though the IP differs, so the second alert collapses into
     the first report. Only registered when both ``agent_name`` and
     ``rule_groups`` are present; absent → falls back to ip-only behaviour.

Suppression is OR over the two keys: if EITHER has an active window, the
new alert is rolled up. First call registers both keys; window timer resets
per key only when its own window has expired.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from dataclasses import dataclass

from verdict_api.config import settings


@dataclass
class DedupState:
    first_seen: float
    count: int


_LOCK = asyncio.Lock()
_BY_KEY: dict[str, DedupState] = {}


def _now() -> float:
    return time.monotonic()


def _ip_key(agent_name: str | None, srcip: str | None) -> str | None:
    if not agent_name and not srcip:
        return None
    return f"{agent_name or ''}|{srcip or ''}"


def _groups_key(agent_name: str | None, rule_groups: Sequence[str] | None) -> str | None:
    if not agent_name or not rule_groups:
        return None
    canon = ",".join(sorted({g for g in rule_groups if isinstance(g, str) and g}))
    if not canon:
        return None
    return f"GROUPS:{agent_name}|{canon}"


async def should_run(
    agent_name: str | None,
    srcip: str | None,
    rule_groups: Sequence[str] | None = None,
) -> tuple[bool, int]:
    """Return (run_this_one, suppressed_count_in_window).

    Checks the IP-key and (when available) the rule-groups-key. If EITHER is
    in an active window, the call is suppressed and the matching key's count
    is incremented. Otherwise, both keys are registered fresh and the call
    runs. The returned suppressed count is "how many extra since the first
    on the matching key" — same semantics as before for the IP-only path.
    """
    ip_k = _ip_key(agent_name, srcip)
    grp_k = _groups_key(agent_name, rule_groups)

    if ip_k is None and grp_k is None:
        return True, 0

    window_secs = settings.correlation_dedup_minutes * 60

    async with _LOCK:
        now = _now()
        # Suppress on the first active hit — IP-key takes precedence so the
        # suppressed-count semantics match the pre-#16 behaviour for callers
        # that don't pass rule_groups.
        for key in (ip_k, grp_k):
            if key is None:
                continue
            state = _BY_KEY.get(key)
            if state is not None and (now - state.first_seen) <= window_secs:
                state.count += 1
                return False, state.count - 1
        # Both keys cold (or absent) — register the present ones fresh.
        for key in (ip_k, grp_k):
            if key is None:
                continue
            _BY_KEY[key] = DedupState(first_seen=now, count=1)
        return True, 0


async def sweep() -> int:
    """Evict expired keys. Returns number evicted. Safe to call periodically."""
    window_secs = settings.correlation_dedup_minutes * 60
    async with _LOCK:
        now = _now()
        stale = [k for k, v in _BY_KEY.items() if (now - v.first_seen) > window_secs]
        for k in stale:
            del _BY_KEY[k]
        return len(stale)
