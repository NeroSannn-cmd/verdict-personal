"""
Dashboard aggregate endpoints.

Reads from ``correlation_reports`` to power the dashboard's summary cards
(total counts, by severity, top rules, top source IPs). Lives behind the
same shared-secret auth as every other user-reachable endpoint.

The summary is cached for 10 seconds in-process to absorb spikes when
multiple dashboard tabs poll on a tight cadence — at testbed scale this
caps Neon's compute usage from this surface to ~6 queries/min regardless
of how many analysts are watching.

Endpoints:
- GET /v1/dashboard/summary?since_minutes=N — current-period aggregates
- GET /v1/dashboard/timeline?since_minutes=N&bucket=1m — per-bucket counts

The timeline endpoint is intentionally separate so the dashboard can
poll it on a different cadence (timeline panels need a chart redraw which
is heavier than a number flip).
"""

from __future__ import annotations

import logging
import time
from collections import defaultdict
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from verdict_api.auth import verify_alerts_token
from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.routes.dashboard")

router = APIRouter(prefix="/v1/dashboard", tags=["dashboard"])

# Cache TTL — see module docstring. 10s is short enough that the
# dashboard feels live (worst-case staleness < the human eye's
# inter-glance interval) and long enough to absorb a 1-Hz polling burst
# from N tabs into a single Neon query.
_CACHE_TTL_SECONDS = 10.0
_cache: dict[str, tuple[float, Any]] = {}

# Cap to keep query bounded. since_minutes=43200 = 30 days; if someone
# sets a longer window they get 30d data, no error. Matches the
# `/v1/reports` validation on the same field.
_MAX_SINCE_MINUTES = 43200
_DEFAULT_SINCE_MINUTES = 60

# How many rules / IPs to return in the "top N" lists. Keep small — the
# dashboard's real-estate is constrained and analyst attention is
# bounded.
_TOP_N = 10


SeverityLiteral = Literal["informational", "low", "medium", "high", "critical"]


class SeverityCounts(BaseModel):
    informational: int = 0
    low: int = 0
    medium: int = 0
    high: int = 0
    critical: int = 0


class RuleCount(BaseModel):
    rule_id: str
    description: str | None = None
    count: int


class SrcIpCount(BaseModel):
    srcip: str
    count: int


class DashboardSummary(BaseModel):
    since_minutes: int = Field(..., ge=1, le=_MAX_SINCE_MINUTES)
    total: int = Field(..., ge=0)
    by_severity: SeverityCounts
    top_rules: list[RuleCount]
    top_srcips: list[SrcIpCount]
    # Echoed for clients to render; not load-bearing on cache eviction
    # (TTL alone handles freshness).
    generated_at_unix: float


# --------------------------------------------------------------------------- #
# DB query
# --------------------------------------------------------------------------- #

_SUMMARY_SQL = """
SELECT
  severity,
  rule_id,
  rule_description,
  srcip
FROM correlation_reports
WHERE received_at >= now() - make_interval(mins => %(since_minutes)s)
"""


def _sync_summary(pool, since_minutes: int) -> dict[str, Any]:
    """Pull rows for the window, aggregate in Python.

    Why Python aggregation rather than SQL: the row volume in the cap'd
    window (30 days × 100 alerts/hour ≈ 70k rows worst case) is well
    within "small enough to aggregate in-process" territory, and doing
    it here gives us flexibility on the response shape without further
    SQL gymnastics. Once we cross ~1M rows we'll move the aggregation
    server-side.
    """
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(_SUMMARY_SQL, {"since_minutes": since_minutes})
        rows = cur.fetchall()

    severity_counts: dict[str, int] = defaultdict(int)
    rule_counts: dict[str, dict[str, Any]] = {}
    srcip_counts: dict[str, int] = defaultdict(int)

    for severity, rule_id, rule_description, srcip in rows:
        if severity:
            severity_counts[severity] += 1
        if rule_id:
            entry = rule_counts.setdefault(
                rule_id,
                {"rule_id": rule_id, "description": rule_description, "count": 0},
            )
            entry["count"] += 1
            # Carry the description forward — DB column is nullable but
            # usually populated; keep first non-null.
            if not entry["description"] and rule_description:
                entry["description"] = rule_description
        if srcip:
            srcip_counts[srcip] += 1

    top_rules = sorted(rule_counts.values(), key=lambda r: r["count"], reverse=True)[
        :_TOP_N
    ]
    top_srcips = [
        {"srcip": ip, "count": c}
        for ip, c in sorted(srcip_counts.items(), key=lambda kv: kv[1], reverse=True)[
            :_TOP_N
        ]
    ]

    return {
        "total": len(rows),
        "by_severity": {
            "informational": severity_counts.get("informational", 0),
            "low": severity_counts.get("low", 0),
            "medium": severity_counts.get("medium", 0),
            "high": severity_counts.get("high", 0),
            "critical": severity_counts.get("critical", 0),
        },
        "top_rules": top_rules,
        "top_srcips": top_srcips,
    }


# --------------------------------------------------------------------------- #
# Cached fetch helper
# --------------------------------------------------------------------------- #


def _cache_get(key: str) -> Any | None:
    entry = _cache.get(key)
    if not entry:
        return None
    expires_at, value = entry
    if time.time() > expires_at:
        _cache.pop(key, None)
        return None
    return value


def _cache_put(key: str, value: Any) -> None:
    _cache[key] = (time.time() + _CACHE_TTL_SECONDS, value)


def reset_cache_for_tests() -> None:
    """Test helper — clears the in-process cache so each test starts fresh."""
    _cache.clear()


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #


@router.get(
    "/summary",
    response_model=DashboardSummary,
    dependencies=[Depends(verify_alerts_token)],
)
async def get_summary(
    since_minutes: int = Query(
        _DEFAULT_SINCE_MINUTES, ge=1, le=_MAX_SINCE_MINUTES
    ),
) -> DashboardSummary:
    """Aggregate counts for the dashboard summary cards.

    Returns total alert volume, severity breakdown, top firing rules, and
    top source IPs over the requested window. Cached 10s in-process —
    repeat calls within the TTL hit the cache without touching Neon.

    With ``DATABASE_URL`` unset the response is the zero-state envelope —
    the dashboard renders empty cards rather than 500ing.
    """
    cache_key = f"summary:{since_minutes}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    pool = await get_pool()
    if pool is None:
        # No DB configured — return empty envelope so the dashboard still
        # loads. This is the testbed-mode path.
        empty = DashboardSummary(
            since_minutes=since_minutes,
            total=0,
            by_severity=SeverityCounts(),
            top_rules=[],
            top_srcips=[],
            generated_at_unix=time.time(),
        )
        _cache_put(cache_key, empty)
        return empty

    try:
        agg = await run_db(_sync_summary, pool, since_minutes)
    except Exception as e:  # noqa: BLE001
        logger.warning("dashboard summary query failed: %s", e)
        raise HTTPException(
            status_code=500, detail="dashboard summary query failed"
        ) from None

    summary = DashboardSummary(
        since_minutes=since_minutes,
        total=agg["total"],
        by_severity=SeverityCounts(**agg["by_severity"]),
        top_rules=[RuleCount(**r) for r in agg["top_rules"]],
        top_srcips=[SrcIpCount(**s) for s in agg["top_srcips"]],
        generated_at_unix=time.time(),
    )
    _cache_put(cache_key, summary)
    return summary
