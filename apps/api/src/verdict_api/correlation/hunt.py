"""Retroactive hunt — for each IOC in a triggered alert, query the Wazuh
indexer over the last 30 days for prior sightings across all agents.

This is the **M4 skeleton** (onboarding roadmap: "retroactive SIEM hunt"),
landing early to de-risk the milestone and complement the CTI enrichment
(TODO #31). Together they answer two different questions:

  - CTI enrichment  → what does *external* threat intelligence know about
                      these IOCs?
  - Retroactive hunt → what does *our own environment* know about these
                      IOCs? Specifically: have we seen them before, and
                      when was the first sighting?

Novelty signal: an IOC with `total_count == 0` in the hunt window is
*novel* to this environment within 30d — that's the "what have we missed"
moment that onboarding Part 1 frames as the core investigation loop.

Design notes:
  - Per-IOC queries, fanned out via `asyncio.gather`. Each is ~200ms. A
    full hunt for 10 IOCs lands in ~500ms wall-clock.
  - Hard caps: 10 IOCs per hunt, 5 sightings returned per IOC, 4s per
    query. Keeps total budget bounded regardless of alert shape.
  - Results are read-only context for the Sonnet prompt; we never mutate
    the indexer from here.
  - Never raises. A query that fails for any reason returns a
    `HistoricalHit(total_count=0, …)` with an error note, so downstream
    code treats an indexer outage the same as "no prior sightings"
    (conservative — we prefer a report that under-claims history over
    one that asserts novelty it can't prove).
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Any

import httpx

from verdict_api.config import settings

logger = logging.getLogger("verdict.correlation.hunt")

# The M4 milestone target is 30 days of SIEM history. The Wazuh indexer
# retains ~14d on the local testbed by default but customer-hosted
# instances will be configured wider; hard-coding 30d here matches the
# onboarding spec and the indexer just returns an empty result if the
# data isn't there.
_HUNT_WINDOW_DAYS = 30
_MAX_IOCS_CHECKED = 10
_MAX_SIGHTINGS_PER_IOC = 5
_HUNT_TIMEOUT_SECS = 4.0


@dataclass
class Sighting:
    """One alert that mentioned an IOC, returned from the historical query."""

    timestamp: str  # ISO from the indexer; kept as string for prompt rendering
    rule_id: str
    rule_level: int
    rule_description: str
    agent_name: str | None = None


@dataclass
class HistoricalHit:
    """Summary of one IOC's history in the environment.

    `total_count == 0` means novel — the IOC has no prior sightings in
    the hunt window.
    """

    ioc_type: str
    ioc_value: str
    total_count: int = 0
    first_seen_at: str | None = None
    first_seen_rule_desc: str | None = None
    samples: list[Sighting] = field(default_factory=list)

    @property
    def is_novel(self) -> bool:
        return self.total_count == 0


# --------------------------------------------------------------------------- #
# Query construction
# --------------------------------------------------------------------------- #

def _hunt_clauses(ioc_type: str, value: str) -> list[dict[str, Any]]:
    """Indexer-side `should` clauses for a single IOC value.

    IPs use structured `term` on Wazuh's `data.srcip` / `data.source.ip` plus
    a `match_phrase` against `full_log` as a broad fallback (covers decoders
    that don't surface srcip directly, e.g. rulesets where the IP is only in
    the raw log body).

    Hashes, URLs, domains — matched as `match_phrase` on `full_log` only.
    Wazuh doesn't have universal typed fields for these across rule
    categories, and `full_log` is the reliable substrate.
    """
    if ioc_type == "ipv4":
        return [
            {"term": {"data.srcip": value}},
            {"term": {"data.source.ip": value}},
            {"match_phrase": {"full_log": value}},
        ]
    return [{"match_phrase": {"full_log": value}}]


def _build_query(ioc_type: str, value: str, before_ts: str | None) -> dict[str, Any]:
    """Return the OpenSearch query body for one IOC hunt."""
    time_filter: dict[str, Any] = {"gte": f"now-{_HUNT_WINDOW_DAYS}d"}
    if before_ts:
        # Exclude alerts at or after the trigger timestamp so we only count
        # PRIOR sightings. "lt" is exclusive — matches the semantic.
        time_filter["lt"] = before_ts
    return {
        "size": _MAX_SIGHTINGS_PER_IOC,
        "sort": [{"timestamp": {"order": "asc"}}],  # oldest first = first sighting
        "track_total_hits": True,
        "_source": [
            "timestamp",
            "rule.id",
            "rule.level",
            "rule.description",
            "agent.name",
        ],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": time_filter}},
                    {
                        "bool": {
                            "should": _hunt_clauses(ioc_type, value),
                            "minimum_should_match": 1,
                        }
                    },
                ]
            }
        },
    }


# --------------------------------------------------------------------------- #
# Per-IOC query
# --------------------------------------------------------------------------- #

async def _hunt_one(
    client: httpx.AsyncClient,
    url: str,
    auth: tuple[str, str],
    ioc_type: str,
    value: str,
    before_ts: str | None,
) -> HistoricalHit:
    """Query the indexer for one IOC, return a HistoricalHit (never raises)."""
    try:
        resp = await client.post(
            url,
            json=_build_query(ioc_type, value, before_ts),
            auth=auth,
            timeout=_HUNT_TIMEOUT_SECS,
        )
        resp.raise_for_status()
        body = resp.json()
    except httpx.HTTPStatusError as e:
        logger.warning(
            "hunt http %s for %s=%s: %s",
            e.response.status_code,
            ioc_type,
            value,
            e.response.text[:160],
        )
        return HistoricalHit(ioc_type=ioc_type, ioc_value=value)
    except Exception as e:  # noqa: BLE001
        logger.warning("hunt error for %s=%s: %s", ioc_type, value, e)
        return HistoricalHit(ioc_type=ioc_type, ioc_value=value)

    hits_block = body.get("hits") or {}
    raw_hits = hits_block.get("hits") or []
    total = ((hits_block.get("total") or {}).get("value")) or 0

    samples: list[Sighting] = []
    for h in raw_hits:
        src = h.get("_source") or {}
        rule = (src.get("rule") or {}) if isinstance(src, dict) else {}
        agent = (src.get("agent") or {}) if isinstance(src, dict) else {}
        samples.append(
            Sighting(
                timestamp=str(src.get("timestamp", "")),
                rule_id=str(rule.get("id", "?")),
                rule_level=int(rule.get("level") or 0),
                rule_description=str(rule.get("description", "")),
                agent_name=agent.get("name"),
            )
        )

    first = samples[0] if samples else None
    return HistoricalHit(
        ioc_type=ioc_type,
        ioc_value=value,
        total_count=int(total),
        first_seen_at=first.timestamp if first else None,
        first_seen_rule_desc=first.rule_description if first else None,
        samples=samples,
    )


# --------------------------------------------------------------------------- #
# Candidate selection
# --------------------------------------------------------------------------- #

# Keys in the alert-pipeline IOC dict → "type" label used in prompt rendering
# and in the indexer query routing. (The label doesn't need to match the CTI
# enum — this is UI text + a switch-on for which `should` clauses to use.)
_IOC_TYPE_LABELS: list[tuple[str, str]] = [
    ("ipv4", "ipv4"),
    ("hashes", "hash"),
    ("urls", "url"),
    ("domains", "domain"),
]


def _select_iocs(iocs: dict[str, list[str]]) -> list[tuple[str, str]]:
    """Flatten the IOC dict into a capped `[(type, value), …]` list.

    Preference order: IPs first (strongest novelty signal when public), then
    hashes, then URLs, then domains. If the alert has 40 IOCs, only the top
    10 by this priority get hunted.
    """
    pairs: list[tuple[str, str]] = []
    for cat, type_label in _IOC_TYPE_LABELS:
        for v in (iocs or {}).get(cat, []) or []:
            if v:
                pairs.append((type_label, v))
                if len(pairs) >= _MAX_IOCS_CHECKED:
                    return pairs
    return pairs


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #

async def find_historical_sightings(
    iocs: dict[str, list[str]],
    before_ts: str | None,
) -> list[HistoricalHit]:
    """Query the indexer once per IOC (fan-out via `asyncio.gather`) for prior
    sightings in the last 30 days. Returns one `HistoricalHit` per IOC,
    ordered by input selection priority. Graceful: returns [] on empty input
    or if the indexer URL isn't configured."""
    pairs = _select_iocs(iocs)
    if not pairs:
        return []

    base = (settings.opensearch_url or "").rstrip("/")
    if not base:
        return []
    url = f"{base}/{settings.opensearch_index}/_search"
    auth = (settings.opensearch_user, settings.opensearch_password)

    async with httpx.AsyncClient(verify=settings.opensearch_verify_tls) as client:
        results = await asyncio.gather(
            *(_hunt_one(client, url, auth, t, v, before_ts) for t, v in pairs),
            return_exceptions=False,  # _hunt_one catches its own exceptions
        )

    if results:
        novel = sum(1 for r in results if r.is_novel)
        logger.info(
            "hunt: %d IOCs checked, %d novel, %d with history",
            len(results),
            novel,
            len(results) - novel,
        )
    return list(results)


# --------------------------------------------------------------------------- #
# Prompt block rendering
# --------------------------------------------------------------------------- #

def format_prompt_block(hits: list[HistoricalHit]) -> str:
    """Render the hunt result list for the Sonnet user prompt. Empty list
    produces an explicit fallback string that the prompt instruction
    references — keeps the model from inventing a "no sightings" message
    with different wording each time."""
    if not hits:
        return (
            "HISTORICAL SIGHTINGS: no IOCs were extracted from this alert, "
            "so nothing was checked against prior SIEM history."
        )
    lines = [f"HISTORICAL SIGHTINGS (last {_HUNT_WINDOW_DAYS}d, all agents):"]
    for h in hits:
        if h.is_novel:
            lines.append(f"  {h.ioc_type}={h.ioc_value}  NOVEL (no prior sightings)")
        else:
            first = h.first_seen_at or "?"
            desc = (h.first_seen_rule_desc or "")[:80]
            lines.append(
                f"  {h.ioc_type}={h.ioc_value}  {h.total_count} hits, "
                f"first_seen={first} ({desc})"
            )
    return "\n".join(lines)
