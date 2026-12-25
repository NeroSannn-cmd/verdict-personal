"""Minimal async OpenSearch client for correlating Wazuh alerts.

We only need one operation: "give me recent alerts matching this agent or IP".
Using httpx directly keeps deps small (no opensearch-py) and avoids the sync
HTTP of the official client.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from verdict_api.config import settings

logger = logging.getLogger("verdict.correlation.opensearch")

_SEARCH_TIMEOUT_SECS = 4.0


def _build_query(
    agent_name: str | None,
    srcip: str | None,
    window_minutes: int,
) -> dict[str, Any]:
    """Recent alerts for (agent_name OR srcip) in the last N minutes.

    Deliberately does NOT exclude the triggering alert via a `must_not` on
    timestamp — that was over-inclusive when a correlation rule (e.g. Wazuh
    rule 5712 brute-force) fires in the same timestamp bucket as the 5710
    authentication-failed events that caused it: excluding the bucket drops
    the 5710s that are the actual Evidence for the report. The trigger itself
    is filtered out of the result list by fingerprint in `pipeline.py`
    (see `_dedupe_trigger`), which is reliable regardless of timestamp ties.
    """
    shoulds: list[dict] = []
    if agent_name:
        shoulds.append({"term": {"agent.name": agent_name}})
    if srcip:
        # data.srcip is the usual Wazuh source-IP field; also match nested
        # data.source.ip for rulesets that normalise that way.
        shoulds.append({"term": {"data.srcip": srcip}})
        shoulds.append({"term": {"data.source.ip": srcip}})

    return {
        "size": settings.correlation_max_alerts,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": [
            "timestamp",
            "rule.id",
            "rule.level",
            "rule.description",
            "rule.groups",
            "agent.name",
            "agent.id",
            "data.srcip",
            "data.srcuser",
            "data.dstuser",
            "data.dstport",
            "full_log",
            "location",
        ],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": f"now-{window_minutes}m"}}},
                    (
                        {"bool": {"should": shoulds, "minimum_should_match": 1}}
                        if shoulds
                        else {"match_all": {}}
                    ),
                ],
            }
        },
    }


async def fetch_related(
    agent_name: str | None,
    srcip: str | None,
) -> list[dict]:
    """Return a list of _source documents (dicts) sorted by timestamp desc.

    Returns [] on any transport / auth error — correlation is best-effort.
    The caller is responsible for removing the triggering alert from the
    result list (see `pipeline._dedupe_trigger`).
    """
    if not agent_name and not srcip:
        return []

    url = f"{settings.opensearch_url.rstrip('/')}/{settings.opensearch_index}/_search"
    query = _build_query(
        agent_name=agent_name,
        srcip=srcip,
        window_minutes=settings.correlation_window_minutes,
    )

    try:
        async with httpx.AsyncClient(
            verify=settings.opensearch_verify_tls,
            timeout=_SEARCH_TIMEOUT_SECS,
            auth=(settings.opensearch_user, settings.opensearch_password),
        ) as client:
            resp = await client.post(url, json=query)
            resp.raise_for_status()
            body = resp.json()
    except httpx.HTTPStatusError as e:
        logger.warning(
            "opensearch http %s at %s: %s",
            e.response.status_code,
            url,
            e.response.text[:200],
        )
        return []
    except Exception as e:  # noqa: BLE001
        logger.warning("opensearch fetch error: %s", e)
        return []

    hits = body.get("hits", {}).get("hits", []) or []
    return [h.get("_source") or {} for h in hits]
