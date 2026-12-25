"""
Wazuh API proxy — Component 4 of the realtime SOC plan.

STATUS: STUB. None of the endpoints are implemented yet.

This module exists so the file structure matches the plan and the next
person who picks up Component 4 doesn't restart from zero. The endpoint
shapes, auth posture, caching strategy, and audit-log requirements are
all spelled out — only the http-client wiring + per-endpoint method
bodies are missing.

See docs/plans/2026-05-06-realtime-soc-stack.md §6.5 for the full spec.

Why this is a thin proxy and NOT direct browser-to-Wazuh-API:
  1. SIEM portability (Splunk → Elastic → Sentinel → Chronicle priority)
  2. Auth simplicity — single X-Verdict-Token vs Wazuh JWT exchange
  3. Telemetry — every Wazuh call goes through telemetry.track()
  4. Tier shaping — per-tier response projection lives at the API
  5. Cert ceremony — proxy terminates the indexer's self-signed TLS

Whitelist (initial):
  GET  /v1/wazuh/agents
  GET  /v1/wazuh/agents/{id}
  GET  /v1/wazuh/agents/{id}/stats
  GET  /v1/wazuh/groups
  GET  /v1/wazuh/rules?id={rule_id}
  GET  /v1/wazuh/rules/groups
  GET  /v1/wazuh/manager/info
  GET  /v1/wazuh/manager/configuration
  POST /v1/wazuh/agents/{id}/restart
  POST /v1/wazuh/active-response

POST endpoints land in §6.6 (Component 5b) — they execute approved
containment actions through the same proxy.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException

from verdict_api.auth import verify_alerts_token

logger = logging.getLogger("verdict.routes.wazuh_proxy")

router = APIRouter(prefix="/v1/wazuh", tags=["wazuh-proxy"])


# TODO(component-4): WazuhClient httpx wrapper.
# Should handle:
#   - JWT exchange against POST /security/user/authenticate
#   - Token caching with 15-min TTL (Wazuh's default JWT lifetime)
#   - Retry-on-401 (token expired during request)
#   - TLS verification against the testbed CA cert
#   - Per-call telemetry.track() with purpose="wazuh_api"
#
# Configuration source: infra/testbed/.env via apps/api/config.py.
# Pull request reviewer: this should NOT take credentials from request
# headers — they live in apps/api environment, never in the browser.


# TODO(component-4): per-endpoint TTL cache.
# cachetools.TTLCache(maxsize=...). Read TTLs:
#   - /agents (list): 30s
#   - /agents/{id}: 30s
#   - /rules: 5min
#   - /manager/info: 5min
#   - /manager/configuration: never cache (read-fresh on each call)
# Write endpoints (POST) bypass the cache and invalidate the relevant
# read cache entries on success.


# TODO(component-4): wazuh_proxy_audit Postgres table.
# Migration 005. Schema:
#   id BIGSERIAL PRIMARY KEY,
#   ts TIMESTAMPTZ NOT NULL DEFAULT now(),
#   user_session_id TEXT,            -- whoever held the dashboard cookie
#   method TEXT NOT NULL,            -- GET / POST
#   endpoint TEXT NOT NULL,          -- /v1/wazuh/agents/001/restart
#   params JSONB,
#   status_code INT,
#   latency_ms INT
# Index ts DESC for the audit-trail dashboard panel later.


# --------------------------------------------------------------------------- #
# Stub endpoints — all return 501 until implemented.
# --------------------------------------------------------------------------- #


@router.get("/agents", dependencies=[Depends(verify_alerts_token)])
async def list_agents() -> dict[str, Any]:
    """List all enrolled Wazuh agents.

    TODO(component-4): proxy GET ${WAZUH_API_URL}/agents
    Returns: {"data": {"affected_items": [...], "total_affected_items": N}}
    Cache: 30s.
    """
    raise HTTPException(status_code=501, detail="component-4 not yet implemented")


@router.get("/agents/{agent_id}", dependencies=[Depends(verify_alerts_token)])
async def get_agent(agent_id: str) -> dict[str, Any]:
    """Get a single agent by id.

    TODO(component-4): proxy GET ${WAZUH_API_URL}/agents/{agent_id}
    Cache: 30s.
    """
    raise HTTPException(status_code=501, detail="component-4 not yet implemented")


@router.get("/rules", dependencies=[Depends(verify_alerts_token)])
async def get_rules(id: int | None = None) -> dict[str, Any]:  # noqa: A002
    """Get Wazuh rule definitions.

    TODO(component-4): proxy GET ${WAZUH_API_URL}/rules?rule_ids={id}
    Cache: 5min.
    """
    raise HTTPException(status_code=501, detail="component-4 not yet implemented")


@router.get("/manager/info", dependencies=[Depends(verify_alerts_token)])
async def manager_info() -> dict[str, Any]:
    """Get manager status.

    TODO(component-4): proxy GET ${WAZUH_API_URL}/manager/info
    Cache: 5min.
    """
    raise HTTPException(status_code=501, detail="component-4 not yet implemented")


# TODO(component-4): write endpoints (POST /v1/wazuh/agents/{id}/restart,
# POST /v1/wazuh/active-response). These need:
#   1. Per-action whitelist (no /manager/configuration/upload, no
#      /security/users writes).
#   2. Audit-log entry on every call (success or failure).
#   3. Coupling with Component 5b's containment proposal flow — only
#      execute after a proposed_containments row is approved.
