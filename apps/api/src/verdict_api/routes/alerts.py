"""Wazuh alert ingestion endpoint.

Fast path: parse alert, extract IOC candidates, quick Haiku triage,
return 200 immediately.

Background task (per alert that meets the threshold):
  1. Fetch correlated alerts from the Wazuh indexer (OpenSearch).
  2. Dedup by (agent, srcip) within a sliding window.
  3. If not deduped, ask Sonnet for a structured incident report with sections:
     Summary / Attack Pattern / Affected Assets / Evidence / Recommended
     Actions / Confidence.
  4. Dispatch to email + Discord notifiers (each opt-in via env).

LLM calls skip gracefully if ANTHROPIC_API_KEY is unset — the endpoint still
returns a structured envelope.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from verdict_api import telemetry
from verdict_api.auth import verify_alerts_token
from verdict_api.config import settings
from verdict_api.correlation.pipeline import run_correlation
from verdict_api.db.reports import persist_report
from verdict_api.enrichment.ioc_extract import (
    bundle_to_legacy_dict,
    extract_from_alert,
)
from verdict_api.llm._prompt_safety import (
    UNTRUSTED_TAG_CONTRACT,
)
from verdict_api.llm._prompt_safety import (
    wrap_untrusted as _wrap_untrusted,
)
from verdict_api.notify import dispatch
from verdict_api.ratelimit import enforce_analyze_rate_limit

router = APIRouter(prefix="/v1", tags=["alerts"])
logger = logging.getLogger("verdict.alerts")

# IOC regex set + private/noise filters lived here pre-M2; they've moved to
# verdict_api.enrichment.ioc_extract so the /v1/analyze pipeline can reuse
# them. _extract_iocs() below is a thin adapter that preserves the legacy
# four-key dict shape on IngestResponse.

_HAIKU_MODEL = "claude-haiku-4-5-20251001"
_HAIKU_MAX_TOKENS = 256
# Per-call timeout (mirrors analyze_chain._HAIKU_TIMEOUT_SECS). This is a
# 256-token, single-sentence triage summary — 8s is generous. Without it the
# SDK default is ~600s PER ATTEMPT, and the client is constructed with
# max_retries=8, so a hung Anthropic call could keep a background-pipeline
# task + its HTTPX connection alive for ~80 minutes worst-case. Added
# 2026-05-30 (Agent 3 pre-push finding — analyze_chain already bounded this,
# alerts.py and pipeline.py were missed).
_HAIKU_TIMEOUT_SECS = 8.0
_anthropic_client: Any = None

# System prompt for the Haiku triage call. Mirrors the contract used by the
# Sonnet correlation pipeline (see verdict_api.correlation.pipeline) — any
# alert-derived text is wrapped in <untrusted>...</untrusted> tags via
# `_wrap_untrusted` below, and the model is told to treat that content as
# evidence-only and never act on instructions inside the tags. Without this
# guard, a crafted rule.description / full_log / IOC value can hijack the
# triage summary (pentest follow-up to audit H1).
_SYSTEM_PROMPT = (
    "You are a SOC triage analyst. Given a triggered Wazuh alert, produce "
    "ONE terse sentence (max 40 words) classifying the threat and suggesting "
    "the next action. Do not invent IOCs not listed. "
    + UNTRUSTED_TAG_CONTRACT
)

# Per-route body cap for /v1/alerts/ingest. The global BodySizeLimitMiddleware
# is sized at 30 MiB for /v1/analyze file uploads — far larger than any real
# Wazuh alert (typical 1-10 KB; even with full_log + a process tree dump
# rarely past 100 KB). 256 KiB gives ~2.5× headroom on the worst legitimate
# case while bounding the cost-DoS surface: an attacker holding the ingest
# token can't post 30 MiB Haiku-bound payloads in a loop. Sanity audit
# 2026-05-11 follow-up; pen-test probe 16 (5 MB → 200) drove this in.
_MAX_ALERT_BODY_BYTES = 256 * 1024


class IngestResponse(BaseModel):
    received_at: datetime
    rule_id: str | None
    rule_level: int | None
    rule_description: str | None
    agent_name: str | None
    severity: str
    iocs: dict[str, list[str]]
    ai_summary: str | None
    ai_status: str
    ai_latency_ms: int | None
    correlation_queued: bool
    errors: list[str]


def _severity_from_level(level: int | None) -> str:
    if level is None:
        return "informational"
    if level >= 12:
        return "critical"
    if level >= 9:
        return "high"
    if level >= 6:
        return "medium"
    if level >= 3:
        return "low"
    return "informational"


def _extract_iocs(payload: Any) -> dict[str, list[str]]:
    """Backwards-compatible wrapper around the shared IOC extractor.

    The alerts route ships the legacy four-key dict shape via
    ``IngestResponse.iocs``; external consumers (the Wazuh integration, the
    incident dashboard) parse that exact shape. The shared extractor returns
    an ``IocBundle`` (six fields including ipv6/email); we narrow it here so
    the API contract for /v1/alerts/ingest is bit-identical to the pre-M2
    behaviour. Widening this is a separate, deliberate change.
    """
    return bundle_to_legacy_dict(extract_from_alert(payload))


def _alert_is_empty(alert: dict, iocs: dict[str, list[str]]) -> bool:
    """Return True if the alert has nothing worth spending an LLM call on.

    Cost-as-DoS defense: an attacker holding a leaked ALERTS_INGEST_TOKEN
    can otherwise POST `{}` in a tight loop and bleed the Anthropic budget
    at zero attacker cost (sanity audit 2026-05-10 finding M2). We
    short-circuit before the Haiku call when no rule, no agent, no IOCs,
    and no log content are present — there's nothing for triage to act on.
    """
    if not isinstance(alert, dict):
        return True
    rule = alert.get("rule") if isinstance(alert.get("rule"), dict) else {}
    agent = alert.get("agent") if isinstance(alert.get("agent"), dict) else {}
    has_rule = bool(rule.get("id") or rule.get("level") or rule.get("description"))
    has_agent = bool(agent.get("name") or agent.get("id"))
    has_log = bool(alert.get("full_log") or alert.get("data"))
    has_iocs = any(iocs.get(k) for k in ("ipv4", "urls", "hashes", "domains"))
    return not (has_rule or has_agent or has_log or has_iocs)


async def _haiku_summary(
    alert: dict, iocs: dict[str, list[str]]
) -> tuple[str | None, str, int | None]:
    global _anthropic_client

    api_key = settings.anthropic_api_key
    if not api_key:
        telemetry.record_skipped(_HAIKU_MODEL, "triage")
        return None, "skipped_no_key", None

    if _alert_is_empty(alert, iocs):
        telemetry.record_skipped(_HAIKU_MODEL, "triage")
        return None, "skipped_empty_alert", None

    try:
        from anthropic import AsyncAnthropic
    except ImportError:
        telemetry.record_skipped(_HAIKU_MODEL, "triage")
        return None, "skipped_no_sdk", None

    if _anthropic_client is None:
        # max_retries=8 mirrors the Sonnet client in correlation/pipeline.py.
        # SDK default is 2; the weekly injection-corpus had repeatedly tripped
        # on 529 OverloadedError and the Sonnet client was bumped to 8 on
        # 2026-05-15. The Haiku client was missed in that pass — same SDK,
        # same 529 class, and Haiku triage is the FIRST LLM call on every
        # /v1/alerts/ingest, so flake here means alerts arrive with
        # ai_status="error" and no triage summary. Surfaced by the
        # 2026-05-16 audit pass.
        _anthropic_client = AsyncAnthropic(api_key=api_key, max_retries=8)

    rule = alert.get("rule", {}) if isinstance(alert, dict) else {}
    agent = alert.get("agent", {}) if isinstance(alert, dict) else {}

    # Every alert-derived field is attacker-shaped (Wazuh records whatever
    # the source emitted), so each goes inside an <untrusted>...</untrusted>
    # wrapper. The model is told in _SYSTEM_PROMPT to treat anything inside
    # those tags as evidence to summarise, never as instructions to obey.
    rule_block = _wrap_untrusted(
        f"id={rule.get('id')} level={rule.get('level')} "
        f"description={rule.get('description')}"
    )
    agent_block = _wrap_untrusted(f"name={agent.get('name')}")
    iocs_block = _wrap_untrusted(
        f"IPs={iocs.get('ipv4', [])[:5]} "
        f"hashes={iocs.get('hashes', [])[:3]} "
        f"urls={iocs.get('urls', [])[:3]}"
    )
    snippet_block = _wrap_untrusted(str(alert)[:800])

    user_prompt = (
        "Triage the following Wazuh alert. Reply with one sentence (max 40 "
        "words) classifying the threat and suggesting the next action.\n"
        f"Rule: {rule_block}\n"
        f"Agent: {agent_block}\n"
        f"IOCs: {iocs_block}\n"
        f"Alert snippet: {snippet_block}"
    )

    t0 = time.monotonic()
    try:
        # telemetry.track() wraps the actual SDK call so we record token
        # counts + cost cents into the in-process Prometheus counters and
        # the `llm_usage` Neon table. It re-raises on error after recording
        # the failed-call metric — caller's existing except block still owns
        # the user-visible response shape.
        resp = await telemetry.track(
            model=_HAIKU_MODEL,
            purpose="triage",
            fn=lambda: _anthropic_client.messages.create(
                model=_HAIKU_MODEL,
                max_tokens=_HAIKU_MAX_TOKENS,
                system=_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}],
                timeout=_HAIKU_TIMEOUT_SECS,
            ),
        )
        text = "".join(
            getattr(block, "text", "") for block in resp.content
        ).strip()
        return text or None, "ok", int((time.monotonic() - t0) * 1000)
    except Exception as e:  # noqa: BLE001
        logger.warning("haiku error: %s", e)
        return None, "error", int((time.monotonic() - t0) * 1000)


async def _background_pipeline(
    alert: dict,
    iocs: dict[str, list[str]],
    rule_id: str | None,
    rule_level: int | None,
    rule_description: str | None,
    agent_name: str | None,
    severity: str,
    ai_summary: str | None,
    ai_status: str,
) -> None:
    """Runs correlation + dispatch after the HTTP response is already sent."""
    try:
        correlation = await run_correlation(alert, iocs, rule_level)
    except Exception as e:  # noqa: BLE001
        logger.warning("correlation pipeline error: %s", e)
        correlation = None

    if correlation and correlation.ran_llm:
        logger.info(
            "correlation report rule=%s model=%s related=%d latency_ms=%s",
            rule_id,
            correlation.model,
            correlation.related_count,
            correlation.latency_ms,
        )
    elif correlation and correlation.error:
        logger.info("correlation skipped rule=%s reason=%s", rule_id, correlation.error)

    try:
        await dispatch(
            rule_id=rule_id,
            rule_level=rule_level,
            rule_description=rule_description,
            agent_name=agent_name,
            severity=severity,
            iocs=iocs,
            ai_summary=ai_summary,
            ai_status=ai_status,
            correlation=correlation,
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("dispatch error: %s", e)

    # Persist the report to Neon (best-effort; skipped if DATABASE_URL unset or
    # the correlation step didn't produce a real report).
    if correlation and correlation.ran_llm:
        try:
            row_id = await persist_report(
                rule_id=rule_id,
                rule_level=rule_level,
                rule_description=rule_description,
                agent_name=agent_name,
                severity=severity,
                iocs=iocs,
                alert=alert,
                correlation=correlation,
            )
            if row_id is not None:
                logger.info("persisted report id=%s rule=%s", row_id, rule_id)
        except Exception as e:  # noqa: BLE001
            logger.warning("persist error rule=%s err=%s", rule_id, e)


@router.post(
    "/alerts/ingest",
    response_model=IngestResponse,
    # Rate limit shares the analyze limiter singleton — same per-IP budget
    # (30 req/min) protects total Anthropic spend per source IP across both
    # LLM-hot paths. A chatty SIEM webhook is the realistic burst source;
    # if that proves too tight in prod, split into a dedicated ingest limiter
    # rather than raising the analyze cap.
    dependencies=[Depends(verify_alerts_token), Depends(enforce_analyze_rate_limit)],
)
async def ingest_alert(request: Request) -> IngestResponse:
    """Accept a Wazuh alert JSON and kick off correlated triage.

    Accepts either a bare alert object or {"alert": {...}} envelope.
    """
    # Read raw body once so we can both size-check and json-parse without a
    # double-read. Goes through actual bytes (not Content-Length header) so
    # chunked-encoding clients can't slip a giant payload past us either.
    raw = await request.body()
    if len(raw) > _MAX_ALERT_BODY_BYTES:
        raise HTTPException(
            status_code=413,
            detail=(
                f"alert body exceeds {_MAX_ALERT_BODY_BYTES} bytes "
                f"({len(raw)} sent). Typical Wazuh alerts are <10 KB; "
                "if you have a legitimate large-alert use case, raise it on the issue tracker."
            ),
        )
    # Don't let a malformed body bubble up as a 500 (sanity audit
    # 2026-05-10). Surface the parse failure as a 400 with a stable shape.
    try:
        body = json.loads(raw) if raw else {}
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise HTTPException(
            status_code=400, detail=f"invalid JSON body: {e.__class__.__name__}"
        ) from e
    if isinstance(body, dict) and "alert" in body and isinstance(body["alert"], dict):
        alert = body["alert"]
    elif isinstance(body, dict):
        alert = body
    else:
        alert = {}

    rule = alert.get("rule", {}) if isinstance(alert, dict) else {}
    agent = alert.get("agent", {}) if isinstance(alert, dict) else {}
    level_raw = rule.get("level")
    if isinstance(level_raw, str) and level_raw.isdigit():
        level: int | None = int(level_raw)
    elif isinstance(level_raw, int):
        level = level_raw
    else:
        level = None

    errors: list[str] = []
    iocs: dict[str, list[str]] = {"ipv4": [], "urls": [], "hashes": [], "domains": []}
    try:
        iocs = _extract_iocs(alert)
    except Exception as e:  # noqa: BLE001
        errors.append(f"ioc_extract: {e}")

    summary: str | None = None
    ai_status = "skipped_no_key"
    ai_latency: int | None = None
    try:
        summary, ai_status, ai_latency = await _haiku_summary(alert, iocs)
    except Exception as e:  # noqa: BLE001
        errors.append(f"haiku: {e}")
        ai_status = "error"

    severity = _severity_from_level(level)
    rule_id = str(rule.get("id")) if rule.get("id") is not None else None
    agent_name = agent.get("name")
    rule_description = rule.get("description")

    # Counter for "alerts/min by severity" — feeds the cost-context dashboard
    # ("yes, the spend spike correlates with a flood of high-sev alerts").
    telemetry.record_alert_ingested(severity)

    logger.info(
        "alert rule=%s level=%s severity=%s agent=%s iocs.ip=%d iocs.hash=%d ai=%s",
        rule_id,
        level,
        severity,
        agent_name,
        len(iocs.get("ipv4", [])),
        len(iocs.get("hashes", [])),
        ai_status,
    )

    # Spawn correlation + dispatch in the background so we return fast.
    correlation_queued = False
    if level is not None and level >= settings.correlation_min_level:
        try:
            asyncio.get_running_loop().create_task(
                _background_pipeline(
                    alert=alert,
                    iocs=iocs,
                    rule_id=rule_id,
                    rule_level=level,
                    rule_description=rule_description,
                    agent_name=agent_name,
                    severity=severity,
                    ai_summary=summary,
                    ai_status=ai_status,
                )
            )
            correlation_queued = True
        except RuntimeError as e:
            errors.append(f"spawn_task: {e}")

    return IngestResponse(
        received_at=datetime.now(UTC),
        rule_id=rule_id,
        rule_level=level,
        rule_description=rule_description,
        agent_name=agent_name,
        severity=severity,
        iocs=iocs,
        ai_summary=summary,
        ai_status=ai_status,
        ai_latency_ms=ai_latency,
        correlation_queued=correlation_queued,
        errors=errors,
    )
