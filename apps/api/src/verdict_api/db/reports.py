"""Correlation-report repository (sync psycopg over asyncio.to_thread)."""

from __future__ import annotations

import json
import logging
from typing import Any

from verdict_api.correlation.pipeline import CorrelationReport
from verdict_api.db.pool import get_pool, run_db

logger = logging.getLogger("verdict.db.reports")


_INSERT_SQL = """
INSERT INTO correlation_reports (
  rule_id, rule_level, rule_description, agent_name, severity,
  srcip, iocs, related_count, model, latency_ms,
  sections, raw_markdown, alert
) VALUES (
  %(rule_id)s, %(rule_level)s, %(rule_description)s, %(agent_name)s, %(severity)s,
  %(srcip)s, %(iocs)s::jsonb, %(related_count)s, %(model)s, %(latency_ms)s,
  %(sections)s::jsonb, %(raw_markdown)s, %(alert)s::jsonb
)
RETURNING id, received_at
"""

# Channel name for the realtime fan-out. SSE subscribers in routes/stream.py
# `LISTEN` on the same name. Postgres NOTIFY payload cap is 8000 bytes — we
# keep the payload minimal (id + key fields) and let subscribers fetch the
# full row if they need it.
NOTIFY_CHANNEL = "new_correlation_report"
_MAX_NOTIFY_PAYLOAD_BYTES = 7900  # leaves headroom under the 8000-byte cap

# Per-field caps applied BEFORE json.dumps so the resulting JSON is always
# valid (a post-encode `[:N]` truncation can cut mid-codepoint or mid-string,
# yielding invalid JSON that the jsonb cast rejects → silent persist failure
# on the most interesting alerts). Sanity audit 2026-05-10 finding L2.
_ALERT_FIELD_CAPS = {
    "full_log": 50000,
    "previous_output": 10000,
    "data": 50000,  # nested dict — capped via _truncate_value
}
# Hard cap on the encoded payload so a pathological alert with many
# uncapped fields can't blow past the jsonb practical-size budget.
_ALERT_TOTAL_CAP_BYTES = 200000


_TRUNC_MARKER = "...[truncated]"


def _truncate_value(v: Any, cap: int) -> Any:
    if isinstance(v, str) and len(v) > cap:
        return v[: cap - len(_TRUNC_MARKER)] + _TRUNC_MARKER
    if isinstance(v, dict):
        return {k: _truncate_value(vv, cap) for k, vv in v.items()}
    if isinstance(v, list):
        return [_truncate_value(vv, cap) for vv in v]
    return v


def _truncate_alert_for_persist(alert: Any) -> Any:
    """Cap large fields before encoding, then encode. If the encoded payload
    still exceeds the total cap, replace with a stub jsonb that records the
    overflow rather than silently failing the INSERT."""
    if not isinstance(alert, dict):
        return alert
    capped = dict(alert)
    for field, cap in _ALERT_FIELD_CAPS.items():
        if field in capped:
            capped[field] = _truncate_value(capped[field], cap)
    encoded = json.dumps(capped)
    if len(encoded) <= _ALERT_TOTAL_CAP_BYTES:
        return encoded
    return json.dumps(
        {
            "_truncated": True,
            "_original_size_bytes": len(encoded),
            "rule": capped.get("rule"),
            "agent": capped.get("agent"),
            "timestamp": capped.get("timestamp"),
        }
    )

_LIST_SQL = """
SELECT id, received_at, rule_id, rule_level, rule_description, agent_name,
       severity, srcip, iocs, related_count, model, latency_ms, sections
FROM correlation_reports
WHERE received_at >= now() - make_interval(mins => %(since_minutes)s)
  AND (%(severity)s::text IS NULL OR severity = %(severity)s::text)
ORDER BY received_at DESC
LIMIT %(limit)s
"""

# Single-row lookup used by the dashboard's alert detail drawer.
# Returns ALL columns including raw_markdown and the alert blob —
# omitted from list queries because they're large.
_GET_BY_ID_SQL = """
SELECT id, received_at, rule_id, rule_level, rule_description, agent_name,
       severity, srcip, iocs, related_count, model, latency_ms, sections,
       raw_markdown, alert
FROM correlation_reports
WHERE id = %(id)s
"""


def _sync_insert(pool, params: dict) -> int | None:
    # One retry — Neon's serverless tier occasionally 57P01s on an idle
    # connection even with check=check_connection, because it can close the
    # socket between our check and the actual query.
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(_INSERT_SQL, params)
                row = cur.fetchone()
                if row is None:
                    return None
                report_id = row[0]
                received_at = row[1]

                # Fan-out for the SSE stream (routes/stream.py). Same conn,
                # autocommit pool — the NOTIFY is committed atomically with
                # the INSERT it follows. If any payload field is missing we
                # still emit so subscribers see *something*; missing fields
                # come through as JSON nulls.
                payload = {
                    "id": report_id,
                    "received_at": (
                        received_at.isoformat() if received_at is not None else None
                    ),
                    "rule_id": params.get("rule_id"),
                    "rule_level": params.get("rule_level"),
                    "rule_description": params.get("rule_description"),
                    "agent_name": params.get("agent_name"),
                    "severity": params.get("severity"),
                    "srcip": params.get("srcip"),
                    "model": params.get("model"),
                }
                payload_json = json.dumps(payload, default=str)
                if len(payload_json.encode("utf-8")) > _MAX_NOTIFY_PAYLOAD_BYTES:
                    # Defensive: in practice none of these fields are large
                    # enough to bust 8000 bytes, but rule_description is
                    # user-controlled in theory. Truncate description and
                    # re-serialise.
                    payload["rule_description"] = (
                        (payload.get("rule_description") or "")[:200] + "…"
                    )
                    payload_json = json.dumps(payload, default=str)

                # Use pg_notify() — the function form — instead of the
                # NOTIFY statement form. The statement form does NOT
                # accept parameterised payloads ("syntax error at or near
                # $1"); pg_notify(channel, payload) accepts them
                # parameterised, which means psycopg quotes/escapes the
                # JSON string and an attacker-controlled rule_description
                # can't break out of the NOTIFY argument.
                cur.execute(
                    "SELECT pg_notify(%s, %s)", (NOTIFY_CHANNEL, payload_json)
                )
                return report_id
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc
    return None


def _sync_list(pool, params: dict) -> list[dict[str, Any]]:
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(_LIST_SQL, params)
        cols = [c.name for c in cur.description]
        rows = cur.fetchall()
        return [dict(zip(cols, r, strict=True)) for r in rows]


def _sync_get_by_id(pool, report_id: int) -> dict[str, Any] | None:
    with pool.connection() as conn, conn.cursor() as cur:
        cur.execute(_GET_BY_ID_SQL, {"id": report_id})
        row = cur.fetchone()
        if row is None:
            return None
        cols = [c.name for c in cur.description]
        return dict(zip(cols, row, strict=True))


async def persist_report(
    *,
    rule_id: str | None,
    rule_level: int | None,
    rule_description: str | None,
    agent_name: str | None,
    severity: str,
    iocs: dict[str, list[str]],
    alert: dict,
    correlation: CorrelationReport,
) -> int | None:
    pool = await get_pool()
    if pool is None:
        return None

    data = (alert.get("data") or {}) if isinstance(alert, dict) else {}
    srcip = data.get("srcip") if isinstance(data, dict) else None

    params = {
        "rule_id": rule_id,
        "rule_level": rule_level,
        "rule_description": rule_description,
        "agent_name": agent_name,
        "severity": severity,
        "srcip": srcip,
        "iocs": json.dumps(iocs or {}),
        "related_count": correlation.related_count,
        "model": correlation.model,
        "latency_ms": correlation.latency_ms,
        "sections": json.dumps(correlation.sections or {}),
        "raw_markdown": correlation.raw_markdown,
        "alert": _truncate_alert_for_persist(alert),
    }

    try:
        return await run_db(_sync_insert, pool, params)
    except Exception as e:  # noqa: BLE001
        logger.warning("persist_report failed: %s", e)
        return None


async def list_reports(
    since_minutes: int = 1440,
    severity: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    pool = await get_pool()
    if pool is None:
        return []
    try:
        return await run_db(
            _sync_list,
            pool,
            {"since_minutes": since_minutes, "severity": severity, "limit": limit},
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("list_reports failed: %s", e)
        return []


async def get_report(report_id: int) -> dict[str, Any] | None:
    """Fetch a single correlation report by id, including raw_markdown
    and the original alert envelope.

    Returns None if the report doesn't exist or DATABASE_URL is unset.
    Used by the dashboard's alert detail drawer.
    """
    pool = await get_pool()
    if pool is None:
        return None
    try:
        return await run_db(_sync_get_by_id, pool, report_id)
    except Exception as e:  # noqa: BLE001
        logger.warning("get_report(%s) failed: %s", report_id, e)
        return None
