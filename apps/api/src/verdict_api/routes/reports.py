"""Query endpoints for persisted correlation reports.

Two surfaces:
- ``GET /v1/reports`` — paginated list, no markdown / no full alert blob
  (kept lean so the dashboard's table view stays cheap)
- ``GET /v1/reports/{id}`` — single report with raw_markdown + alert
  envelope (used by the dashboard's detail drawer + deep-link route)
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query
from pydantic import BaseModel, Field

from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.db.reports import get_report, list_reports

router = APIRouter(prefix="/v1", tags=["reports"])


class ReportSummary(BaseModel):
    id: int
    received_at: datetime
    rule_id: str | None
    rule_level: int | None
    rule_description: str | None
    agent_name: str | None
    severity: str
    srcip: str | None
    iocs: dict[str, Any]
    related_count: int
    model: str | None
    latency_ms: int | None
    sections: dict[str, Any] = Field(
        ...,
        description=(
            "Parsed Sonnet report sections (Summary, Attack Pattern, Affected "
            "Assets, Evidence, Recommended Actions, Confidence). The Evidence "
            "block in particular may quote attacker-controlled strings from the "
            "originating Wazuh alert. **Treat all section values as untrusted "
            "markdown** — any consumer rendering this into HTML MUST escape "
            "first, otherwise an XSS-shaped string in the alert payload could "
            "ride through to a future dashboard. The model-side prompt-"
            "injection contract (`_wrap_untrusted` in `correlation/pipeline.py`) "
            "defends against the model being *steered* by injected text; it "
            "does not defend a downstream renderer that trusts the markdown."
        ),
    )


class ReportDetail(ReportSummary):
    """Full single-report payload — adds raw_markdown + the original alert."""

    raw_markdown: str | None = None
    alert: dict[str, Any] | None = None


class ReportsListResponse(BaseModel):
    count: int
    reports: list[ReportSummary]


@router.get(
    "/reports",
    response_model=ReportsListResponse,
)
async def get_reports(
    principal: Annotated[Principal, Depends(verify_user_or_token)],
    since_minutes: int = Query(
        1440, ge=1, le=60 * 24 * 30, description="Look-back window in minutes"
    ),
    severity: Literal["informational", "low", "medium", "high", "critical"] | None = None,
    limit: int = Query(50, ge=1, le=500),
) -> ReportsListResponse:
    """List persisted correlation reports.

    Auth: dual — service token (Wazuh integrator path) OR Clerk JWT.

    Pragmatic decision (verdant-cobalt-uplink.md): the
    ``correlation_reports`` surface is Wazuh-fed for now — every row was
    written by the service-token-authenticated ``/v1/alerts/ingest``
    pipeline, and the table has no per-user ownership column. Letting a
    user-principal call this endpoint would either (a) leak every other
    Wazuh agent's alerts to that user, or (b) require a tenant model the
    schema doesn't yet support.

    Until per-user correlation reports land (TODO #51 — tenant model),
    user principals get an empty list here. User-visible analyses live
    in the cache surface (``/v1/analyze`` + ``/v1/analyze/status/{sha}``
    + the future ``/v1/me/analyses``), NOT this endpoint. The comment is
    here so a future reader doesn't think the empty response is an
    oversight.
    """
    if principal.kind == "user":
        # TODO(#51): per-user correlation reports once tenant model lands.
        return ReportsListResponse(count=0, reports=[])

    rows = await list_reports(since_minutes=since_minutes, severity=severity, limit=limit)
    return ReportsListResponse(
        count=len(rows),
        reports=[ReportSummary(**r) for r in rows],
    )


@router.get(
    "/reports/{report_id}",
    response_model=ReportDetail,
)
async def get_report_by_id(
    principal: Annotated[Principal, Depends(verify_user_or_token)],
    report_id: int = Path(..., ge=1, le=10**12),
) -> ReportDetail:
    """Fetch one persisted correlation report.

    Returns 404 if the id doesn't exist OR ``DATABASE_URL`` is unset
    (no DB ⇒ no rows ⇒ honest 404 rather than empty 200).

    Auth: dual — service token OR Clerk JWT. Per the same pragmatic
    decision documented on ``get_reports``, user principals always get
    a 404 here — correlation reports are Wazuh-fed + service-owned, and
    cross-tenant exposure would be the alternative. TODO(#51): per-user
    correlation reports once tenant model lands.

    Response carries the same fields as ``ReportSummary`` plus
    ``raw_markdown`` (the unparsed Sonnet output, useful when the
    section parser misses something the analyst wants to see) and
    ``alert`` (the original Wazuh envelope — agent / rule / data /
    full_log).

    The id range cap (1e12) prevents Python int overflow attacks at the
    pydantic validation layer.
    """
    if principal.kind == "user":
        # TODO(#51): per-user correlation reports once tenant model lands.
        raise HTTPException(status_code=404, detail="report not found")

    row = await get_report(report_id)
    if row is None:
        raise HTTPException(status_code=404, detail="report not found")

    # Some columns ship as None — the alert blob is BIG (capped at 200KB
    # at insert time); we pass it through as-is.
    return ReportDetail(**row)
