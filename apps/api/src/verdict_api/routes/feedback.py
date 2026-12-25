"""User "wrong verdict" feedback endpoint (P2 #13).

``POST /v1/feedback`` — a logged-in caller (or a service-token caller) reports
that an analysis verdict is wrong. The motivating case: a legit signed installer
(SteamSetup.exe) came back "Likely Malicious 95%". Beyond the regression-corpus
guard, this gives a real caller a live channel to flag a bad verdict; we mine
the ``verdict_feedback`` table to seed new golden-set anchors.

Auth posture
------------
Dual auth via ``verify_user_or_token`` — service token OR Clerk JWT — the same
posture as ``/v1/reports`` and ``/v1/analyze``. Anonymous callers are rejected
(401 in production; the dev-permissive fallback in ``auth.py`` applies only when
no token is configured, exactly as elsewhere). The endpoint is a pure write —
it never reads back another tenant's data — so there is no IDOR surface here.

Input handling (all caps enforced at the pydantic layer)
-------------------------------------------------------
* ``sha256``        — optional; must match ``^[a-f0-9]{64}$`` when present.
* ``report_id``     — optional; bounded ``1 <= id <= 1e12`` (Python-int-overflow
  guard, same bound as ``/v1/reports/{id}``).
* at least one of ``sha256`` / ``report_id`` must be supplied (a row referencing
  nothing is unactionable).
* ``verdict_wrong`` — required bool.
* ``reason``        — optional free text, hard-capped at 2000 chars. Stored as
  UNTRUSTED: parameterised insert only (never interpolated into SQL), and any
  future renderer MUST escape it.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, model_validator

from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.db.feedback import record_feedback

router = APIRouter(prefix="/v1", tags=["feedback"])

# Hard cap on the free-text reason. Kept in sync with the DB CHECK constraint
# (migration 013) and the defensive cap in db/feedback.py.
_MAX_REASON = 2000


class FeedbackRequest(BaseModel):
    """Body for ``POST /v1/feedback``.

    ``model_config`` forbids extra fields so a caller can't smuggle an unexpected
    key (e.g. an attempt to set ``submitted_by`` — that is server-derived from
    the authenticated principal, never client-supplied).
    """

    model_config = {"extra": "forbid"}

    sha256: str | None = Field(
        default=None,
        pattern=r"^[a-f0-9]{64}$",
        description="Lower-hex sha256 of the analysed sample whose verdict is contested.",
    )
    report_id: int | None = Field(
        default=None,
        ge=1,
        le=10**12,
        description="Id of the correlation report whose verdict is contested.",
    )
    verdict_wrong: bool = Field(
        ...,
        description="True if the caller asserts the produced verdict is wrong.",
    )
    reason: str | None = Field(
        default=None,
        max_length=_MAX_REASON,
        description=(
            "Optional free-text explanation. Stored as UNTRUSTED text — never "
            "interpolated into SQL; any renderer MUST escape it."
        ),
    )

    @model_validator(mode="after")
    def _require_a_target(self) -> FeedbackRequest:
        """A feedback row must reference a sample or a report — reject neither."""
        if self.sha256 is None and self.report_id is None:
            raise ValueError("one of 'sha256' or 'report_id' is required")
        return self


class FeedbackAck(BaseModel):
    """Small JSON acknowledgement returned on success."""

    ok: bool = True
    id: int | None = Field(
        default=None,
        description="Stored row id, or null when no DATABASE_URL is configured.",
    )
    stored: bool = Field(
        ...,
        description="True if the row was persisted; false if accepted but not stored (no DB).",
    )
    created_at: datetime | None = None


def _principal_tag(principal: Principal) -> str:
    """Derive a non-PII ``submitted_by`` tag from the authenticated principal.

    Service callers are recorded as ``"service"``; user callers as
    ``"user:<sub>"`` (the opaque Clerk id, not an email). Never echoes anything
    client-controlled into storage.
    """
    if principal.kind == "user" and principal.user_id:
        return f"user:{principal.user_id}"
    return "service"


@router.post(
    "/feedback",
    response_model=FeedbackAck,
    status_code=201,
)
async def submit_feedback(
    body: FeedbackRequest,
    principal: Annotated[Principal, Depends(verify_user_or_token)],
) -> FeedbackAck:
    """Record a "this verdict is wrong" report.

    Auth: dual — service token OR Clerk JWT (``verify_user_or_token``). The
    dependency runs BEFORE any DB work, so an unauthenticated caller never
    touches storage.

    Returns 201 with a small ack. When ``DATABASE_URL`` is unset (dev/test) the
    submission is accepted but not persisted (``stored=false``) rather than
    500ing — feedback is best-effort and must never be a hard failure for the
    caller.
    """
    submitted_by = _principal_tag(principal)
    result = await record_feedback(
        sha256=body.sha256,
        report_id=body.report_id,
        verdict_wrong=body.verdict_wrong,
        # pydantic already capped this at _MAX_REASON; db/feedback caps again.
        reason=body.reason,
        submitted_by=submitted_by,
    )
    if result is None:
        # No DB configured — accept the feedback, signal it wasn't stored.
        return FeedbackAck(ok=True, id=None, stored=False, created_at=None)
    return FeedbackAck(
        ok=True,
        id=result.get("id"),
        stored=True,
        created_at=result.get("created_at"),
    )
