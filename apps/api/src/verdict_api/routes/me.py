"""User-self endpoints for the M2-UI surface.

Two routes:

* ``GET /v1/me`` — quota state + tier + identity for the signed-in user.
  Gated by Clerk JWT (user principals only); service-token callers get
  403 because the response shape is meaningless without a Clerk identity.

* ``GET /v1/analyze/status/{sha256}`` — poll endpoint for the upload-
  analyze UX. The web layer POSTs to /v1/analyze, then polls this route
  until the cached row's verdict transitions from NULL → set. Three
  states:
    - 404: no row matching ``(sha256, principal=user)`` exists, so we
      have nothing to tell this user about (also covers the "you can't
      see another user's row" IDOR path — same 404 regardless of why).
    - 200 ``{"state":"running",...}``: row exists, verdict still NULL
      (extractors landed, LLM chain in flight).
    - 200 ``{"state":"done","sha256","redirect_to":"/report/{sha}"}``.

The "in-flight" model is best-effort: we don't have a separate scratch
table for in-flight extractions. The cache row is written ONCE at the
end of /v1/analyze with verdict=None when the LLM chain returns None
(skipped / no API key / partial failure), so a NULL verdict here can
mean either "still running" OR "finished, no verdict". For M2 we accept
this ambiguity — the UI will retry-with-backoff and the worst case is
one extra poll round-trip.
"""

from __future__ import annotations

import logging
import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path
from pydantic import BaseModel

from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.db.cache import get_cached
from verdict_api.db.users import get_quota_state, upsert_user

logger = logging.getLogger("verdict.routes.me")

router = APIRouter(prefix="/v1", tags=["me"])


# Re-use the cache module's sha256 guard shape so a malformed path param
# turns into a clean 404 rather than a SQL round-trip with a guaranteed
# miss.
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


class MeResponse(BaseModel):
    clerk_user_id: str
    email: str | None
    tier: str
    analyses_today: int
    quota_limit: int
    remaining: int
    reset_at: Any  # datetime — Pydantic v2 will serialise to ISO-8601


class AnalyzeStatusRunning(BaseModel):
    state: str  # "running"
    started_at: Any  # datetime


class AnalyzeStatusDone(BaseModel):
    state: str  # "done"
    sha256: str
    redirect_to: str


@router.get("/me", response_model=MeResponse)
async def get_me(
    principal: Annotated[Principal, Depends(verify_user_or_token)],
) -> MeResponse:
    """Return the signed-in user's identity + quota state.

    Service tokens get 403 — the response shape (tier, analyses_today,
    reset_at) only makes sense for a user principal. A service caller
    poking this endpoint is almost certainly a misconfigured client and
    we'd rather fail loudly than silently return a placeholder.
    """
    if principal.kind == "service":
        raise HTTPException(
            status_code=403,
            detail="/v1/me is only meaningful for user principals; "
                   "service tokens have no quota or tier",
        )

    # principal.kind == "user" → user_id is guaranteed non-empty by
    # verify_user_or_token's sub-claim check.
    #
    # Upsert FIRST. /v1/me is frequently the very first authenticated call a
    # brand-new signup makes (the account page loads before they ever run an
    # analysis), and get_quota_state RAISES if the user has no row yet
    # ("call upsert_user before get_quota_state") — which surfaced as a 500
    # on the account page for every new user. analyze.py already upserts
    # before bump_quota for exactly this reason; mirror it here so the row
    # is created on demand. upsert_user swallows its own DB errors, so this
    # can't add a new failure mode to the endpoint.
    await upsert_user(clerk_user_id=principal.user_id, email=principal.email)  # type: ignore[arg-type]
    state = await get_quota_state(principal.user_id)  # type: ignore[arg-type]
    return MeResponse(
        clerk_user_id=principal.user_id,  # type: ignore[arg-type]
        email=principal.email,
        tier=state["tier"],
        analyses_today=state["analyses_today"],
        quota_limit=state["quota_limit"],
        remaining=state["remaining"],
        reset_at=state["analyses_today_reset_at"],
    )


@router.get("/analyze/status/{sha256}")
async def get_analyze_status(
    principal: Annotated[Principal, Depends(verify_user_or_token)],
    sha256: str = Path(..., min_length=64, max_length=64),
) -> Any:
    """Poll the status of a previously-submitted analysis.

    Returns one of three shapes:
      * HTTP 404 — no row exists for this (sha, principal). For user
        principals this also covers "the row exists but is owned by
        someone else" — same 404 either way (don't leak existence).
      * HTTP 200 ``{"state": "running", "started_at": ...}`` — row
        exists, verdict still NULL (LLM chain hasn't filled it in yet).
      * HTTP 200 ``{"state": "done", "sha256": ..., "redirect_to": ...}``
        — verdict is set, the UI should navigate to the report.
    """
    if not _SHA256_RE.match(sha256.lower()):
        # FastAPI Path validation already constrains length, but the
        # character set isn't checked. A malformed sha is functionally a
        # 404 (no row could match).
        raise HTTPException(status_code=404, detail="not found")

    cached = await get_cached(sha256.lower(), principal=principal)
    if cached is None:
        raise HTTPException(status_code=404, detail="not found")

    if cached.verdict is None:
        return {
            "state": "running",
            "started_at": cached.received_at,
        }

    return {
        "state": "done",
        "sha256": cached.sha256,
        "redirect_to": f"/report/{cached.sha256}",
    }
