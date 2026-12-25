"""``GET /v1/detections/{sha256}`` — IOC-pinned detection-pack export.

Surface for the report page's "Detection pack" panel. Returns YARA / Sigma /
Splunk / Elastic / Sentinel rules pinned to the analysed sample's SHA-256 and
extracted network indicators (see :mod:`verdict_api.detections`).

Auth posture
------------
``verify_user_or_token`` — same dual-auth as ``/v1/analyze``:

* **user principal** (Clerk JWT via the web proxy) — must be **Researcher+**.
  Community tier gets 403. The user only sees detection packs for analyses
  they own (``get_cached`` is ownership-scoped — the IDOR boundary lives in
  its WHERE clause, not here).
* **service principal** (testbed / Wazuh integrator) — allowed, no tier gate,
  sees any cached row.

Read-only: this endpoint NEVER bumps the daily quota — generating rules from
an already-completed analysis is not a fresh analysis.
"""

from __future__ import annotations

import logging
import re
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, status

from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.db.cache import get_cached
from verdict_api.db.users import get_quota_state, upsert_user
from verdict_api.detections import build_detection_pack
from verdict_api.schemas.detections import DetectionPack

logger = logging.getLogger("verdict.routes.detections")

router = APIRouter(prefix="/v1", tags=["detections"])

# Tiers entitled to the detection pack. Community (free) is excluded — the
# pack is a paid Researcher+ deliverable. team/enterprise included for when
# those tiers sell; gating on the tier STRING (not the quota, which falls
# back to community for unsold tiers) keeps the entitlement correct.
PAID_DETECTION_TIERS = frozenset({"researcher", "pro", "team", "enterprise"})

_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


@router.get("/detections/{sha256}", response_model=DetectionPack)
async def get_detections(
    sha256: Annotated[str, Path(min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")],
    principal: Annotated[Principal, Depends(verify_user_or_token)],
) -> DetectionPack:
    # Defence in depth — the Path pattern already enforces this, but a future
    # refactor that loosens the annotation shouldn't open a malformed-key path.
    if not _SHA256_RE.match(sha256):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="invalid sha256")

    # Tier gate for user principals. Service principals (testbed / integrator)
    # skip the gate entirely — they have no tier and never touch the users table.
    if principal.kind == "user":
        if not principal.user_id:
            # A user principal with no id is a contract violation upstream; refuse.
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required"
            )
        # Ensure the row exists before reading tier — mirrors /v1/me + /v1/analyze.
        # upsert degrades silently; get_quota_state raises on DB failure, which
        # surfaces as a 500 (correctness gate — never fail-open to a paid feature).
        await upsert_user(clerk_user_id=principal.user_id, email=principal.email)
        quota_state = await get_quota_state(principal.user_id)
        tier = quota_state.get("tier")
        if tier not in PAID_DETECTION_TIERS:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "tier_required",
                    "required": "researcher",
                    "tier": tier,
                    "message": (
                        "The detection pack is a Researcher feature. "
                        "Upgrade to export validated detection rules."
                    ),
                },
            )

    # Fetch the completed analysis. Ownership-scoped for user principals.
    result = await get_cached(sha256, principal=principal)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="no analysis found for this hash on your account",
        )

    return build_detection_pack(result)
