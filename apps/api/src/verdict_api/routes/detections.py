"""``GET /v1/detections/{sha256}``: detection-pack export for a finished report.

Returns YARA, Sigma, Splunk, Elastic and Sentinel rules pinned to the analysed
sample (see :mod:`verdict_api.detections`). 404 if no report for the hash is
held in memory.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, HTTPException, Path

from verdict_api.detections import build_detection_pack
from verdict_api.schemas.detections import DetectionPack
from verdict_api.store import reports

router = APIRouter(prefix="/v1", tags=["detections"])


@router.get("/detections/{sha256}", response_model=DetectionPack)
async def get_detections(
    sha256: Annotated[str, Path(pattern=r"^[a-f0-9]{64}$")],
) -> DetectionPack:
    result = reports.get(sha256)
    if result is None:
        raise HTTPException(status_code=404, detail="no report for this hash")
    return build_detection_pack(result)
