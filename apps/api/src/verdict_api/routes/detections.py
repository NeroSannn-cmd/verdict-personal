"""``GET /v1/detections/{analysis_id}``: detection-pack export for one analysis.

Returns YARA, Sigma, Splunk, Elastic and Sentinel rules pinned to the analysed
sample (see :mod:`verdict_api.detections`). The pack names the uploaded file,
so it is keyed on the analysis, never on the file hash. 404 if no report is
stored under the id.
"""

from __future__ import annotations

from fastapi import APIRouter

from verdict_api.detections import build_detection_pack
from verdict_api.routes._ids import AnalysisId, load_report
from verdict_api.schemas.detections import DetectionPack

router = APIRouter(prefix="/v1", tags=["detections"])


@router.get("/detections/{analysis_id}", response_model=DetectionPack)
async def get_detections(analysis_id: AnalysisId) -> DetectionPack:
    return build_detection_pack(await load_report(analysis_id))
