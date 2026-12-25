"""The ``analysis_id`` path parameter and the lookup behind it."""

from __future__ import annotations

from typing import Annotated

from fastapi import HTTPException, Path
from fastapi.concurrency import run_in_threadpool

from verdict_api.schemas.analysis import AnalysisResult
from verdict_api.store import reports

# A canonical lower-case uuid4, the only form the store issues.
AnalysisId = Annotated[
    str,
    Path(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"),
]


async def load_report(analysis_id: str) -> AnalysisResult:
    """Read one report off the event loop, or raise 404."""
    result = await run_in_threadpool(reports.get, analysis_id)
    if result is None:
        raise HTTPException(status_code=404, detail="no report with this id")
    return result
