from fastapi import APIRouter

from verdict_api import __version__
from verdict_api.config import settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__, "env": settings.environment}
