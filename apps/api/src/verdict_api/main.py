import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from verdict_api import __version__
from verdict_api.middleware import (
    RESPONSE_HEADERS,
    AdmissionMiddleware,
    BodySizeLimitMiddleware,
    LocalRequestMiddleware,
    StripFingerprintHeadersMiddleware,
)
from verdict_api.routes import analyze, detections, health

# Surface our module loggers through uvicorn's stream handler. Without this
# our INFO messages are silently dropped.
_uv_logger = logging.getLogger("uvicorn")
_handler = _uv_logger.handlers[0] if _uv_logger.handlers else logging.StreamHandler()
_verdict_logger = logging.getLogger("verdict")
_verdict_logger.setLevel(logging.INFO)
_verdict_logger.addHandler(_handler)
_verdict_logger.propagate = False


# The /docs and /redoc pages load scripts from a CDN, which would then run on
# the API's own origin next to the stored reports. /openapi.json stays.
app = FastAPI(title="Verdict API", version=__version__, docs_url=None, redoc_url=None)

# add_middleware prepends, so the LAST one added runs first (outermost).
# No CORS middleware: the web app calls the API from its own server, so no
# browser page ever needs to read a response from here.
app.add_middleware(AdmissionMiddleware)
app.add_middleware(BodySizeLimitMiddleware)
# Reject foreign Host/Origin before any body is read.
app.add_middleware(LocalRequestMiddleware)
# Added last, so it strips fingerprint headers from every response.
app.add_middleware(StripFingerprintHeadersMiddleware)


@app.exception_handler(RequestValidationError)
async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    """Say which field was wrong, never what was sent: the default 422 body
    echoes the submitted value, which here can be a sample's content."""
    return JSONResponse(
        status_code=422,
        content={
            "detail": [
                {"loc": list(e["loc"]), "type": e["type"], "msg": "invalid value"}
                for e in exc.errors()
            ]
        },
    )


@app.exception_handler(Exception)
async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Return a generic 500 with an id; the traceback goes to the log only."""
    error_id = uuid.uuid4().hex
    _verdict_logger.error(
        "unhandled error %s on %s %r: %s",
        error_id,
        request.method,
        request.url.path,
        type(exc).__name__,
        exc_info=True,
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "internal server error", "error_id": error_id},
        headers=RESPONSE_HEADERS,
    )


app.include_router(health.router)
app.include_router(analyze.router)
app.include_router(detections.router)
