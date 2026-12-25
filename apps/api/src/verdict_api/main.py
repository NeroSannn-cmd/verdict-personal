import asyncio
import logging
import sys
from contextlib import asynccontextmanager

# Windows asyncio uses ProactorEventLoop by default, which psycopg (async mode)
# can't use. Force SelectorEventLoop on Windows before anything else. Safe for
# uvicorn on other platforms because we only set it when sys.platform == win32.
if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from verdict_api import __version__
from verdict_api.config import assert_safe_for_production, settings
from verdict_api.db.pool import probe_pool
from verdict_api.middleware import BodySizeLimitMiddleware, StripFingerprintHeadersMiddleware
from verdict_api.routes import analyze, detections, health

# Fail-fast in production if secrets/auth tokens are missing or still pinned to
# testbed defaults. No-op in development/test/staging. See
# docs/security/2026-05-06-pentest-audit.md finding H2.
assert_safe_for_production(settings)

# Surface our module loggers through uvicorn's stream handler. Without this
# our INFO messages are silently dropped.
_uv_logger = logging.getLogger("uvicorn")
_handler = _uv_logger.handlers[0] if _uv_logger.handlers else logging.StreamHandler()
_verdict_logger = logging.getLogger("verdict")
_verdict_logger.setLevel(logging.INFO)
_verdict_logger.addHandler(_handler)
_verdict_logger.propagate = False


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Warm-up + teardown for app-level resources.

    Why this exists: the DB pool is lazily constructed on first ``get_pool()``
    call. On Fly + Neon Launch tier, the FIRST /v1/analyze request after a
    deploy was paying:
      - psycopg pool construction (TCP + TLS handshake to Neon)
      - Neon's auto-suspend wake-up if the compute had idled
    …in serial, before the cache check could even run. Both are quick
    individually (~hundreds of ms each) but visible against the rest of the
    analyse latency budget. Warming on startup moves both costs to a place
    where they don't block a user request.

    Pool warm-up is best-effort: a Neon outage at app boot must NOT prevent
    the server from coming up — the cache layer + every route that touches
    the DB already handle ``pool is None`` / DB-down gracefully. Worst case
    on warm-up failure: the FIRST request after boot pays the construction
    cost we tried to avoid, identical to pre-warm-up behaviour.

    F19 (closed 2026-05-22): warm-up now executes a real ``SELECT 1`` via
    ``probe_pool()`` instead of just constructing the pool. Pre-F19, the
    ``ConnectionPool(open=True, min_size=0)`` constructor succeeded even
    with a wrong-password DSN, so the "warm-up complete" log line was
    misleadingly green for the entire 2026-05-20 outage window. Now a
    credential / connectivity failure surfaces in one specific WARNING
    line at boot so on-call sees the truth in ``fly logs`` before the
    first user request pays the cascade cost.
    """
    ok, err = await probe_pool()
    if ok and err is None:
        # Distinguish "no DB configured" from "DB probe passed" — the
        # first is normal in dev/test; the second is the prod happy path.
        from verdict_api.config import settings as _s  # local-import to avoid cycle at module load

        if _s.database_url:
            _verdict_logger.info("startup: db pool warm-up complete (SELECT 1 ok)")
        else:
            _verdict_logger.info("startup: DATABASE_URL unset, skipping pool warm-up")
    else:
        # Loud-fail log. Process keeps running — caches + every DB-touching
        # route gracefully handle a missing pool, and a transient Neon
        # blip at deploy time should not exit the app. But the line below
        # MUST surface in fly logs so on-call doesn't chase the
        # downstream PoolTimeout cascade as the root cause.
        _verdict_logger.warning(
            "startup: db pool warm-up FAILED (%s) — first request will pay reconnect cost; "
            "check DSN credentials / Neon status before treating downstream "
            "PoolTimeout as the root cause",
            err,
        )

    yield


# Disable interactive API docs in production. /docs + /redoc + /openapi.json
# leak the full request/response schema to anonymous callers (sanity audit
# 2026-05-10 finding H1). Devs still get them in development/test/staging.
_is_prod = settings.environment == "production"
app = FastAPI(
    title="Verdict API",
    version=__version__,
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
    openapi_url=None if _is_prod else "/openapi.json",
    lifespan=lifespan,
)

# Middleware order: Starlette's add_middleware prepends to the stack, so the
# LAST one added runs FIRST (outermost). We want body-size check to run before
# CORS so we reject huge payloads with minimal work — even cross-origin probes
# get short-circuited.
#
# CORS posture: header-token auth (X-Verdict-Token), not cookie-based —
# allow_credentials must stay False, otherwise an XSS on any allow-listed
# origin (any allowed origin) becomes an authenticated API-call
# vector via document.cookie / fetch credentials. Methods + headers are
# enumerated; "*" combined with credentials=True is forbidden by spec
# anyway, but explicit > terse here. Sanity audit 2026-05-10 finding H2.
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["X-Verdict-Token", "Content-Type", "Authorization"],
)
app.add_middleware(BodySizeLimitMiddleware)
# Added last → runs outermost, so it strips fingerprint headers from every
# response (including CORS-injected ones) on the way back to the client.
app.add_middleware(StripFingerprintHeadersMiddleware)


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
    )


app.include_router(health.router)
app.include_router(analyze.router)
app.include_router(detections.router)
