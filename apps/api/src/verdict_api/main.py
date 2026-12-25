import asyncio
import contextlib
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
from verdict_api.routes import (
    alerts,
    analyze,
    dashboard,
    detections,
    feedback,
    health,
    me,
    metrics,
    reports,
    stream,
)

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

    # Background retention cleanup. pg_cron is unavailable on Neon's managed
    # `postgres` DB (our role can't CREATE EXTENSION there), so the always-on
    # API runs the migrations' cleanup_*() functions on an interval itself —
    # deduplicated across Fly machines via a Postgres advisory lock, fail-open.
    # Only meaningful when a DB is configured (no-op in dev/test).
    cleanup_task: asyncio.Task | None = None
    if settings.database_url:
        from verdict_api.db.cleanup import cleanup_loop

        cleanup_task = asyncio.create_task(cleanup_loop())

    try:
        yield
    finally:
        if cleanup_task is not None:
            cleanup_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await cleanup_task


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
    """Catch-all for unhandled exceptions (the 500 path).

    Three jobs, in order of importance:
      1. Always return a clean, generic 500 to the caller — never leak a
         stack trace or internal detail (a security property: the trace goes
         to logs + the sink, not the wire).
      2. Log the full traceback so it's in ``fly logs``.
      3. Best-effort persist a row to ``error_events`` keyed by a short
         ``error_id`` we also hand back to the caller, so a beta tester can
         quote the id and we can pull the exact failure.

    This handler does NOT fire for HTTPException (401/404/429/…): those carry
    a more specific handler and are normal control flow, not errors. The sink
    write is fail-open — a persistence failure must never turn one 500 into
    two.
    """
    error_id = uuid.uuid4().hex
    _verdict_logger.error(
        "unhandled error %s on %s %s: %s",
        error_id,
        request.method,
        request.url.path,
        exc,
        exc_info=True,
    )
    try:
        from verdict_api.db.errors import record_error_event

        await record_error_event(
            error_id=error_id,
            method=request.method,
            path=request.url.path,
            status=500,
            exc_type=type(exc).__name__,
            exc_message=str(exc),
            env=settings.environment,
        )
    except Exception:  # noqa: BLE001 — never let the sink mask the original 500
        _verdict_logger.warning("error sink call raised for %s (swallowed)", error_id)
    return JSONResponse(
        status_code=500,
        content={"detail": "internal server error", "error_id": error_id},
    )


app.include_router(health.router)
app.include_router(metrics.router)
app.include_router(analyze.router)
app.include_router(detections.router)
app.include_router(alerts.router)
app.include_router(reports.router)
app.include_router(stream.router)
app.include_router(dashboard.router)
app.include_router(me.router)
app.include_router(feedback.router)
