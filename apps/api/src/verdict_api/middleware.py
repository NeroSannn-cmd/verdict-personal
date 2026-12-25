"""Server-level safety middleware.

The API has no accounts, so these checks are what keeps it private to this
machine, together with the 127.0.0.1 bind:

* ``LocalRequestMiddleware`` rejects a foreign ``Host`` (DNS rebinding) and a
  foreign ``Origin`` (any web page can POST a multipart form to localhost
  without a CORS preflight).
* ``BodySizeLimitMiddleware`` caps the declared request body. A chunked request
  has no ``Content-Length``; the route's own streaming cap still applies.
* ``StripFingerprintHeadersMiddleware`` drops runtime-fingerprint headers.
"""

from __future__ import annotations

import re

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from verdict_api.config import settings

# 30 MiB. Chosen as 25 MiB analyze cap + 5 MiB headroom for multipart overhead.
HARD_BODY_LIMIT = 30 * 1024 * 1024

# host or [ipv6], then an optional port. Anything else is rejected.
_HOST_RE = re.compile(r"^(?:\[([0-9a-f:.]+)\]|([a-z0-9.\-]+))(?::\d{1,5})?$")


def host_name(header: str) -> str | None:
    """The host part of a ``Host`` header, or None if it is malformed."""
    m = _HOST_RE.match(header.lower())
    return (m.group(1) or m.group(2)) if m else None


class LocalRequestMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        host = request.headers.get("host", "")
        if host_name(host) not in settings.allowed_hosts:
            return JSONResponse({"detail": "host not allowed"}, status_code=400)
        origin = request.headers.get("origin")
        if (
            origin is not None
            and origin not in settings.cors_origins
            and origin != f"{request.url.scheme}://{host}"
        ):
            return JSONResponse({"detail": "origin not allowed"}, status_code=403)
        return await call_next(request)


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                size = int(cl)
            except ValueError:
                return JSONResponse({"detail": "invalid Content-Length"}, status_code=400)
            if size > HARD_BODY_LIMIT:
                return JSONResponse(
                    {"detail": f"request body exceeds {HARD_BODY_LIMIT} bytes"},
                    status_code=413,
                )
        return await call_next(request)


# Header names that fingerprint the runtime stack.
_FINGERPRINT_HEADERS = ("server", "x-powered-by")


class StripFingerprintHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header in _FINGERPRINT_HEADERS:
            if header in response.headers:
                del response.headers[header]
        return response
