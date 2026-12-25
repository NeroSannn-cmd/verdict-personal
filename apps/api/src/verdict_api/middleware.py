"""Server-level safety middleware.

Enforces a hard request-body cap before any route handler runs. Without this,
a malicious client could stream gigabytes before our route-level streaming
check fires, wasting bandwidth.

Known limitation: a client using `Transfer-Encoding: chunked` without
`Content-Length` bypasses this header check. The route-level streaming cap in
analyze.py still applies, so the worst-case waste is bounded by that cap
(currently 25 MB). If we ever need a hard server-side cap regardless of
encoding, add a streaming reader here that aborts on byte count.

Also strips runtime-fingerprint response headers (server / x-powered-by) so an
attacker can't map our exact stack to known CVEs. Note: the Fly edge proxy adds
its own `server: Fly/...` header *after* this app, so this only removes
app-origin fingerprints; the edge one needs a proxy-layer strip.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

# 30 MiB. Chosen as 25 MiB analyze cap + 5 MiB headroom for multipart overhead.
HARD_BODY_LIMIT = 30 * 1024 * 1024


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


# Header names that fingerprint the runtime stack. Lower-cased; Starlette's
# header store is case-insensitive on lookup but we delete by the canonical
# lower-case key.
_FINGERPRINT_HEADERS = ("server", "x-powered-by")


class StripFingerprintHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header in _FINGERPRINT_HEADERS:
            if header in response.headers:
                del response.headers[header]
        return response
