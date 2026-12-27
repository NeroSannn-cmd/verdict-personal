"""Server-level safety middleware.

The API has no accounts, so these checks are what keeps it private to this
machine, together with the 127.0.0.1 bind:

* ``LocalRequestMiddleware`` rejects a foreign ``Host`` (DNS rebinding) and a
  foreign ``Origin`` (any web page can POST a multipart form to localhost
  without a CORS preflight). A repeated header is refused, so that no two
  readers of a request can disagree about which one counts.
* ``AdmissionMiddleware`` lets only a few uploads in at once, before their bytes
  are read, and drops a body that stops arriving.
* ``BodySizeLimitMiddleware`` caps the request body, both as declared and as
  received, so a chunked upload is cut off too.
* ``StripFingerprintHeadersMiddleware`` drops runtime-fingerprint headers and marks
  every response as not to be cached or sniffed.

The first three are plain ASGI: they must see every header and every body chunk.
"""

from __future__ import annotations

import asyncio
import re
import weakref

from starlette.exceptions import HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from verdict_api.config import settings

# 30 MiB. Chosen as 25 MiB analyze cap + 5 MiB headroom for multipart overhead.
HARD_BODY_LIMIT = 30 * 1024 * 1024
_TOO_LARGE = f"request body exceeds {HARD_BODY_LIMIT} bytes"

# host or [ipv6], then an optional port. Anything else is rejected.
_HOST_RE = re.compile(r"(?:\[([0-9a-f:.]+)\]|([a-z0-9.\-]+))(?::([0-9]{1,5}))?")


def host_name(header: str) -> str | None:
    """The host part of a ``Host`` header, or None if it is malformed."""
    m = _HOST_RE.fullmatch(header.lower())
    if not m or int(m.group(3) or 0) > 65535:
        return None
    return m.group(1) or m.group(2)


def _header_values(scope: Scope, name: bytes) -> list[str]:
    return [value.decode("latin-1") for key, value in scope["headers"] if key == name]


class LocalRequestMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return

        hosts = _header_values(scope, b"host")
        origins = _header_values(scope, b"origin")
        refusal = None
        if len(hosts) != 1 or host_name(hosts[0]) not in settings.allowed_hosts:
            refusal = (400, "host not allowed")
        # No Origin means the caller is not a web page (curl, a script).
        elif origins and (len(origins) > 1 or origins[0] not in settings.allowed_origins):
            refusal = (403, "origin not allowed")

        if refusal is None:
            await self.app(scope, receive, send)
        elif scope["type"] == "websocket":
            await send({"type": "websocket.close", "code": 1008})
        else:
            await JSONResponse({"detail": refusal[1]}, refusal[0])(scope, receive, send)


class AdmissionMiddleware:
    """Each upload is held in memory and parsed by a process of its own, so two
    run at a time, a few wait, and the rest are told to come back."""

    RUNNING = 2
    WAITING = 4
    BODY_IDLE_SECONDS = 30.0
    RETRY_AFTER_SECONDS = 10

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.held = 0
        # A semaphore belongs to the loop it was first used on.
        self._slots: weakref.WeakKeyDictionary = weakref.WeakKeyDictionary()

    async def _discard_body(self, receive: Receive) -> None:
        """Read and drop a body that will be refused, up to the body limit and
        while it keeps arriving. Nothing of it is kept."""
        read = 0
        try:
            async with asyncio.timeout(self.BODY_IDLE_SECONDS):
                while read <= HARD_BODY_LIMIT:
                    message = await receive()
                    if message["type"] != "http.request":
                        return
                    read += len(message.get("body", b""))
                    if not message.get("more_body"):
                        return
        except TimeoutError:
            return

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if not (
            scope["type"] == "http"
            and scope["method"] == "POST"
            and scope["path"] == "/v1/analyze"
        ):
            await self.app(scope, receive, send)
            return
        if self.held >= self.RUNNING + self.WAITING:
            # A reply sent while the body is still arriving is lost behind the
            # web proxy, which then shows a network error.
            try:
                await self._discard_body(receive)
            except HTTPException as e:  # over the limit; no handler is above here
                response = JSONResponse({"detail": e.detail}, e.status_code)
            else:
                response = JSONResponse(
                    {"detail": "too many uploads are being analysed"},
                    503,
                    headers={"Retry-After": str(self.RETRY_AFTER_SECONDS)},
                )
            await response(scope, receive, send)
            return

        body_done = False

        async def timed_receive() -> Message:
            nonlocal body_done
            if body_done:  # only a disconnect can follow, after any length of time
                return await receive()
            try:
                message = await asyncio.wait_for(receive(), self.BODY_IDLE_SECONDS)
            except TimeoutError:
                raise HTTPException(status_code=408, detail="the upload stalled") from None
            body_done = message["type"] != "http.request" or not message.get("more_body")
            return message

        loop = asyncio.get_running_loop()
        slot = self._slots.setdefault(loop, asyncio.Semaphore(self.RUNNING))
        self.held += 1
        try:
            async with slot:
                await self.app(scope, timed_receive, send)
        finally:
            self.held -= 1


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = _header_values(scope, b"content-length")
        if declared:
            value = declared[0]
            # int() alone would take "-1", "+5" and "1_000".
            if not (value.isascii() and value.isdigit() and len(value) <= 20):
                response = JSONResponse({"detail": "invalid Content-Length"}, 400)
                await response(scope, receive, send)
                return
            if int(value) > HARD_BODY_LIMIT:
                await JSONResponse({"detail": _TOO_LARGE}, 413)(scope, receive, send)
                return

        received = 0

        async def capped_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > HARD_BODY_LIMIT:
                    # FastAPI passes an HTTPException from the body read through.
                    raise HTTPException(status_code=413, detail=_TOO_LARGE)
            return message

        await self.app(scope, capped_receive, send)


# Header names that fingerprint the runtime stack.
_FINGERPRINT_HEADERS = ("server", "x-powered-by")


# Reports hold data from samples: keep them out of caches and content sniffing.
RESPONSE_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


class StripFingerprintHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        for header in _FINGERPRINT_HEADERS:
            if header in response.headers:
                del response.headers[header]
        response.headers.update(RESPONSE_HEADERS)
        return response
