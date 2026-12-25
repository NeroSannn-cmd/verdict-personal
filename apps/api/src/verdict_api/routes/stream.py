"""
Server-Sent Events (SSE) streaming endpoint for the dashboard.

Consumes Postgres LISTEN/NOTIFY events emitted by ``db/reports.py`` after
each ``correlation_reports`` insert and fans them out to dashboard tabs as
text/event-stream.

Why SSE (not WebSockets):
- One-way (server → client) is exactly what the dashboard needs — no
  client-to-server messaging on this channel. SSE matches the data
  direction.
- Native EventSource API in browsers — no library on the client.
- Survives Cloudflare Workers proxying as a long-lived HTTP/1.1 stream
  without any WebSocket-specific worker config.
- Auth posture matches the rest of the API (single ``X-Verdict-Token``
  check on connection — no separate handshake protocol).

Connection lifecycle:
- One dedicated psycopg async connection per subscriber. NOT pooled —
  ``LISTEN`` holds the connection open indefinitely, which would starve
  the main query pool.
- Heartbeat (``event: ping``) every 30s so corporate proxies / Cloudflare
  don't reap the connection as idle.
- Server-side disconnect after 10 min idle (no events, no heartbeat
  failures) to bound resource use.
- Hard cap of 20 concurrent subscribers (plan §11 risk: "SSE connections
  leaked / pile up"). A 21st request returns 503.

Auth: ``Depends(verify_alerts_token)`` like every other user-reachable
endpoint in this codebase. The token is checked on connection only —
once connected, the subscriber receives every event the channel emits
until disconnect.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import suppress

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from verdict_api.auth import verify_alerts_token
from verdict_api.config import settings
from verdict_api.db.reports import NOTIFY_CHANNEL

logger = logging.getLogger("verdict.routes.stream")

# Concurrency cap. Plan §11 risk mitigation. Tuned for testbed scale; a
# single Fly.io shared-cpu-1x instance with 512 MiB RAM can handle ~100
# idle psycopg connections before memory pressure shows up. 20 leaves
# generous headroom and matches the plan's spec.
_MAX_SUBSCRIBERS = 20
_active_subscribers = 0
_subscriber_lock = asyncio.Lock()

# Idle timeout: close the connection if no events arrive for this long.
# Heartbeats are emitted every 30s so a working subscriber resets this on
# the next heartbeat; a truly idle connection (no notifications + no
# heartbeats arriving from the server side) hits the timeout.
_IDLE_TIMEOUT_SECONDS = 600.0
_HEARTBEAT_INTERVAL_SECONDS = 30.0
# Inner-loop poll cadence. Long enough to be cheap; short enough that a
# client disconnect is observed within ~1s instead of waiting for the
# full _HEARTBEAT_INTERVAL_SECONDS to elapse. Critical for clean shutdown
# under TestClient + browser tab-close UX.
_POLL_INTERVAL_SECONDS = 1.0

router = APIRouter(prefix="/v1/stream", tags=["stream"])


def _sync_listen_loop(
    queue: asyncio.Queue[str],
    stop_flag: dict,
    loop: asyncio.AbstractEventLoop,
) -> None:
    """Run a blocking LISTEN loop on a worker thread; push payloads to queue.

    Why sync (not async psycopg): uvicorn 0.x on Windows installs the
    ProactorEventLoop policy regardless of what we install in main.py,
    and psycopg's async mode doesn't run on Proactor. Going through the
    sync API in a thread is event-loop-agnostic and matches the pattern
    in db/pool.py (sync psycopg + ``asyncio.to_thread``).

    The thread terminates when ``stop_flag['stop']`` is set or the
    connection drops. ``loop.call_soon_threadsafe`` is the only safe way
    to put items on an asyncio.Queue from a non-loop thread.
    """
    import psycopg  # noqa: PLC0415

    if not settings.database_url:
        return

    try:
        with psycopg.connect(settings.database_url, autocommit=True) as conn:
            with conn.cursor() as cur:
                cur.execute(f"LISTEN {NOTIFY_CHANNEL}")

            # psycopg's `notifies(timeout=...)` is a one-shot generator —
            # it returns when ``timeout`` elapses with no notifications,
            # NOT just when the next notification arrives. So we have to
            # wrap it in our own outer loop and re-enter every tick. The
            # short inner timeout keeps stop_flag responsive (~1s).
            while not stop_flag.get("stop"):
                for notify in conn.notifies(timeout=1.0):
                    if stop_flag.get("stop"):
                        break
                    if notify.channel != NOTIFY_CHANNEL:
                        continue
                    # Hop back onto the asyncio loop to put on the queue.
                    # ``put_nowait`` raises if full — we cap the queue at
                    # 100 items and drop oldest on overflow (a slow
                    # client should NOT back-pressure new alerts).
                    loop.call_soon_threadsafe(_offer, queue, notify.payload)
                    if stop_flag.get("stop"):
                        break
    except Exception as e:  # noqa: BLE001
        logger.warning("stream: LISTEN loop ended: %s", e)
        # Sentinel to signal listener-died on the consumer side.
        loop.call_soon_threadsafe(_offer, queue, None)


def _offer(queue: asyncio.Queue, item: str | None) -> None:
    """put_nowait, dropping oldest on overflow.

    A subscriber that's been disconnected or backpressured shouldn't be
    able to wedge new notifications. Cap is 100; if we exceed, we drop
    the oldest (FIFO eviction) and put the new one. Subscribers see a
    gap rather than a stall.
    """
    try:
        queue.put_nowait(item)
    except asyncio.QueueFull:
        with suppress(asyncio.QueueEmpty):
            queue.get_nowait()
        with suppress(asyncio.QueueFull):
            queue.put_nowait(item)


async def _start_listen_thread(
    queue: asyncio.Queue[str], stop_flag: dict
) -> bool:
    """Spawn the listen worker thread. Returns True if DB is configured."""
    if not settings.database_url:
        return False
    loop = asyncio.get_running_loop()
    # asyncio.to_thread schedules the work on the default thread pool and
    # returns a Future; we don't await it (the thread runs for the
    # subscriber's lifetime). We attach it to nothing — the stop_flag is
    # the only way to terminate it cleanly.
    asyncio.create_task(
        asyncio.to_thread(_sync_listen_loop, queue, stop_flag, loop)
    )
    return True


def _format_sse(event: str, data: str) -> bytes:
    """Format one SSE event per the spec.

    Each event ends with a blank line to flush the parser. ``data:`` lines
    are repeated for multi-line payloads — we keep payloads single-line
    JSON to avoid that complexity.
    """
    return f"event: {event}\ndata: {data}\n\n".encode()


async def _event_generator(
    request: Request,
) -> AsyncIterator[bytes]:
    """Yield SSE-formatted bytes for one subscriber.

    Resilient to:
    - DATABASE_URL unset (heartbeats only)
    - LISTEN connection drops (subscriber sees `event: error` then
      generator exits; the browser EventSource auto-reconnects)
    - Client disconnect (request.is_disconnected() polled every ~1s)

    Architecture: a worker thread runs blocking psycopg LISTEN; payloads
    arrive on an asyncio.Queue we drain here. Sync-psycopg-in-thread
    avoids the Windows ProactorEventLoop ↔ psycopg-async incompatibility
    and matches the pattern already in db/pool.py.
    """
    # Initial handshake — tells the dashboard the stream is alive even
    # if there are no events yet.
    yield _format_sse("hello", json.dumps({"channel": NOTIFY_CHANNEL}))

    queue: asyncio.Queue[str | None] = asyncio.Queue(maxsize=100)
    stop_flag: dict = {"stop": False}
    listen_started = await _start_listen_thread(queue, stop_flag)

    last_event_ts = asyncio.get_event_loop().time()
    elapsed_since_heartbeat = 0.0

    try:
        while True:
            if await request.is_disconnected():
                logger.debug("stream: client disconnected")
                break

            try:
                payload = await asyncio.wait_for(
                    queue.get(), timeout=_POLL_INTERVAL_SECONDS
                )
            except TimeoutError:
                # No event this tick — heartbeat if due, idle-timeout check.
                elapsed_since_heartbeat += _POLL_INTERVAL_SECONDS
                if elapsed_since_heartbeat >= _HEARTBEAT_INTERVAL_SECONDS:
                    yield _format_sse("ping", "{}")
                    elapsed_since_heartbeat = 0.0
                if (
                    listen_started
                    and asyncio.get_event_loop().time() - last_event_ts
                    > _IDLE_TIMEOUT_SECONDS
                ):
                    logger.info(
                        "stream: idle timeout (%.0fs); closing",
                        _IDLE_TIMEOUT_SECONDS,
                    )
                    break
                continue

            if payload is None:
                # Listener thread signalled end-of-stream (connection died).
                yield _format_sse(
                    "error",
                    json.dumps({"reason": "listen connection closed"}),
                )
                break

            yield _format_sse("alert", payload)
            last_event_ts = asyncio.get_event_loop().time()
            elapsed_since_heartbeat = 0.0
    finally:
        # Tell the listener thread to drop out on its next poll iteration.
        # The thread exits within ~1s (its conn.notifies(timeout=1.0)).
        stop_flag["stop"] = True


@router.get(
    "/alerts",
    dependencies=[Depends(verify_alerts_token)],
)
async def stream_alerts(request: Request) -> StreamingResponse:
    """SSE stream of new correlation reports.

    Emits one ``event: alert`` per insert into ``correlation_reports``
    (via the ``new_correlation_report`` LISTEN channel). Heartbeats every
    30s as ``event: ping`` to keep proxies happy. ``event: hello`` on
    connection, ``event: error`` if the listen connection drops.

    Status codes:
    - 200 + text/event-stream — connected, streaming
    - 401 — missing or wrong token (via verify_alerts_token)
    - 503 — concurrent-subscriber cap reached
    """
    global _active_subscribers

    async with _subscriber_lock:
        if _active_subscribers >= _MAX_SUBSCRIBERS:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"stream subscriber cap reached "
                    f"({_active_subscribers}/{_MAX_SUBSCRIBERS})"
                ),
            )
        _active_subscribers += 1

    async def _wrapped() -> AsyncIterator[bytes]:
        global _active_subscribers
        try:
            async for chunk in _event_generator(request):
                yield chunk
        finally:
            async with _subscriber_lock:
                _active_subscribers = max(0, _active_subscribers - 1)

    return StreamingResponse(
        _wrapped(),
        media_type="text/event-stream",
        headers={
            # Cloudflare and most reverse proxies need this to NOT buffer
            # the response; without it, events get held until the
            # connection closes.
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            # Hint to clients: we don't want the connection upgraded.
            "Connection": "keep-alive",
        },
    )


def get_active_subscriber_count() -> int:
    """Test/inspection helper — reads the module-level counter."""
    return _active_subscribers


def reset_subscriber_count_for_tests() -> None:
    """Test-only — reset counter between cases."""
    global _active_subscribers
    _active_subscribers = 0
