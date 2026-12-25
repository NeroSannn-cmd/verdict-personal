"""
Windows-friendly uvicorn launcher for local development.

Why this exists: `python -m uvicorn ...` and `uvicorn ...` both call
`uvicorn.main` which (as of uvicorn 0.x) explicitly sets
``WindowsProactorEventLoopPolicy`` on Windows BEFORE importing the app
module — overriding the SelectorEventLoop policy that ``main.py`` tries
to install. The Proactor loop breaks ``psycopg`` async mode (used by
``routes/stream.py`` for LISTEN/NOTIFY), surfacing as:

    Psycopg cannot use the 'ProactorEventLoop' to run in async mode.

Fix: install the policy ourselves BEFORE importing uvicorn, then call
uvicorn.run() programmatically. This way our policy wins and SSE works.

On Linux (Fly.io production), uvicorn doesn't override the policy and
psycopg async is happy on the default loop, so this script is a no-op
beyond a thin uvicorn.run() wrapper.

Usage (local dev):
    .venv\\Scripts\\python.exe run.py

Replaces the ``python -m uvicorn verdict_api.main:app`` invocation
documented in older READMEs. CI / production should still use the
standard uvicorn entry point — Linux loops are fine.
"""

from __future__ import annotations

import asyncio
import sys

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

import uvicorn  # noqa: E402  — must come AFTER the policy install


def main() -> None:
    uvicorn.run(
        "verdict_api.main:app",
        host="127.0.0.1",
        port=8080,
        log_level="info",
        # Reload disabled — reload spawns a child process that doesn't
        # inherit the loop policy. If you want reload, use a different
        # workflow (re-run this script after edits).
        reload=False,
    )


if __name__ == "__main__":
    main()
