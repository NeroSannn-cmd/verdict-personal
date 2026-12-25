"""Start the API on 127.0.0.1:8080.

    uv run --directory apps/api python run.py
"""

from __future__ import annotations

import uvicorn


def main() -> None:
    uvicorn.run(
        "verdict_api.main:app",
        host="127.0.0.1",
        port=8080,
        log_level="info",
        # No proxy sits in front, so never take the client address from headers.
        proxy_headers=False,
        server_header=False,
    )


if __name__ == "__main__":
    main()
