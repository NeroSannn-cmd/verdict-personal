"""Start the API on 127.0.0.1, port 8080 unless ``--port`` says otherwise.

    uv run --directory apps/api python run.py
"""

from __future__ import annotations

import argparse
import sys

import uvicorn


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args(argv or [])
    uvicorn.run(
        "verdict_api.main:app",
        host="127.0.0.1",
        port=args.port,
        log_level="info",
        # No proxy sits in front, so never take the client address from headers.
        proxy_headers=False,
        server_header=False,
    )


if __name__ == "__main__":
    main(sys.argv[1:])
