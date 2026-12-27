"""Stand-ins for a parser, run in the child process by ``test_isolation``."""

from __future__ import annotations

import os
import time


def echo(data: bytes, tag: str) -> tuple[bytes, str, int]:
    return data, tag, os.getpid()


def sleep(data: bytes, *_args: object) -> None:
    time.sleep(120)


def allocate(data: bytes, mib: str, *_args: object) -> int:
    return len(bytearray(int(mib) * 1024 * 1024))


def die(data: bytes, *_args: object) -> None:
    os._exit(3)


def fail(data: bytes, *_args: object) -> None:
    raise ValueError("synthetic")


def sleep_route(data: bytes, sha: str, name: str | None) -> None:
    sleep(data)


def die_route(data: bytes, sha: str, name: str | None) -> None:
    die(data)


def allocate_route(data: bytes, sha: str, name: str | None) -> None:
    allocate(data, "4096")
