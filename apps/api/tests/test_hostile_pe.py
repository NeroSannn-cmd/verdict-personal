"""A crafted PE must not pin the CPU or stall the rest of the API."""

from __future__ import annotations

import asyncio
import io
import os
import struct
import threading
import time

import httpx
import pytest

from verdict_api.analyzers import pe as pe_mod
from verdict_api.main import app


def build_pe(sections: int, raw_size: int, *, shared: bool = True) -> bytes:
    """A harmless PE32 whose section headers all point at the same raw bytes."""
    dos = b"MZ" + b"\0" * 58 + struct.pack("<I", 0x80)
    dos = dos.ljust(0x80, b"\0")
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x14C, sections, 0, 0, 0, 0xE0, 0x102)
    optional = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 1, 0, 0, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 0x200,
        4, 0, 0, 0, 4, 0, 0, 0x100000, 0x400, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"\0" * 128
    headers_len = 0x80 + len(coff) + len(optional) + 40 * sections
    start = (headers_len + 0x1FF) // 0x200 * 0x200
    table = b""
    for i in range(sections):
        offset = start if shared else start + i * raw_size
        table += struct.pack(
            "<8sIIIIIIHHI", b".s%d" % i, raw_size, 0x1000 + i * 0x1000, raw_size, offset,
            0, 0, 0, 0, 0x40000040,
        )
    body = os.urandom(raw_size if shared else raw_size * sections)
    return (dos + coff + optional + table).ljust(start, b"\0") + body


def test_overlapping_sections_are_measured_once() -> None:
    data = build_pe(64, 4 * 1024 * 1024)
    started = time.monotonic()
    info, errors = pe_mod.analyze(data)
    assert time.monotonic() - started < 2
    assert len(info.sections) == 64
    assert {s["entropy"] for s in info.sections} == {8.0}


def test_entropy_work_is_capped_for_partly_overlapping_sections(monkeypatch) -> None:
    measured: list[int] = []
    real = pe_mod._entropy
    monkeypatch.setattr(pe_mod, "_entropy", lambda d: measured.append(len(d)) or real(d))
    data = bytearray(build_pe(64, 1024 * 1024))
    # Shift each section by one 512-byte block, so no two are identical.
    table = 0x80 + 24 + 0xE0
    first = struct.unpack_from("<I", data, table + 20)[0]
    for i in range(64):
        struct.pack_into("<I", data, table + 40 * i + 20, first + 512 * i)
    info, errors = pe_mod.analyze(bytes(data))
    assert sum(measured) <= 2 * len(data)
    assert any(e.startswith("pe.sections: entropy skipped") for e in errors)
    assert [s["entropy"] for s in info.sections][-1] is None


def test_ordinary_sections_all_get_entropy() -> None:
    info, errors = pe_mod.analyze(build_pe(3, 4096, shared=False))
    assert [s["entropy"] > 7 for s in info.sections] == [True] * 3
    assert not [e for e in errors if "entropy" in e]


@pytest.mark.parametrize("data,expected", [(b"", 0.0), (b"a" * 100, 0.0), (b"ab" * 50, 1.0)])
def test_entropy_values(data: bytes, expected: float) -> None:
    assert pe_mod._entropy(data) == expected


def test_measuring_a_huge_section_does_not_stall_other_threads() -> None:
    data = os.urandom(1024) * (25 * 1024)
    stop = threading.Event()
    gaps: list[float] = []

    def tick() -> None:
        last = time.monotonic()
        while not stop.wait(0.005):
            now = time.monotonic()
            gaps.append(now - last)
            last = now

    other = threading.Thread(target=tick)
    other.start()
    try:
        time.sleep(0.05)
        pe_mod._entropy(data)
    finally:
        stop.set()
        other.join()
    assert max(gaps) < 0.3


@pytest.mark.parametrize("size", [1024 * 1024 - 1, 1024 * 1024, 1024 * 1024 + 1])
def test_entropy_is_the_same_across_piece_boundaries(size: int) -> None:
    half = size // 2
    assert pe_mod._entropy(b"a" * half + b"b" * half) == 1.0
    assert pe_mod._entropy(b"a" * size) == 0.0


async def test_health_answers_while_a_file_is_analysed(monkeypatch) -> None:
    real = pe_mod.analyze

    def slow(data):
        time.sleep(1.0)
        return real(data)

    monkeypatch.setattr(pe_mod, "analyze", slow)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as c:
        upload = asyncio.create_task(
            c.post("/v1/analyze", files={"file": ("a.exe", io.BytesIO(build_pe(1, 512)))})
        )
        worst, last = 0.0, time.monotonic()
        while not upload.done():
            assert (await c.get("/health")).status_code == 200
            await asyncio.sleep(0.05)
            now = time.monotonic()
            worst, last = max(worst, now - last), now
        assert (await upload).status_code == 200
    assert worst < 0.6
