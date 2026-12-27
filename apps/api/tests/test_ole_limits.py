"""Office parsing libraries must stay bounded on small hostile files.

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import base64
import io
import struct
import time
import tracemalloc
import warnings
import zipfile
import zlib

import pytest

from tests._cfb import BOMB_CHUNK, compound_file, literal_chunk, vba_stream
from verdict_api.analyzers import _olevba_limits, office

pytest.importorskip("oletools.olevba")

_FILLER = literal_chunk(b"'" * 3000)
_SOURCE = literal_chunk(b"Attribute VB_Name = 1\nSub AutoOpen()\n Shell 1\nEnd Sub\n")
# The scan finds a module by these bytes, three bytes into its compressed stream.
_MARKER = ("WordDocument", b"\0" * 16 + b"Attribut\0")


def _module(*chunks: bytes) -> bytes:
    """A module stream of at least 4 KiB, so that no padding follows it."""
    return vba_stream(*chunks, _FILLER, _FILLER)


def _bomb(chunks: int) -> bytes:
    return _module(literal_chunk(b"Attribut"), *[BOMB_CHUNK] * chunks)


def _timed(data: bytes, seconds: float):
    started = time.monotonic()
    info, errors = office.analyze(data)
    assert time.monotonic() - started < seconds
    return info, errors


def _limit_errors(errors: list[str]) -> list[str]:
    return [e for e in errors if "limit" in e]


def test_ordinary_macro_is_read_with_no_limit_reported() -> None:
    info, errors = office.analyze(compound_file([_MARKER, ("m", _module(_SOURCE))]))
    assert info.autoexec_triggers == ["autoopen"]
    assert info.suspicious_patterns == ["shell"]
    assert errors == []


def test_expanding_macro_stream_is_cut_and_later_modules_are_still_read() -> None:
    # About 82 MiB of source from 126 KiB.
    data = compound_file([_MARKER, ("bomb", _bomb(20_000)), ("m", _module(_SOURCE))])
    info, errors = _timed(data, 8.0)
    assert info.autoexec_triggers == ["autoopen"]
    assert _limit_errors(errors)


def test_many_expanding_streams_stop_at_the_total_limit() -> None:
    bombs = [(f"b{i}", _bomb(1_500)) for i in range(12)]  # 6 MiB each
    info, errors = _timed(compound_file([_MARKER, *bombs]), 15.0)
    assert info.has_macros
    assert _limit_errors(errors)


def test_stream_listed_many_times_is_not_read_every_time() -> None:
    data = compound_file([("x", bytes(4 * 1024 * 1024))], aliases=2_000)
    info, errors = _timed(data, 8.0)
    assert _limit_errors(errors)


@pytest.mark.parametrize("declared", [16 * 1024 * 1024, 0xFFFFFFF0], ids=["16MiB", "4GiB"])
def test_looping_sector_chain_is_stopped(declared: int) -> None:
    data = compound_file([("x", b"Attribut\0")], declared_size=declared, loop=True)
    tracemalloc.start()
    try:
        _info, errors = _timed(data, 30.0)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert errors
    assert peak < 200 * 1024 * 1024


def _mht(payload_size: int) -> bytes:
    """Looks like a cut-off .docx, so that olevba reads it as MHTML."""
    head = b"ActiveMime".ljust(0x1E, b"\0") + struct.pack("<H", 4)
    mso = head.ljust(0x32, b"\0") + zlib.compress(bytes(payload_size))
    return (
        b"PK\x03\x04\nMIME-Version: 1.0\nX-Name: [Content_Types].xml\n"
        + b"Content-Type: multipart/related; boundary=b\n\n--b\n"
        + b"Content-Transfer-Encoding: base64\n\n"
        + base64.encodebytes(mso)
        + b"\n--b--\n"
    )


def test_a_mime_shaped_package_is_not_handed_to_olevba() -> None:
    data = _mht(256 * 1024 * 1024)
    tracemalloc.start()
    try:
        _info, errors = _timed(data, 20.0)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert any("macros were not checked" in e for e in errors)
    assert peak < 100 * 1024 * 1024


def test_repeated_zip_names_cannot_multiply_a_macro_part(monkeypatch) -> None:
    from oletools import olevba

    calls: list[int] = []
    monkeypatch.setattr(olevba, "VBA_Parser", lambda *a, **k: calls.append(1))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf, warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for _ in range(8):
            zf.writestr("word/a.bin", b"x")
        # The reader by name gets this last entry, once per listing of the name.
        zf.writestr("word/a.bin", bytes.fromhex("d0cf11e0a1b11ae1") + bytes(8 * 1024 * 1024))
    _info, errors = office.analyze(buf.getvalue())
    assert calls == []
    assert any("too large" in e for e in errors)


def test_more_than_the_module_limit_is_reported() -> None:
    modules = [(f"m{i}", _module(_SOURCE)) for i in range(office._MAX_MACROS + 1)]
    info, errors = office.analyze(compound_file([_MARKER, *modules]))
    assert info.macro_count == office._MAX_MACROS
    assert any("modules" in e for e in errors)
    info, errors = office.analyze(compound_file([_MARKER, *modules[:-2]]))
    assert not errors


def test_bounded_decompressor_matches_the_library() -> None:
    from oletools import olevba

    original = olevba.decompress_stream
    tokens = struct.pack("<H", 0xB000 | 7) + b"\x08abc" + struct.pack("<H", 0x2000) + b"de"
    stream = vba_stream(literal_chunk(b"Attribute x\n" * 40), tokens, BOMB_CHUNK, _FILLER)
    expected = original(bytearray(stream))
    with _olevba_limits.limits() as budget:
        assert olevba.decompress_stream(bytearray(stream)) == expected
        with pytest.raises(ValueError):
            olevba.decompress_stream(bytearray(b"\x01\x00\x00"))
    assert not budget.notes


@pytest.mark.parametrize("extra,cut", [(0, False), (1, True)], ids=["at", "over"])
def test_macro_stream_limit_boundary(monkeypatch, extra: int, cut: bool) -> None:
    from oletools import olevba

    monkeypatch.setattr(_olevba_limits, "MAX_MACRO_STREAM", 2 * 4096 - extra)
    with _olevba_limits.limits() as budget:
        out = olevba.decompress_stream(bytearray(vba_stream(BOMB_CHUNK, BOMB_CHUNK)))
    assert len(out) == 2 * 4096 - extra
    assert bool(budget.notes) is cut


def test_powerpoint_storage_is_limited(monkeypatch) -> None:
    from oletools import ppt_parser

    monkeypatch.setattr(_olevba_limits, "MAX_ZLIB_PART", 1024)
    monkeypatch.setattr(_olevba_limits, "MAX_STORAGES", 2)
    packed = zlib.compress(bytes(4096))
    with _olevba_limits.limits() as budget:
        for _ in range(2):
            out, read, err = ppt_parser.iterative_decompress(io.BytesIO(packed), len(packed))
            assert (len(out), read, err) == (1024, len(packed), None)
        with pytest.raises(_olevba_limits.LimitReached):
            ppt_parser.iterative_decompress(io.BytesIO(packed), len(packed))
    assert budget.notes


def test_library_is_unchanged_outside_the_limits() -> None:
    from oletools import olevba

    with _olevba_limits.limits():
        pass
    assert len(olevba.decompress_stream(bytearray(vba_stream(*[BOMB_CHUNK] * 4000)))) == 4000 * 4096
