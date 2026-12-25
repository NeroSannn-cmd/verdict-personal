"""ZIP parts of an Office file that would unpack without bound.

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import io
import time
import tracemalloc
import zipfile

import pytest

from tests._cfb import compound_file, literal_chunk, vba_stream
from verdict_api.analyzers import office

pytest.importorskip("oletools.olevba")

MiB = 1024 * 1024
_URL = "http://a.example.com/t.dotm"
_REL = f'<Relationship Id="r" TargetMode="External" Target="{_URL}"/>'
_SOURCE = literal_chunk(b"Attribute VB_Name = 1\nSub AutoOpen()\n Shell 1\nEnd Sub\n")
_FILLER = literal_chunk(b"'" * 3000)
_VBA = compound_file(
    [("x", b"\0" * 16 + b"Attribut\0"), ("m", vba_stream(_SOURCE, _FILLER, _FILLER))]
)


def _zip(*parts: tuple[str, bytes, int]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body, method in parts:
            zf.writestr(name, body, compress_type=method)
    return buf.getvalue()


def _measured(data: bytes):
    tracemalloc.start()
    try:
        info, errors = office.analyze(data)
        return info, errors, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
@pytest.mark.parametrize("name", ["word/x.bin", "word/_rels/a.rels"])
def test_a_part_that_cannot_be_read_in_bounded_memory_is_not_unpacked(
    method: int, name: str
) -> None:
    data = _zip((name, bytes(64 * MiB), method))
    _info, errors, peak = _measured(data)
    assert peak < 16 * MiB
    assert any("unsupported compression" in e for e in errors)


def test_such_a_part_does_not_hide_the_macros_or_targets_beside_it() -> None:
    data = _zip(
        ("junk.bin", b"j" * 100, zipfile.ZIP_BZIP2),
        ("word/vbaProject.bin", _VBA, zipfile.ZIP_DEFLATED),
        ("word/_rels/a.rels", _REL.encode(), zipfile.ZIP_STORED),
    )
    info, errors = office.analyze(data)
    assert info.autoexec_triggers == ["autoopen"]
    assert info.external_relationships == [_URL]
    assert any("unsupported compression" in e for e in errors)


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_ordinary_compression_is_read_with_nothing_reported(method: int) -> None:
    info, errors = office.analyze(_zip(("word/vbaProject.bin", _VBA, method)))
    assert info.autoexec_triggers == ["autoopen"]
    assert errors == []


def _listed_again(name: str, copies: int, size: int) -> bytes:
    """One part of ``size`` compressed bytes that unpack to nothing, listed
    ``copies`` times in the central directory."""
    empty, last = b"\0\0\0\xff\xff", b"\x01\0\0\xff\xff"  # empty deflate blocks
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(name, empty * (size // 5) + last)
        entry = zf.filelist[0]
        entry.compress_type, entry.file_size, entry.CRC = zipfile.ZIP_DEFLATED, 0, 0
        zf.filelist.extend([entry] * (copies - 1))
    return buf.getvalue()


@pytest.mark.parametrize("name", ["word/x.bin", "word/_rels/a.rels"])
def test_a_part_listed_thousands_of_times_is_not_read_every_time(name: str) -> None:
    data = _listed_again(name, 4000, 2 * MiB)
    started = time.monotonic()
    _info, errors = office.analyze(data)
    assert time.monotonic() - started < 10
    assert any("ZIP" in e for e in errors)
