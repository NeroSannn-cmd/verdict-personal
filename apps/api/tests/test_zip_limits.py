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
from verdict_api.analyzers import _olevba_limits, office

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


_PACKED = [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA]
_IDS = ["bzip2", "lzma"]


@pytest.mark.parametrize("method", _PACKED, ids=_IDS)
def test_macros_and_targets_in_a_bzip2_or_lzma_part_are_found(method: int) -> None:
    info, errors = office.analyze(
        _zip(("word/vbaProject.bin", _VBA, method), ("word/_rels/a.rels", _REL.encode(), method))
    )
    assert info.autoexec_triggers == ["autoopen"]
    assert info.external_relationships == [_URL]
    assert errors == []


@pytest.mark.parametrize("method", _PACKED, ids=_IDS)
@pytest.mark.parametrize("name", ["word/x.bin", "word/_rels/a.rels", "word/vbaProject.bin"])
def test_a_bzip2_or_lzma_bomb_is_unpacked_in_bounded_memory(method: int, name: str) -> None:
    head = _VBA[:8] if name.endswith(".bin") else b""
    data = _zip((name, head + bytes(128 * MiB), method))
    _info, _errors, peak = _measured(data)
    assert peak < 80 * MiB


@pytest.mark.parametrize("method", _PACKED, ids=_IDS)
@pytest.mark.parametrize("extra,cut", [(0, False), (1, True)], ids=["at-limit", "over"])
def test_the_part_limit_boundary(method: int, extra: int, cut: bool, monkeypatch) -> None:
    body = _REL.encode()
    body += b" " * (4096 - len(body) + extra)
    monkeypatch.setattr(_olevba_limits, "MAX_ZLIB_PART", 4096)
    info, errors = office.analyze(_zip(("word/_rels/a.rels", body, method)))
    assert info.external_relationships == [_URL]
    assert any("a compressed part was cut" in e for e in errors) is cut


@pytest.mark.parametrize("method", _PACKED, ids=_IDS)
def test_a_damaged_part_does_not_hide_what_is_beside_it(method: int) -> None:
    data = bytearray(
        _zip(
            ("junk.bin", b"j" * 4000, method),
            ("word/vbaProject.bin", _VBA, zipfile.ZIP_DEFLATED),
        )
    )
    start = 30 + len("junk.bin") + (9 if method == zipfile.ZIP_LZMA else 0)
    data[start : start + 12] = b"\xff" * 12
    info, errors = office.analyze(bytes(data))
    assert info.autoexec_triggers == ["autoopen"]
    assert any("damaged" in e for e in errors)


def test_a_part_with_another_compression_is_reported_and_hides_nothing() -> None:
    data = bytearray(
        _zip(
            ("junk.bin", b"j" * 100, zipfile.ZIP_STORED),
            ("word/vbaProject.bin", _VBA, zipfile.ZIP_DEFLATED),
            ("word/_rels/a.rels", _REL.encode(), zipfile.ZIP_STORED),
        )
    )
    entry = data.index(b"PK\x01\x02")
    data[entry + 10 : entry + 12] = (9).to_bytes(2, "little")  # Deflate64
    info, errors = office.analyze(bytes(data))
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


@pytest.mark.parametrize("method", _PACKED, ids=_IDS)
@pytest.mark.parametrize("extra,cut", [(0, False), (1, True)], ids=["at-limit", "over"])
def test_the_number_of_packed_parts_opened_is_bounded(
    method: int, extra: int, cut: bool, monkeypatch
) -> None:
    # Each open costs a whole compressed block, however little is read.
    # A part is opened three times over one scan, so two parts fit.
    monkeypatch.setattr(_olevba_limits, "MAX_PACKED_OPENS", 6)
    parts = [(f"word/_rels/{i}.rels", _REL.encode(), method) for i in range(2 + extra)]
    info, errors = office.analyze(_zip(*parts, ("word/vbaProject.bin", _VBA, zipfile.ZIP_DEFLATED)))
    # The parts Office can really write are still scanned.
    assert info.autoexec_triggers == ["autoopen"]
    assert any("too many bzip2 or LZMA parts" in e for e in errors) is cut
