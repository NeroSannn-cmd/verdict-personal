"""OLE allocation tables and directories that take quadratic time to load.

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import io
import struct
import time
import zipfile

import pytest

from tests._cfb import compound_file
from verdict_api.analyzers import office

pytest.importorskip("oletools.olevba")

_END, _DIFSECT, _FATSECT, _FREE = 0xFFFFFFFE, 0xFFFFFFFC, 0xFFFFFFFD, 0xFFFFFFFF
_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")


def _header(n_fat: int, dir_start: int, first_difat: int, n_difat: int, difat: list[int]) -> bytes:
    fields = (_MAGIC, b"", 0x3E, 3, 0xFFFE, 9, 6, b"",
              0, n_fat, dir_start, 0, 4096, _END, 0, first_difat, n_difat)
    head = struct.pack("<8s16sHHHHH6sIIIIIIIII", *fields)
    return head + struct.pack("<109I", *(difat + [_FREE] * (109 - len(difat))))


def _looping_difat(sectors: int) -> bytes:
    """A DIFAT sector that points to itself, and a header asking for ``sectors`` of them."""
    difat = struct.pack("<128I", *([1] * 127 + [0]))
    fat = struct.pack("<128I", *([_FREE] * 128))
    return _header(109 + 127 * sectors, 2, 0, sectors, [1]) + difat + fat + bytes(512 * 3)


def _zipped(part: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("word/vbaProject.bin", part)
    return buf.getvalue()


@pytest.mark.parametrize("wrap", [bytes, _zipped], ids=["ole", "zipped"])
@pytest.mark.parametrize("sectors", [200, 1_000_000, 30_000_000])
def test_a_self_referring_allocation_table_is_stopped_quickly(wrap, sectors: int) -> None:
    started = time.monotonic()
    _info, errors = office.analyze(wrap(_looping_difat(sectors)))
    assert time.monotonic() - started < 3
    assert errors


def _storages(count: int) -> bytes:
    """``count`` storages under the root, each holding a storage named VBA."""
    none = _FREE
    entries: list[bytes] = [b""] * (2 * count + 1)

    def entry(name: str, kind: int, left=none, right=none, child=none) -> bytes:
        raw = name.encode("utf-16le")
        return struct.pack("<64sHBBIII16sIQQIQ", raw, len(raw) + 2, kind, 1,
                           left, right, child, b"", 0, 0, 0, _END, 0)

    def tree(low: int, high: int) -> int:
        if low > high:
            return none
        mid = (low + high) // 2
        entries[mid] = entry(f"s{mid:06d}", 1, tree(low, mid - 1), tree(mid + 1, high), count + mid)
        entries[count + mid] = entry("VBA", 1)
        return mid

    entries[0] = entry("Root Entry", 5, child=tree(1, count))
    directory = b"".join(entries)
    directory += bytes(-len(directory) % 512)
    used = len(directory) // 512
    fat_sectors = 1
    while fat_sectors * 128 < used + fat_sectors:
        fat_sectors += 1
    assert fat_sectors <= 109
    fat = [_FATSECT] * fat_sectors
    start = len(fat)
    fat += [*range(start + 1, start + used), _END]
    fat += [_FREE] * (fat_sectors * 128 - len(fat))
    header = _header(fat_sectors, start, _END, 0, list(range(fat_sectors)))
    return header + struct.pack(f"<{len(fat)}I", *fat) + directory


@pytest.mark.parametrize("count", [8_192, 25_000], ids=["just-over", "far-over"])
def test_a_huge_directory_is_refused_quickly_and_reported(count: int) -> None:
    started = time.monotonic()
    _info, errors = office.analyze(_storages(count))
    assert time.monotonic() - started < 5
    assert any("directory entries" in e for e in errors)


@pytest.mark.parametrize("count", [10, 8_191], ids=["small", "at-the-limit"])
def test_an_ordinary_directory_is_loaded_with_nothing_reported(count: int) -> None:
    info, errors = office.analyze(_storages(count))
    assert info is not None
    # Storages alone are not an Office document, which is the one thing noted.
    assert [e for e in errors if "not a Word" not in e] == []


def test_a_file_that_needs_difat_sectors_is_still_read() -> None:
    # Over 109 FAT sectors, so the table continues in a DIFAT sector.
    body = bytes(7 * 1024 * 1024)
    n_fat = 0
    sectors = len(body) // 512 + 1  # one directory sector
    while n_fat * 128 < sectors + n_fat + 1:
        n_fat += 1
    assert n_fat > 109
    difat_at = n_fat
    fat = [_FATSECT] * n_fat + [_DIFSECT, _END]
    start = len(fat)
    fat += [*range(start + 1, start + len(body) // 512), _END]
    fat += [_FREE] * (n_fat * 128 - len(fat))
    raw = "Root Entry".encode("utf-16le")
    root = struct.pack("<64sHBBIII16sIQQIQ", raw, len(raw) + 2, 5, 1,
                       _FREE, _FREE, 1, b"", 0, 0, 0, _END, 0)
    name = "WordDocument".encode("utf-16le")
    stream = struct.pack("<64sHBBIII16sIQQIQ", name, len(name) + 2, 2, 1,
                         _FREE, _FREE, _FREE, b"", 0, 0, 0, start, len(body))
    rest = list(range(109, n_fat))
    difat = struct.pack("<128I", *(rest + [_FREE] * (127 - len(rest)) + [_END]))
    data = (
        _header(n_fat, difat_at + 1, difat_at, 1, list(range(109)))
        + struct.pack(f"<{len(fat)}I", *fat)
        + difat
        + (root + stream).ljust(512, b"\0")
        + body
    )
    info, errors = office.analyze(data)
    assert info is not None
    assert errors == []


def test_the_compound_file_helper_is_unaffected() -> None:
    _info, errors = office.analyze(compound_file([("WordDocument", b"y" * 10)]))
    assert errors == []
