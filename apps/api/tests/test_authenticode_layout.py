"""The certificate table is excluded from the signed digest, so bytes hidden in
it (or a table moved into the image) must never verify (Phase 0 audit).

Uses the signed python.exe that ships with a python.org install; skipped where
no signed interpreter exists. Inserted bytes are a harmless text marker.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

from verdict_api.analyzers import authenticode

pefile = pytest.importorskip("pefile")

MARKER = b"HARMLESS-UNSIGNED-BYTES!" * 256  # multiple of 8


def _signed_exe() -> bytes:
    path = Path(sys.base_prefix, "python.exe")
    if not path.is_file():
        pytest.skip("no signed python.exe on this platform")
    data = path.read_bytes()
    if not _verify(data).verified:
        pytest.skip("interpreter is not Authenticode-signed")
    return data


def _verify(data: bytes):
    return authenticode.verify(pefile.PE(data=data, fast_load=True), data)


def _layout(data: bytes) -> tuple[int, int, int, int]:
    """(table offset, table size, directory entry offset, end of headers)."""
    pe = pefile.PE(data=data, fast_load=True)
    entry = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    return (entry.VirtualAddress, entry.Size, entry.get_file_offset(),
            pe.OPTIONAL_HEADER.SizeOfHeaders)


def _with_table(data: bytes, offset: int, table: bytes, body: bytes) -> bytes:
    out = bytearray(body)
    struct.pack_into("<II", out, _layout(data)[2], offset, len(table))
    return bytes(out)


def test_untouched_binary_still_verifies() -> None:
    assert _verify(_signed_exe()).status == "verified"


def test_table_moved_into_the_image_is_rejected() -> None:
    data = _signed_exe()
    off, size, _, headers = _layout(data)
    table = data[off : off + size] + MARKER
    body = data[:headers] + table + data[headers:off]
    assert not _verify(_with_table(data, headers, table, body)).verified


def test_bytes_appended_inside_the_table_are_rejected() -> None:
    data = _signed_exe()
    off, size, _, _ = _layout(data)
    table = data[off : off + size] + MARKER
    assert not _verify(_with_table(data, off, table, data[:off] + table)).verified


def test_bytes_hidden_within_the_certificate_length_are_rejected() -> None:
    data = _signed_exe()
    off, size, _, _ = _layout(data)
    table = bytearray(data[off : off + size] + MARKER)
    struct.pack_into("<I", table, 0, len(table))  # dwLength now covers the marker
    table = bytes(table)
    assert not _verify(_with_table(data, off, table, data[:off] + table)).verified


def test_bytes_after_the_table_are_rejected() -> None:
    assert not _verify(_signed_exe() + b"trailing!" * 8).verified
