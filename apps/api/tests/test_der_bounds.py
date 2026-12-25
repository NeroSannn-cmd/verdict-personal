"""The hand-written DER reader: a signature is attacker data."""

from __future__ import annotations

import time

import pytest

from verdict_api.analyzers import authenticode as auth


def _tlv(tag: int, content: bytes) -> auth._Tlv:
    return auth._Tlv(tag, content, b"", 0)


@pytest.mark.parametrize("size", [64 * 1024, 4 * 1024 * 1024])
def test_a_huge_oid_is_refused_at_once(size: int) -> None:
    started = time.monotonic()
    with pytest.raises(auth._DerError):
        auth._oid_str(_tlv(0x06, b"\x2a" + b"\x81" * size + b"\x01"))
    assert time.monotonic() - started < 0.2


def test_oid_length_boundary() -> None:
    assert auth._oid_str(_tlv(0x06, b"\x2a" + b"\x01" * 63)).count(".") == 64
    with pytest.raises(auth._DerError):
        auth._oid_str(_tlv(0x06, b"\x2a" + b"\x01" * 64))


def test_child_count_boundary() -> None:
    null = b"\x05\x00"
    assert len(auth._children(_tlv(0x30, null * auth._MAX_DER_CHILDREN))) == 4096
    with pytest.raises(auth._DerError):
        auth._children(_tlv(0x30, null * (auth._MAX_DER_CHILDREN + 1)))
