"""Facts about an OLE file that the macro scan does not report.

A password-encrypted Office file holds its contents, macros included, as
ciphertext. The macro scan finds nothing in it, which must not read as "no
macros". Only fixed header fields are read, under the limits of
``_olevba_limits``.
"""

from __future__ import annotations

import io
from typing import Any

from verdict_api.analyzers import _olevba_limits
from verdict_api.schemas.analysis import OleInfo

_FIB_MAGIC = b"\xec\xa5"  # [MS-DOC] FibBase.wIdent
_FIB_ENCRYPTED = 0x0100
# [MS-PPT] CurrentUserAtom.headerToken of an encrypted presentation
_PPT_ENCRYPTED = 0xF3D1C4DF
_BIFF_BOF = (0x0009, 0x0209, 0x0409, 0x0809)
_BIFF_EOF = 0x000A
_BIFF_FILEPASS = 0x002F
# Records of the workbook-wide part of an .xls. Real ones hold some thousands.
_MAX_RECORDS = 200_000


def inspect(data: bytes, info: OleInfo, errors: list[str]) -> None:
    """Set ``info.encrypted``. What could not be checked goes to ``errors``."""
    try:
        with _olevba_limits.limits() as budget:
            import olefile  # type: ignore[import-untyped]

            with olefile.OleFileIO(io.BytesIO(data)) as ole:
                _inspect(ole, info, errors)
    except _olevba_limits.LimitReached:
        pass  # noted in the budget
    except Exception as e:  # noqa: BLE001
        errors.append(f"office: the OLE structure could not be checked ({e.__class__.__name__})")
        return
    errors.extend(f"office: resource limit, {note}" for note in sorted(budget.notes))


def _head(ole: Any, name: str, size: int) -> bytes:
    return ole.openstream(name).read(size) if ole.exists(name) else b""


def _inspect(ole: Any, info: OleInfo, errors: list[str]) -> None:
    # An encrypted OOXML file is an OLE file around these streams.
    info.encrypted = ole.exists("EncryptedPackage") or ole.exists("EncryptedSummary")

    fib = _head(ole, "WordDocument", 12)
    if fib[:2] == _FIB_MAGIC and int.from_bytes(fib[10:12], "little") & _FIB_ENCRYPTED:
        info.encrypted = True

    user = _head(ole, "Current User", 16)
    if int.from_bytes(user[12:16], "little") == _PPT_ENCRYPTED:
        info.encrypted = True

    for name in ("Workbook", "Book"):
        if ole.exists(name):
            _read_workbook(ole.openstream(name).read(), info, errors)


def _read_workbook(stream: bytes, info: OleInfo, errors: list[str]) -> None:
    """Walk the records up to the end of the workbook-wide part."""
    pos = 0
    for count in range(_MAX_RECORDS):
        if pos + 4 > len(stream):
            break
        kind = int.from_bytes(stream[pos : pos + 2], "little")
        size = int.from_bytes(stream[pos + 2 : pos + 4], "little")
        body = stream[pos + 4 : pos + 4 + size]
        pos += 4 + size
        if len(body) != size or (count == 0 and kind not in _BIFF_BOF):
            break
        if kind == _BIFF_EOF:
            return
        if kind == _BIFF_FILEPASS:
            info.encrypted = True
            return  # what follows is ciphertext
    errors.append("office: the workbook records could not be read to their end")
