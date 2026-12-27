"""Facts about an OLE file that the macro scan does not report: encryption,
Excel 4.0 (XLM) macro sheets, embedded objects, and whether it is an Office
document at all.

A password-encrypted Office file holds its contents, macros included, as
ciphertext. The macro scan finds nothing in it, which must not read as "no
macros". XLM macros are cell formulas, not VBA, so the VBA scan does not see
them either. Only fixed header fields and record headers are read, under the
limits of ``_olevba_limits``; no formula is evaluated.
"""

from __future__ import annotations

import io
from typing import Any

from verdict_api.analyzers import _olevba_limits
from verdict_api.schemas.analysis import OleInfo

_FIB_MAGIC = b"\xec\xa5"  # [MS-DOC] FibBase.wIdent
_FIB_ENCRYPTED = 0x0100
_OFFICE_STREAMS = ("WordDocument", "Workbook", "Book", "PowerPoint Document")
# [MS-PPT] CurrentUserAtom.headerToken of an encrypted presentation
_PPT_ENCRYPTED = 0xF3D1C4DF
_BIFF_BOF = (0x0009, 0x0209, 0x0409, 0x0809)
_BIFF_EOF = 0x000A
_BIFF_FILEPASS = 0x002F
_BIFF_LBL = 0x0018  # a defined name
_BIFF_BOUNDSHEET = 0x0085
_BIFF8 = 0x0600
_SHEET_IS_MACRO = 0x01  # BoundSheet8.dt
_BOF_IS_MACRO = 0x0040  # BOF.dt
# Names Excel runs by itself, and their codes as built-in names.
_AUTO_NAMES = ("auto_open", "auto_close")
_AUTO_CODES = {"\x01": "auto_open", "\x02": "auto_close"}
# Records of the workbook-wide part of an .xls. Real ones hold some thousands.
_MAX_RECORDS = 200_000


def auto_trigger(name: str) -> str | None:
    """The trigger a defined name stands for. Excel matches on the start of it."""
    name = name.lower().removeprefix("_xlnm.")
    return next((t for t in _AUTO_NAMES if name.startswith(t)), None)


def inspect(data: bytes, info: OleInfo, errors: list[str], triggers: set[str]) -> None:
    """Set ``info.encrypted`` and ``info.has_xlm``, and add the names that run by
    themselves to ``triggers``. What could not be checked goes to ``errors``."""
    try:
        with _olevba_limits.limits() as budget:
            import olefile  # type: ignore[import-untyped]

            with olefile.OleFileIO(io.BytesIO(data)) as ole:
                _inspect(ole, info, errors, triggers)
    except _olevba_limits.LimitReached:
        pass  # noted in the budget
    except Exception as e:  # noqa: BLE001
        errors.append(f"office: the OLE structure could not be checked ({e.__class__.__name__})")
        return
    errors.extend(f"office: resource limit, {note}" for note in sorted(budget.notes))


def _head(ole: Any, name: str, size: int) -> bytes:
    return ole.openstream(name).read(size) if ole.exists(name) else b""


def _inspect(ole: Any, info: OleInfo, errors: list[str], triggers: set[str]) -> None:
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
            _read_workbook(ole.openstream(name).read(), info, errors, triggers)

    if not info.encrypted and not any(ole.exists(name) for name in _OFFICE_STREAMS):
        errors.append(
            "office: this OLE file is not a Word, Excel or PowerPoint document; "
            "its contents were not analysed"
        )
    # Where Word and Excel keep the objects embedded in a document.
    stored = ole.listdir(streams=False, storages=True)
    if any(p[0].startswith("MBD") or (p[0] == "ObjectPool" and len(p) > 1) for p in stored):
        errors.append("office: an embedded file was not analysed")


def _read_workbook(
    stream: bytes, info: OleInfo, errors: list[str], triggers: set[str]
) -> None:
    """Walk the records up to the end of the workbook-wide part."""
    pos = 0
    kind = None
    biff8 = False
    names: set[str] = set()
    for count in range(_MAX_RECORDS):
        if pos + 4 > len(stream):
            kind = None
            break
        kind = int.from_bytes(stream[pos : pos + 2], "little")
        size = int.from_bytes(stream[pos + 2 : pos + 4], "little")
        body = stream[pos + 4 : pos + 4 + size]
        pos += 4 + size
        if len(body) != size or (count == 0 and kind not in _BIFF_BOF):
            kind = None
            break
        if count == 0:
            biff8 = int.from_bytes(body[:2], "little") == _BIFF8
        if kind == _BIFF_EOF:
            break
        if kind == _BIFF_FILEPASS:
            info.encrypted = True  # what follows is ciphertext
            break
        if kind == _BIFF_BOUNDSHEET and _is_macro_sheet(stream, body):
            info.has_xlm = True
        elif kind == _BIFF_LBL and (name := _auto_name(body, biff8)):
            names.add(name)
    else:
        kind = None
    if info.has_xlm:
        triggers |= names
    if kind not in (_BIFF_EOF, _BIFF_FILEPASS):
        errors.append("office: the workbook records could not be read to their end")


def _is_macro_sheet(stream: bytes, body: bytes) -> bool:
    """By the sheet list, or by the start of the sheet itself: the two can be
    made to disagree."""
    if len(body) > 5 and body[5] == _SHEET_IS_MACRO:
        return True
    at = int.from_bytes(body[:4], "little")
    return (
        int.from_bytes(stream[at : at + 2], "little") in _BIFF_BOF
        and int.from_bytes(stream[at + 6 : at + 8], "little") == _BOF_IS_MACRO
    )


def _auto_name(body: bytes, biff8: bool) -> str | None:
    """The trigger an ``Lbl`` record names. The name follows 14 fixed bytes;
    BIFF8 puts a byte before it that says how it is encoded."""
    if len(body) < 15:
        return None
    builtin = body[0] & 0x20
    length = body[3]
    if biff8:
        wide = body[14] & 1
        raw = body[15 : 15 + length * (2 if wide else 1)]
        name = raw.decode("utf-16-le" if wide else "latin-1", errors="replace")
    else:
        name = body[14 : 14 + length].decode("latin-1")
    if builtin and name[:1] in _AUTO_CODES:
        return _AUTO_CODES[name[:1]]
    return auto_trigger(name)
