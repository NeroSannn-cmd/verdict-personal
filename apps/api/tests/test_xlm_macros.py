"""Excel 4.0 (XLM) macro sheets are found in both workbook formats.

The workbooks are built here and hold no formulas at all.
"""

from __future__ import annotations

import io
import struct
import time
import zipfile

import pytest

from tests._cfb import compound_file
from verdict_api.analyzers import office
from verdict_api.llm import analyze_chain as chain_mod

from .test_analyze_llm_chain import _result

_XLM = "XLM) macros found"
_REL = "http://schemas.microsoft.com/office/2006/relationships/"


def _record(kind: int, body: bytes = b"") -> bytes:
    return struct.pack("<HH", kind, len(body)) + body


def _bof(sheet: int, version: int = 0x0600) -> bytes:
    return _record(0x0809, struct.pack("<HH", version, sheet) + bytes(12))


def _boundsheet(kind: int, at: int = 0xFFFF) -> bytes:
    return _record(0x0085, struct.pack("<IBB", at, 0, kind) + b"\x01\x00s")


def _lbl(name: str, *, builtin: bool = False, biff8: bool = True, wide: bool = False) -> bytes:
    head = struct.pack("<HBB", 0x20 if builtin else 0, 0, len(name)) + bytes(10)
    text = name.encode("utf-16-le" if wide else "latin-1")
    return _record(0x0018, head + (bytes([wide]) if biff8 else b"") + text)


def _xls(*records: bytes, version: int = 0x0600, stream: str = "Workbook") -> bytes:
    body = _bof(0x0005, version) + b"".join(records) + _record(0x000A)
    return compound_file([(stream, body)])


@pytest.mark.parametrize("name", [
    _lbl("\x01", builtin=True), _lbl("Auto_Open"), _lbl("AUTO_OPEN42", wide=True),
    _lbl("_xlnm.Auto_Open"),
], ids=["builtin", "text", "wide-suffixed", "prefixed"])
def test_a_legacy_macro_sheet_and_its_trigger_are_found(name):
    info, errors = office.analyze(_xls(_boundsheet(1), name))
    assert info.has_xlm and info.has_macros
    assert info.autoexec_triggers == ["auto_open"]
    assert any(_XLM in e for e in errors)


def test_a_biff5_book_is_read_too():
    name = _lbl("\x02", builtin=True, biff8=False)
    info, _ = office.analyze(_xls(_boundsheet(1), name, version=0x0500, stream="Book"))
    assert info.has_xlm
    assert info.autoexec_triggers == ["auto_close"]


def test_a_sheet_listed_as_ordinary_but_starting_as_a_macro_sheet_is_found():
    head = len(_bof(5)) + len(_boundsheet(0)) + len(_record(0x000A))
    body = _bof(0x0005) + _boundsheet(0, at=head) + _record(0x000A) + _bof(0x0040)
    info, _ = office.analyze(compound_file([("Workbook", body + _record(0x000A))]))
    assert info.has_xlm


@pytest.mark.parametrize("records", [
    (_boundsheet(0),),
    (_boundsheet(6),),  # a VBA module
    (_boundsheet(0), _lbl("Auto_Open")),  # a name alone runs no macro sheet
    (_boundsheet(0), _lbl("Automatic_total")),
], ids=["worksheet", "vba-module", "name-only", "similar-name"])
def test_an_ordinary_workbook_reports_nothing(records):
    info, errors = office.analyze(_xls(*records))
    assert not info.has_xlm and not info.has_macros
    assert info.autoexec_triggers == []
    assert errors == []


@pytest.mark.parametrize("body", [b"", b"\0" * 5, b"\xff" * 6, b"\0" * 14])
def test_short_or_wild_records_are_harmless(body):
    info, errors = office.analyze(_xls(_record(0x0085, body), _record(0x0018, body)))
    assert not info.has_xlm
    assert errors == []


def test_a_huge_record_list_is_read_in_bounded_time():
    records = _record(0x0018, bytes(15)) * 250_000
    data = _xls(records)
    started = time.monotonic()
    _info, errors = office.analyze(data)
    assert time.monotonic() - started < 10
    assert any("to their end" in e for e in errors)


def _xlsm(parts: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        for name, body in parts.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _rels(kind: str) -> str:
    return (
        f'<Relationships><Relationship Id="r" Type="{_REL}{kind}" '
        'Target="m/s1.xml"/></Relationships>'
    )


def _workbook(name: str) -> str:
    entry = f'<definedName name="{name}">M!$A$1</definedName>'
    return f"<workbook><definedNames>{entry}</definedNames></workbook>"


@pytest.mark.parametrize("parts", [
    {"xl/macrosheets/sheet1.xml": "<x/>"},
    {"xl/_rels/workbook.xml.rels": _rels("xlMacrosheet")},  # a renamed part
    {"xl/_rels/workbook.xml.rels": _rels("xlIntlMacrosheet")},
], ids=["part-name", "relationship", "international"])
def test_an_ooxml_macro_sheet_and_its_trigger_are_found(parts):
    data = _xlsm({**parts, "xl/workbook.xml": _workbook("_xlnm.Auto&#95;Open")})
    info, errors = office.analyze(data)
    assert info.has_xlm and info.has_macros
    assert info.autoexec_triggers == ["auto_open"]
    assert any(_XLM in e for e in errors)


def test_a_macro_sheet_with_no_auto_name_has_no_trigger():
    data = _xlsm({"xl/macrosheets/s.xml": "<x/>", "xl/workbook.xml": _workbook("Total")})
    info, _ = office.analyze(data)
    assert info.has_xlm
    assert info.autoexec_triggers == []


def test_an_ordinary_xlsx_with_the_same_name_reports_nothing():
    data = _xlsm({
        "xl/_rels/workbook.xml.rels": _rels("worksheet"),
        "xl/workbook.xml": _workbook("_xlnm.Auto_Open"),
    })
    info, errors = office.analyze(data)
    assert not info.has_xlm and info.autoexec_triggers == []
    assert errors == []


def test_xlm_auto_open_is_a_red_flag_and_reaches_the_prompt():
    result = _result()
    result.ole = office.analyze(_xls(_boundsheet(1), _lbl("Auto_Open")))[0]
    assert chain_mod._strong_static_red_flag(result) == "OLE macro auto-exec (auto_open)"
    assert "xlm_macros=True" in chain_mod._build_triage_prompt(result)
