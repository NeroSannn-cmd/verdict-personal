"""Files embedded in a document are either plain or reported as not analysed.

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import io
import zipfile

import pytest

from tests._cfb import compound_file
from verdict_api.analyzers import office
from verdict_api.schemas.analysis import OleInfo

_EMBEDDED = "an embedded file was not analysed"
_NOT_OFFICE = "not a Word, Excel or PowerPoint document"
_BASE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def _package(parts: dict[str, bytes | str], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        for name, body in parts.items():
            zf.writestr(name, body)
    return buf.getvalue()


def _rels(kind: str) -> str:
    return (
        f'<Relationships><Relationship Id="r" Type="{_BASE}{kind}" '
        'Target="http://a.example.com/t.dotm" TargetMode="External"/></Relationships>'
    )


_CHART_BOOK = _package({
    "xl/workbook.xml": "<workbook/>",
    "xl/media/image1.png": b"\x89PNG",
    "xl/printerSettings/printerSettings1.bin": b"\x01\x02",
    "xl/_rels/workbook.xml.rels": _rels("hyperlink"),
})
_OLE = compound_file([("Workbook", b"x")])


def _errors(parts: dict[str, bytes | str]) -> list[str]:
    return office.analyze(_package({"word/document.xml": "<d/>", **parts}))[1]


@pytest.mark.parametrize("parts", [
    {"word/embeddings/oleObject1.bin": _OLE},
    {"word/media/renamed.png": _OLE},
    {"word/embeddings/x.xlsm": _package({"xl/macrosheets/s.xml": "<x/>"})},
    {"word/embeddings/x.docm": _package({"word/vbaProject.bin": b"x"})},
    {"word/embeddings/x.docx": _package({"word/_rels/s.xml.rels": _rels("attachedTemplate")})},
    {"word/embeddings/x.docx": _package({"word/embeddings/o.bin": _OLE})},
    {"word/embeddings/x.docx": _package({"word/a.xml": _OLE})},
    {"word/embeddings/x.zip": _package({"run.js": "x"})},
    {"word/other/x.dat": _package({"run.js": "x"})},
    {"word/embeddings/run.js": "x"},
    {"word/vbaProject.bin": _package({"run.js": "x"})},
], ids=[
    "ole", "renamed-ole", "xlm-book", "vba-doc", "remote-template", "nested-embedding",
    "disguised-ole", "script-zip", "renamed-zip", "script", "zip-named-as-vba",
])
def test_an_embedded_file_with_something_in_it_is_reported(parts):
    assert any(_EMBEDDED in e for e in _errors(parts))


def test_a_chart_workbook_is_not_reported():
    assert _errors({"word/embeddings/Microsoft_Excel_Worksheet.xlsx": _CHART_BOOK}) == []


@pytest.mark.parametrize("count,reported", [(2, False), (3, True)], ids=["at-limit", "over"])
def test_the_number_of_embedded_files_is_bounded(monkeypatch, count, reported):
    monkeypatch.setattr(office, "_MAX_EMBEDDED", 2)
    parts = {f"word/embeddings/{i}.xlsx": _CHART_BOOK for i in range(count)}
    assert any(_EMBEDDED in e for e in _errors(parts)) is reported


@pytest.mark.parametrize("over", [0, 1], ids=["at-limit", "over"])
def test_the_size_of_an_embedded_file_is_bounded(monkeypatch, over):
    monkeypatch.setattr(office, "_MAX_EMBEDDED_BYTES", len(_CHART_BOOK) - over)
    errors = _errors({"word/embeddings/a.xlsx": _CHART_BOOK})
    assert any(_EMBEDDED in e for e in errors) is bool(over)


@pytest.mark.parametrize("stream", ["__attach_version1.0", "\x05SummaryInformation"])
def test_an_ole_file_that_is_not_office_is_reported(stream):
    _info, errors = office.analyze(compound_file([(stream, b"x")]))
    assert any(_NOT_OFFICE in e for e in errors)


@pytest.mark.parametrize("stream", ["WordDocument", "Book", "PowerPoint Document"])
def test_a_legacy_office_document_is_not(stream):
    _info, errors = office.analyze(compound_file([(stream, b"\0" * 16)]))
    assert not any(_NOT_OFFICE in e or _EMBEDDED in e for e in errors)


class _Ole:
    """The three calls the check makes, over a given list of storages."""

    def __init__(self, storages: list[list[str]]) -> None:
        self.storages = storages

    def exists(self, name: str) -> bool:
        return name == "PowerPoint Document"

    def listdir(self, **_kwargs: bool) -> list[list[str]]:
        return self.storages


@pytest.mark.parametrize("storages,reported", [
    ([["MBD0001A2B3"]], True),
    ([["ObjectPool"], ["ObjectPool", "_1"]], True),
    ([["ObjectPool"]], False),  # empty
    ([["Macros"], ["Macros", "VBA"]], False),
], ids=["excel", "word", "empty-pool", "macros"])
def test_embedded_objects_in_a_legacy_document_are_reported(storages, reported):
    errors: list[str] = []
    office.ole_checks._inspect(_Ole(storages), OleInfo(), errors, set())
    assert any(_EMBEDDED in e for e in errors) is reported


@pytest.mark.parametrize("entries", [1, 4000])
def test_a_spent_name_budget_is_noted_once(monkeypatch, entries):
    monkeypatch.setattr(office, "_MAX_RELS_ENTRY_BYTES", 64)
    monkeypatch.setattr(office, "_MAX_RELS_TOTAL_BYTES", 128)
    parts = {f"a{i}/workbook.xml": " " * 65 for i in range(3)}
    parts.update({f"b{i}/workbook.xml": "<w/>" for i in range(entries)})
    errors: list[str] = []
    office._defined_triggers(_package(parts), errors)
    assert errors == ["office: the workbook part is too large; names were cut"]
