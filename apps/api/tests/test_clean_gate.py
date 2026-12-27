"""'clean' has to be earned. The stub model always says clean; only a file that
was checked in full may keep that label. All inputs are harmless and synthetic.
"""

from __future__ import annotations

import gzip
import json

import pytest
from fastapi.testclient import TestClient

from verdict_api.analyzers import coverage, yara_scan
from verdict_api.analyzers import pe as pe_mod
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.main import app
from verdict_api.schemas.analysis import AnalysisResult, FileType, PeInfo

from ._docs import TYPES, W, docx, field, package, xlsx
from ._pdf import CATALOG, PAGES, objstm_pdf, table_pdf
from ._pe import build_import_pe
from .test_analyze_llm_chain import _result, installed_client  # noqa: F401

_CLEAN = json.dumps({"label": "clean", "confidence": 0.99, "summary": "Nothing found."})
_EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
_TEXT = b"Minutes of the meeting about the garden.\r\nNothing else was decided.\r\n"
_RTF = rb"{\rtf1{\*\template http://files.example.com/t.dotm}hello}"
_HTA = b'<html><script language=vbscript>x = 1</script></html>'
_PDF = table_pdf({1: CATALOG % b"", 2: PAGES})
_GZ = gzip.compress(b"payload")
# A gzip with a long printable header, which reads as text.
_LONG_HEADER_GZ = (
    b"\x1f\x8b\x08\x10\0\0\0\0\0\x03" + b"A" * 9000 + b"\0" + _GZ[10:]
)


@pytest.fixture
def verdict_of(installed_client):  # noqa: F811
    def _upload(data: bytes, name: str | None) -> dict:
        installed_client([_CLEAN] * 4)
        # "<>" is stripped to nothing, which is how a file ends up with no name.
        files = {"file": (name or "<>", data)}
        response = TestClient(app).post("/v1/analyze", files=files)
        assert response.status_code == 200, response.text
        return response.json()

    return _upload


@pytest.mark.parametrize("data,name", [
    (_TEXT, "notes.txt"),
    (_TEXT, "README.MD"),
    (_TEXT, "run.log"),
    (docx(), "a.docx"),
    (docx(field(" PAGE ")), "a.docx"),
    (docx(field(" TOC \\o \"1-3\" ")), "a.docx"),
    (docx(field(" PA", "GE ")), "a.docx"),  # split across runs
    (docx('<w:fldSimple w:instr=" NUMPAGES "/>'), "a.docx"),
    (_PDF, "a.pdf"),
    (objstm_pdf([CATALOG % b"", PAGES]), "a.pdf"),
    (xlsx("A1&\"|\"&B1"), "a.xlsx"),
    (xlsx("TEXTJOIN(\"|\",TRUE,A1:B1)"), "a.xlsx"),
    (xlsx("SUM(A1:B1)", **{"[Content_Types].xml": TYPES.replace(
        "</Types>",
        '<Default Extension="bin" ContentType="application/vnd.openxmlformats-'
        'officedocument.spreadsheetml.printerSettings"/></Types>',
    ), "xl/printerSettings/printerSettings1.bin": b"\0\x01settings"}), "a.xlsx"),
], ids=["txt", "md", "log", "docx", "page", "toc", "split", "simple", "pdf", "pdf-objstm",
        "pipe-literal", "textjoin", "printer-settings"])
def test_a_file_checked_in_full_stays_clean(verdict_of, data, name):
    pytest.importorskip("yara")
    report = verdict_of(data, name)
    assert report["coverage"]["complete"], report["coverage"]
    assert report["verdict"]["label"] == "clean"


_NOT_CLEAN = {
    "rtf": (_RTF, "a.rtf"),
    "rtf-doc": (_RTF, "a.doc"),
    "rtf-txt": (_RTF, "a.txt"),
    "rtf-unnamed": (_RTF, None),
    "hta": (_HTA, "a.hta"),
    "markup-txt": (_HTA, "a.txt"),
    "elf": (b"\x7fELF\x02\x01\x01" + bytes(200) + b"hello world strings", "a.elf"),
    "eicar": (_EICAR, "eicar.com"),
    "script": (b"#!/bin/sh\necho hello\n", "a.txt"),
    "no-suffix": (_TEXT, "notes"),
    "source": (_TEXT, "a.py"),
    "control-bytes": (_TEXT + b"\x00\x01", "a.txt"),
    "long-gzip-header": (_LONG_HEADER_GZ, "a.gz"),
    "long-gzip-header-txt": (_LONG_HEADER_GZ, "a.txt"),
    "dde": (docx(field(' DDEAUTO c:\\\\x "y" ')), "a.docx"),
    "dde-split": (docx(field(" DDE", "AUTO x ")), "a.docx"),
    "dde-entity": (docx(field(" &#68;DEAUTO x ")), "a.docx"),
    "dde-simple": (docx('<w:fldSimple w:instr=" DDE x "/>'), "a.docx"),
    "unknown-field": (docx(field(" FROBNICATE ")), "a.docx"),
    "includetext": (docx(field(" INCLUDETEXT x.docx ")), "a.docx"),
    "computed-name": (docx(
        '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
        + field(" PAGE ")
        + '<w:r><w:instrText> PAGE </w:instrText></w:r>'
        + '<w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>'
    ), "a.docx"),
    "altchunk": (docx('<w:altChunk xmlns:r="urn:r" r:id="a"/>',
                      word__chunk_rtf=r"{\rtf1 x}"), "a.docx"),
    "altchunk-alone": (docx('<w:altChunk xmlns:r="urn:r" r:id="a"/>'), "a.docx"),
    "unknown-part": (docx(word__other_bin=b"x"), "a.docx"),
    "xml-under-picture-name": (docx(**{"[Content_Types].xml": (
        '<Types><Override PartName="/word/a.png" ContentType="application/x+xml"/></Types>'
    )}), "a.docx"),
    "ddelink": (package({"xl/externalLinks/externalLink1.xml": "<a><ddeLink/></a>"}), "a.xlsx"),
    "formula": (package({"xl/worksheets/sheet1.xml": "<a><f>cmd|'/c x'!A0</f></a>"}), "a.xlsx"),
    "slide-program": (package(
        {"ppt/slides/slide1.xml": '<a><h action="ppaction://program"/></a>'}
    ), "a.pptx"),
    "doctype": (package({"word/document.xml": f'<!DOCTYPE d><w:d xmlns:w="{W}"/>'}), "a.docx"),
    "broken-xml": (package({"word/document.xml": "<a>"}), "a.docx"),
    "data-after-zip": (docx() + b"tail", "a.docx"),
    "data-after-pdf": (_PDF + b"tail", "a.pdf"),
    "data-before-pdf": (b"junk\n" + _PDF, "a.pdf"),
    "shadowed-instr": (docx(
        '<w:fldSimple xmlns:x="urn:x" w:instr=" DDEAUTO x " x:instr="PAGE"/>'), "a.docx"),
    "shadowed-mark": (docx(field(" PAGE ") + field(" DDEAUTO x ").replace(
        'w:fldCharType="begin"', 'w:fldCharType="begin" xmlns:x="urn:x" x:fldCharType="none"'
    )), "a.docx"),
    "foreign-field": (docx(
        '<x:instrText xmlns:x="urn:x">PAGE </x:instrText>' + field(" DDEAUTO x ")), "a.docx"),
    "field-text-outside": (docx(
        "<w:r><w:instrText> PAGE </w:instrText></w:r>"
        "<w:r><w:instrText> DDEAUTO x </w:instrText></w:r>"), "a.docx"),
    "unmatched-end": (docx('<w:r><w:fldChar w:fldCharType="end"/></w:r>'), "a.docx"),
    "shadowed-action": (package({
        "ppt/presentation.xml": "<presentation/>",
        "ppt/slides/slide1.xml":
            '<sld xmlns:x="urn:x"><h action="ppaction://program" x:action="y"/></sld>',
    }), "a.pptx"),
    "svg": (docx(**{"word/media/a.svg": "<svg><script/></svg>"}),
            "a.docx"),
    "no-main-part": (package({"invoice.xml": "<document/>"}), "a.zip"),
    "data-connection": (xlsx("1", **{"xl/connections.xml":
        '<connections><connection><webPr url="http://files.example.com/p.iqy"/>'
        "</connection></connections>"}), "a.xlsx"),
    "renamed-connection": (xlsx("1", **{"xl/worksheets/sheet2.xml": "<connections/>"}),
                           "a.xlsx"),
    "main-part-kind": (package({"word/document.xml": "<worksheet/>"}), "a.docx"),
    "web-formula": (xlsx('_xlfn.WEBSERVICE("http://files.example.com")'), "a.xlsx"),
    "pipe-after-literal": (xlsx('"a"&cmd|\'/c x\'!A0'), "a.xlsx"),
    "pipe-between-sheet-names": (
        xlsx("'a\"b'!A1+cmd|'/c x'!A0+'c\"d'!A1"), "a.xlsx"
    ),
    "web-between-sheet-names": (xlsx("'a\"'!A1&WEBSERVICE(A2)&'b\"'!A1"), "a.xlsx"),
    "pipe-between-column-names": (
        xlsx("SUM(T[a\"])+cmd|\' /c x\'!A0+SUM(T[b\"])"), "a.xlsx"
    ),
    "web-between-column-names": (xlsx('T[a"]&WEBSERVICE(A2)&T[b"]'), "a.xlsx"),
    "table-column-formula": (xlsx("1", **{"xl/tables/table1.xml": (
        "<table><calculatedColumnFormula>cmd|'/c x'!A0</calculatedColumnFormula></table>"
    )}), "a.xlsx"),
    "table-total-formula": (xlsx("1", **{"xl/tables/table1.xml": (
        "<table><totalsRowFormula>cmd|'/c x'!A0</totalsRowFormula></table>"
    )}), "a.xlsx"),
    "pdf-gotor": (table_pdf({
        1: CATALOG % b"/OpenAction<</S/GoToR/F(a.pdf)>>", 2: PAGES}), "a.pdf"),
    "legacy-office": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600), "a.doc"),
}


@pytest.mark.parametrize("data,name", _NOT_CLEAN.values(), ids=_NOT_CLEAN.keys())
def test_anything_else_is_never_clean(verdict_of, data, name):
    report = verdict_of(data, name)
    assert not report["coverage"]["complete"], report["coverage"]
    assert report["verdict"]["label"] != "clean"


@pytest.mark.parametrize("error", [
    "yara: import failed (ImportError)", "yara: compile failed (SyntaxError)",
])
def test_without_yara_nothing_is_clean(verdict_of, monkeypatch, error):
    monkeypatch.setattr(yara_scan, "scan", lambda data: ([], [error]))
    assert verdict_of(_TEXT, "notes.txt")["verdict"]["label"] == "unknown"


def test_a_signed_program_from_a_trusted_root_stays_clean(verdict_of, monkeypatch):
    pytest.importorskip("yara")
    signed = PeInfo(signature_verified=True, signature_trust_tier="reputably_signed")
    monkeypatch.setattr(pe_mod, "analyze", lambda data: (signed, []))
    report = verdict_of(build_import_pe(), "a.exe")
    assert report["coverage"]["complete"]
    assert report["verdict"]["label"] == "clean"


@pytest.mark.parametrize("pe", [
    PeInfo(),
    PeInfo(signed=True),
    PeInfo(signature_verified=True),  # chain not trusted
], ids=["unsigned", "unverified", "untrusted-root"])
def test_other_programs_are_not_complete(pe):
    kind = FileType(detected="pe", magic_hex="", confidence="certain")
    assert not coverage.assess(b"MZ", kind, "a.exe", pe, None, None, []).complete


@pytest.mark.parametrize("length,complete", [(0, True), (1, False)], ids=["at", "over"])
def test_the_text_budget(length, complete):
    data = b"a " * (coverage.TEXT_BUDGET // 2) + b"a" * length
    kind = FileType(detected="text", magic_hex="", confidence="likely")
    assert coverage.assess(data, kind, "a.txt", None, None, None, []).complete is complete


async def test_a_result_built_without_coverage_is_not_clean(installed_client):  # noqa: F811
    installed_client([_CLEAN])
    result = _result(pe=PeInfo()).model_copy(update={"coverage": coverage.Coverage()})
    verdict = await chain_mod.run_analyze_chain(result)
    assert verdict.label == "unknown"
    assert "no record of what was checked" in verdict.summary


def test_an_old_stored_report_loads_as_not_complete():
    stored = _result().model_dump(mode="json")
    del stored["coverage"]
    assert not AnalysisResult.model_validate(stored).coverage.complete
