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

from ._docs import docx, field, package, xlsx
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
], ids=["txt", "md", "log"])
def test_a_file_checked_in_full_stays_clean(verdict_of, data, name):
    pytest.importorskip("yara")
    report = verdict_of(data, name)
    assert report["coverage"]["complete"], report["coverage"]
    assert report["verdict"]["label"] == "clean"


@pytest.mark.parametrize("data,name", [
    (docx(), "a.docx"),
    (docx(field(" PAGE ")), "a.docx"),
    (xlsx("SUM(A1:B1)"), "a.xlsx"),
    (package({"ppt/presentation.xml": "<presentation/>"}), "a.pptx"),
    (_PDF, "a.pdf"),
    (objstm_pdf([CATALOG % b"", PAGES]), "a.pdf"),
    (_PDF, "a.txt"),
    (docx(), "a.txt"),
], ids=["docx", "field", "xlsx", "pptx", "pdf", "pdf-objstm", "pdf-as-txt", "docx-as-txt"])
def test_a_document_is_never_clean(verdict_of, data, name):
    report = verdict_of(data, name)
    assert coverage.DOCUMENT in report["coverage"]["not_checked"]
    assert report["verdict"]["label"] == "unknown"
    assert report["verdict"]["evidence_found"] is False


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


_BOM = b"\xef\xbb\xbf"
_PAGE = b"<html><script>x()</script></html>"


@pytest.mark.parametrize("data", [
    _BOM + _PAGE, _BOM * 2 + _PAGE, _BOM * 5 + _PAGE, _BOM + b" \r\n" + _BOM + _PAGE,
    "\u200b\u2060<a>".encode(), _BOM * 2 + rb"{\rtf1 x}",
], ids=["one", "two", "many", "spaced", "zero-width", "rtf"])
def test_marks_do_not_hide_markup(verdict_of, data):
    report = verdict_of(data, "n.txt")
    assert any("markup" in n for n in report["coverage"]["not_checked"])
    assert report["verdict"]["label"] != "clean"


@pytest.mark.parametrize("data", [
    _BOM + _TEXT, _BOM * 2 + _TEXT, b"a < b\n", _TEXT + _PAGE, _BOM * 2, b" \n",
], ids=["one", "two", "less-than", "later", "only-marks", "blank"])
def test_marks_before_a_plain_text_are_not_markup(data):
    kind = FileType(detected="text", magic_hex="", confidence="likely")
    assert coverage.assess(data, kind, "a.txt", None, None, None, []).complete
