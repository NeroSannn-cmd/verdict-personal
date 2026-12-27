"""A file that was not read in full is never called clean.

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import io
import json
import struct
import zipfile

import pytest
from fastapi.testclient import TestClient

from tests._cfb import compound_file, literal_chunk, vba_stream
from verdict_api.analyzers import office, pdf
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.main import app
from verdict_api.schemas.analysis import AnalysisResult, PeInfo, StringHit

from .test_analyze_llm_chain import _result, installed_client  # noqa: F401

_CLEAN = json.dumps({"label": "clean", "confidence": 0.9, "summary": "Nothing found."})
_ENCRYPTED = "password-encrypted"


def _record(kind: int, body: bytes = b"") -> bytes:
    return struct.pack("<HH", kind, len(body)) + body


def _xls(*records: bytes) -> bytes:
    bof = _record(0x0809, struct.pack("<HH", 0x0600, 0x0005) + bytes(12))
    return compound_file([("Workbook", bof + b"".join(records))])


def _fib(flags: int) -> bytes:
    return b"\xec\xa5" + bytes(8) + struct.pack("<H", flags)


def _zip(*names: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in names:
            zf.writestr(name, "x")
    return buf.getvalue()


@pytest.mark.parametrize("data", [
    compound_file([("EncryptionInfo", b"i"), ("EncryptedPackage", b"p")]),
    compound_file([("WordDocument", _fib(0x0100))]),
    compound_file([("Current User", bytes(12) + struct.pack("<I", 0xF3D1C4DF))]),
    _xls(_record(0x002F, bytes(6)), _record(0x000A)),
], ids=["ooxml", "doc", "ppt", "xls"])
def test_an_encrypted_office_file_is_reported(data):
    info, errors = office.analyze(data)
    assert info.encrypted
    assert any(_ENCRYPTED in e for e in errors)


@pytest.mark.parametrize("data", [
    compound_file([("WordDocument", _fib(0))]),
    compound_file([("WordDocument", _fib(0x0200))]),  # the neighbouring flag
    compound_file([
        ("PowerPoint Document", b"p"),
        ("Current User", bytes(12) + struct.pack("<I", 0xE391C05F)),
    ]),
    _xls(_record(0x000A)),
    _zip("[Content_Types].xml", "word/document.xml"),
], ids=["doc", "doc-other-flag", "ppt", "xls", "docx"])
def test_a_plain_office_file_has_no_errors(data):
    info, errors = office.analyze(data)
    assert not info.encrypted
    assert errors == []


@pytest.mark.parametrize("records,read", [
    ([_record(0x000A)], True),
    ([], False),  # no end record
    ([struct.pack("<HH", 0x0085, 50)], False),  # longer than the stream
], ids=["ended", "unended", "overrun"])
def test_a_workbook_not_read_to_its_end_is_reported(records, read):
    stream = _record(0x0809, bytes(16)) + b"".join(records)
    errors: list[str] = []
    office.ole_checks._read_workbook(stream, office.OleInfo(), errors, set())
    assert (errors == []) is read


@pytest.mark.parametrize("extra,cut", [(0, False), (1, True)], ids=["at-limit", "over"])
def test_the_record_walk_is_bounded(monkeypatch, extra, cut):
    monkeypatch.setattr(office.ole_checks, "_MAX_RECORDS", 10)
    stream = _record(0x0809) + _record(0x0100) * (8 + extra) + _record(0x000A)
    errors: list[str] = []
    office.ole_checks._read_workbook(stream, office.OleInfo(), errors, set())
    assert bool(errors) is cut


def test_a_vba_project_that_yields_no_macro_is_reported():
    info, errors = office.analyze(_zip("[Content_Types].xml", "word/vbaProject.bin"))
    assert any("no macro could be read" in e for e in errors)


def test_a_readable_vba_project_is_not_reported():
    source = literal_chunk(b"Attribute VB_Name = 1\nSub A()\nEnd Sub\n")
    filler = literal_chunk(b"'" * 3000)
    vba = compound_file(
        [("WordDocument", b"\0" * 16 + b"Attribut\0"), ("m", vba_stream(source, filler, filler))]
    )
    info, errors = office.analyze(vba)
    assert info.macro_count == 1
    assert errors == []


def _pdf(user_password: str | None) -> bytes:
    pypdf = pytest.importorskip("pypdf")
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    if user_password is not None:
        writer.encrypt(user_password=user_password, owner_password="owner-example")
    buf = io.BytesIO()
    writer.write(buf)
    return buf.getvalue()


@pytest.mark.parametrize("password,unread", [(None, False), ("", False), ("example", True)],
                         ids=["plain", "owner-only", "user-password"])
def test_only_a_pdf_that_needs_a_password_is_reported(password, unread):
    _info, errors = pdf.analyze(_pdf(password))
    assert any(_ENCRYPTED in e for e in errors) is unread
    assert bool(errors) is unread


def _upload(data: bytes, name: str) -> dict:
    response = TestClient(app).post("/v1/analyze", files={"file": (name, data)})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.parametrize("data,name", [
    (_zip("a.txt"), "a.zip"),
    (b"\x1f\x8b\x08\x00" + bytes(40), "a.gz"),
    (b"7z\xbc\xaf\x27\x1c" + bytes(40), "a.7z"),
    (b"Rar!\x1a\x07\x01\x00" + bytes(40), "a.rar"),
], ids=["zip", "gzip", "7z", "rar"])
def test_an_archive_says_it_was_not_unpacked(data, name):
    assert any("not unpacked" in e for e in _upload(data, name)["errors"])


@pytest.mark.parametrize("data", [
    b"plain words about nothing in particular. " * 20,
    b"BZh is how this ordinary text file starts, then goes on. " * 20,
    _zip("[Content_Types].xml", "word/document.xml"),
    _pdf(None),
], ids=["text", "text-like-bzip2", "docx", "pdf"])
def test_ordinary_files_upload_with_no_errors(data):
    errors = _upload(data, "sample")["errors"]
    assert errors == []


def _with_error(error: str) -> AnalysisResult:
    """A report with something for the model to read, plus one error."""
    result = _result(strings=[StringHit(value="words", offset=0, encoding="ascii")])
    return result.model_copy(update={"errors": [error]})


@pytest.mark.parametrize("error", [
    "zip: the files inside this archive were not unpacked or analysed",
    "office: embedded macro parts too large; macro scan skipped",
    "office: olevba parse failed (ValueError)",
    "office.extract_macros: ValueError",
    "pdf.page_count: time limit reached",
    "detect: MZ file with no readable PE header; PE analysis was not run",
    "yara.match: TimeoutError",
    "yara: import failed (ImportError)",
    "yara: compile failed (SyntaxError)",
    "something.new: ValueError",
])
async def test_the_model_cannot_call_an_unread_file_clean(installed_client, error):  # noqa: F811
    client = installed_client([_CLEAN])
    result = _with_error(error)
    verdict = await chain_mod.run_analyze_chain(result)
    assert (verdict.label, verdict.confidence) == ("unknown", 0.0)
    assert verdict.summary.startswith("Not called clean")
    assert f"analysis incomplete: {error}" in verdict.decisive_signals
    assert "analysis_incomplete=true" in client.messages.calls[0]["messages"][0]["content"]


@pytest.mark.parametrize("error", [
    "strings: list cut to the first 2048",
    "ioc_extract: domains cut to 128 of 200",
    "office.rels: more than 32 external targets",
    "office.rels: a long external target was cut",
    "pdf.page_count_capped: actual=1001",
    "pe.verify: trusted root list not installed, signer chain not checked",
])
async def test_a_capped_list_does_not_stop_a_clean_verdict(installed_client, error):  # noqa: F811
    installed_client([_CLEAN])
    result = _with_error(error)
    assert (await chain_mod.run_analyze_chain(result)).label == "clean"


@pytest.mark.parametrize("pe", [
    PeInfo(signature_verified=True, signature_trust_tier="reputably_signed"),
    PeInfo(signature_verified=True, publisher_trusted=True),
], ids=["tier1", "tier2"])
@pytest.mark.parametrize("label", ["clean", "suspicious"])
async def test_a_signature_does_not_clear_an_unread_file(installed_client, pe, label):  # noqa: F811
    installed_client([json.dumps({"label": label, "confidence": 0.6, "summary": "s"}), "n", "# R"])
    result = _result(pe=pe).model_copy(update={"errors": ["pe.imports: ValueError"]})
    assert (await chain_mod.run_analyze_chain(result)).label != "clean"
