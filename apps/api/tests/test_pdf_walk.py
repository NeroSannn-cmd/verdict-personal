"""PDF facts come from the parsed objects. All files are harmless and synthetic."""

from __future__ import annotations

import io
import zlib

import pytest

from verdict_api.analyzers import pdf

from ._pdf import CATALOG, PAGES, objstm_pdf, stream, table_pdf

_JS = b"<</S/JavaScript/JS(app.alert\\(1\\))>>"


@pytest.mark.parametrize("build", [objstm_pdf, lambda o: table_pdf(dict(enumerate(o, 1)))],
                         ids=["object-stream", "table"])
def test_a_plain_pdf_is_walked_and_quiet(build):
    info, errors = pdf.analyze(build([CATALOG % b"", PAGES]))
    assert errors == []
    assert info.walked
    assert not (info.has_javascript or info.has_launch_actions or info.has_open_action)
    assert info.unconfirmed_keywords == []


@pytest.mark.parametrize("build", [objstm_pdf, lambda o: table_pdf(dict(enumerate(o, 1)))],
                         ids=["object-stream", "table"])
@pytest.mark.parametrize("action,flag", [
    (_JS, "has_javascript"),
    (b"<</S/Launch/F(calc.exe)>>", "has_launch_actions"),
    (b"<</S/J#61vaScript/J#53(1)>>", "has_javascript"),
    (b"<</S/L#61unch>>", "has_launch_actions"),
], ids=["js", "launch", "escaped-js", "escaped-launch"])
def test_hidden_and_escaped_actions_are_found(build, action, flag):
    info, errors = pdf.analyze(build([CATALOG % b"/OpenAction 3 0 R", PAGES, action]))
    assert errors == []
    assert getattr(info, flag)
    assert info.has_open_action and info.has_auto_action


def test_script_and_address_text_is_handed_on():
    packed = zlib.compress(b"var u = 'http://js.example.com/a';")
    objects = {
        1: CATALOG % b"/OpenAction 3 0 R", 2: PAGES, 3: b"<</S/JavaScript/JS 4 0 R>>",
        4: stream(packed, b"/Filter/FlateDecode"),
        5: b"<</S/URI/URI(http://uri.example.com/b)>>",
    }
    texts: list[str] = []
    pdf.analyze(table_pdf(objects), texts)
    assert "js.example.com" in " ".join(texts)
    assert "http://uri.example.com/b" in texts


@pytest.mark.parametrize("data", [
    objstm_pdf([CATALOG % b"", PAGES], broken=True),
    objstm_pdf([CATALOG % b"", PAGES], filters=b"/NoSuchDecode"),
    table_pdf({1: CATALOG % b"", 2: PAGES, 3: b"null"}),
], ids=["corrupt-stream", "unknown-filter", "null-object"])
def test_an_object_that_cannot_be_read_is_reported(data):
    info, errors = pdf.analyze(data)
    assert not info.walked
    assert any(e.startswith("pdf.walk:") for e in errors), errors


@pytest.mark.parametrize("user,walked", [("", True), ("example", False)],
                         ids=["owner-only", "user-password"])
def test_passwords(user, walked):
    pypdf = pytest.importorskip("pypdf")
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)
    writer.encrypt(user_password=user, owner_password="owner-example")
    buf = io.BytesIO()
    writer.write(buf)
    info, errors = pdf.analyze(buf.getvalue())
    assert info.walked is walked
    assert bool(errors) is not walked


@pytest.mark.parametrize("cap,walked", [(3, True), (2, False)], ids=["at", "over"])
def test_the_object_cap(monkeypatch, cap, walked):
    monkeypatch.setattr(pdf, "_MAX_OBJECTS", cap)
    info, _errors = pdf.analyze(table_pdf({1: CATALOG % b"", 2: PAGES, 3: b"<</A 1>>"}))
    assert info.walked is walked


def test_short_names_in_compressed_data_set_no_flag():
    objects = {1: CATALOG % b"", 2: PAGES, 3: stream(b"\x00/JS\x01/AA\x02")}
    info, errors = pdf.analyze(table_pdf(objects))
    assert errors == []
    assert not info.has_javascript and not info.has_auto_action
    assert info.suspicious_keywords == []


def test_a_long_name_outside_every_listed_object_is_noted():
    data = table_pdf({1: CATALOG % b"", 2: PAGES}, header=b"%PDF-1.7\n% /Launch\n")
    info, errors = pdf.analyze(data)
    assert errors == []
    assert info.unconfirmed_keywords == ["/Launch"]
    assert not info.has_launch_actions


def test_an_incremental_update_is_read_in_its_latest_form():
    pypdf = pytest.importorskip("pypdf")
    pytest.importorskip("pypdf.actions")
    original = table_pdf({1: CATALOG % b"", 2: PAGES})
    writer = pypdf.PdfWriter(io.BytesIO(original), incremental=True)
    writer.add_open_action(pypdf.actions.JavaScript("app.alert(1)"))
    buf = io.BytesIO()
    writer.write(buf)
    info, errors = pdf.analyze(buf.getvalue())
    assert errors == []
    assert info.walked and info.has_javascript
