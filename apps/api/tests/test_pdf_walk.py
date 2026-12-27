"""PDF facts come from the parsed objects. All files are harmless and synthetic."""

from __future__ import annotations

import io
import re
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
], ids=["corrupt-stream", "unknown-filter"])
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


def _unlisted(action: bytes, generation: bytes | None = None) -> bytes:
    """Object 3 is used by the catalog and left out of the table, or listed
    with a generation that hides it."""
    data = table_pdf({1: CATALOG % b"/OpenAction 3 0 R", 2: PAGES, 3: action})
    entry = re.findall(rb"\d{10} 00000 n \n", data)[2]
    new = b"0000000000 00000 f \n" if generation is None else entry.replace(b"00000", generation)
    return data.replace(entry, new)


@pytest.mark.parametrize("generation", [None, b"65535"], ids=["free", "generation"])
@pytest.mark.parametrize("action,fact", [
    (b"<</S/J#61vaScript/J#53(1)>>", "auto-script"),
    (b"<</S/L#61unch>>", "launch"),
], ids=["js", "launch"])
def test_an_unlisted_object_that_is_used_is_read_and_reported(action, fact, generation):
    info, errors = pdf.analyze(_unlisted(action, generation))
    assert not info.walked
    assert any("do not list" in e for e in errors), errors
    assert fact in info.parsed_actions


def test_a_reference_to_nothing_is_legal():
    info, errors = pdf.analyze(table_pdf({1: CATALOG % b"/Extra 9 0 R", 2: PAGES}))
    assert errors == []
    assert info.walked


def test_an_object_written_as_null_is_legal():
    info, errors = pdf.analyze(table_pdf({1: CATALOG % b"", 2: PAGES, 3: b"null"}))
    assert errors == []
    assert info.walked


@pytest.mark.parametrize("extra", [b"null", b"<</A 1>>"], ids=["null", "plain"])
def test_what_was_parsed_counts_when_something_else_cannot_be_read(extra):
    data = table_pdf({1: CATALOG % b"/OpenAction 3 0 R", 2: PAGES,
                      3: b"<</S/Launch/F(calc.exe)>>", 4: extra,
                      5: stream(b"x", b"/Filter/NoSuchDecode")})
    info, _errors = pdf.analyze(data)
    assert info.parsed_actions == ["launch"]


def test_an_escaped_long_name_outside_every_object_is_noted():
    data = table_pdf({1: CATALOG % b"", 2: PAGES}, header=b"%PDF-1.7\n% /L#61unch\n")
    info, errors = pdf.analyze(data)
    assert errors == []
    assert info.unconfirmed_keywords == ["/Launch"]
    assert info.parsed_actions == []


def _with(catalog: bytes = b"", **objects: bytes):
    return pdf.analyze(table_pdf({1: CATALOG % catalog, 2: PAGES,
                                  **{int(k[1:]): v for k, v in objects.items()}}))[0]


_ON_OPEN = b"/OpenAction 3 0 R"


@pytest.mark.parametrize("action", [
    b"<</S/GoToR/F(\\\\\\\\files.example.com\\\\s\\\\a.pdf)/D[0/Fit]>>",
    b"<</S/GoToE/F(a.pdf)>>",
    b"<</S/URI/URI(http://files.example.com/x)>>",
    b"<</S/SubmitForm/F(http://files.example.com/x)>>",
    b"<</S/ImportData/F(a.fdf)>>",
    b"<</S/GoTo/D[0/Fit]/Next<</S/SubmitForm/F(http://files.example.com/x)>>>>",
], ids=["gotor", "gotoe", "uri", "submit", "import", "next"])
def test_an_action_that_reaches_out_on_opening(action):
    info = _with(_ON_OPEN, o3=action)
    assert info.parsed_actions == ["outward"]
    assert info.not_inert


@pytest.mark.parametrize("target,inert", [
    (b"http://files.example.com/x", True),
    (b"mailto:someone@example.com", True),
    (b"file:///c:/x.exe", False),
    (b"\\\\\\\\files.example.com\\\\s", False),
], ids=["http", "mailto", "file", "unc"])
def test_a_link_to_click(target, inert):
    link = b"<</Type/Annot/Subtype/Link/A<</S/URI/URI(%s)>>>>" % target
    info = _with(b"/X 3 0 R", o3=link)
    assert info.parsed_actions == []
    assert (not info.not_inert) is inert


@pytest.mark.parametrize("catalog,body", [
    (_ON_OPEN, b"[0/Fit]"),
    (_ON_OPEN, b"<</S/GoTo/D[0/Fit]>>"),
    (_ON_OPEN, b"<</S/Named/N/NextPage>>"),
    (b"/Annots[<</Subtype/Highlight>>]", b"<<>>"),
], ids=["destination", "goto", "named", "highlight"])
def test_what_only_moves_within_the_file_is_inert(catalog, body):
    info = _with(catalog, o3=body)
    assert info.not_inert == []
    assert info.parsed_actions == []


@pytest.mark.parametrize("catalog", [
    b"/Annots[<</Subtype/RichMedia>>]",
    b"/Annots[<</Subtype/Screen>>]",
    b"/Annots[<</Subtype/SomethingNew>>]",
    b"/X<</FS/URL/F(http://files.example.com/x)>>",
    b"/OpenAction<</S/SomethingNew>>",
], ids=["richmedia", "screen", "unknown", "url-file", "unknown-action"])
def test_anything_else_is_not_inert(catalog):
    assert _with(catalog).not_inert


def test_document_level_script_runs_by_itself():
    info = _with(b"/Names<</JavaScript<</Names[(a)3 0 R]>>>>", o3=_JS)
    assert info.parsed_actions == ["auto-script"]


_LAUNCH = b"/OpenAction<</S/Launch/F(calc.exe)>>"
_SUBMIT = b"/OpenAction<</S/SubmitForm/F(http://files.example.com/x)>>"
_TABLE = lambda o: table_pdf(dict(enumerate(o, 1)))  # noqa: E731
_BUILDS = pytest.mark.parametrize("build", [objstm_pdf, _TABLE], ids=["object-stream", "table"])


@pytest.mark.parametrize("action,fact", [
    (b"<</S/SubmitForm/F(http://files.example.com/x)/O 1>>", "outward"),
    (b"<</S/ImportData/F(http://files.example.com/x)/O 1>>", "outward"),
    (b"<</S/Launch/F(calc.exe)/O 1>>", "launch"),
    (b"<</S/Rendition/OP 0/O 1>>", None),
], ids=["submit", "import", "launch", "rendition"])
def test_an_action_with_an_owner_key_is_still_judged(action, fact):
    info = _with(b"/OpenAction" + action)
    assert info.not_inert
    assert info.parsed_actions == ([fact] if fact else [])


@pytest.mark.parametrize("catalog", [
    b"/OpenAction<</S/GoTo/D[0/Fit]/O 1>>",
    b"/X<</A<</O/Layout/Placement/Block>>>>",  # an attribute object has no /S
], ids=["inert-with-owner", "attribute-object"])
def test_an_owner_key_alone_is_nothing(catalog):
    assert _with(catalog).not_inert == []


@_BUILDS
@pytest.mark.parametrize("catalog", [
    b"/OpenAction<</S/GoTo/D[0/Fit]/S/SubmitForm/F(http://files.example.com/x)>>",
    b"/OpenAction[0/Fit]/OpenAction<</S/Launch/F(calc.exe)>>",
    b"/Lang(en)/Lang(en)",  # the same value twice is still a repeat
], ids=["action-kind", "open-action", "harmless-repeat"])
def test_a_repeated_key_means_not_read_in_full(build, catalog):
    info, errors = pdf.analyze(build([CATALOG % catalog, PAGES]))
    assert not info.walked
    assert any("repeats a key" in e for e in errors)


@_BUILDS
def test_the_same_key_in_different_dictionaries_is_no_repeat(build):
    catalog = b"/X<</Lang(en)/Y<</Lang(en)>>>>/Z<</Lang(en)>>"
    info, errors = pdf.analyze(build([CATALOG % catalog, PAGES]))
    assert errors == [] and info.walked


def test_a_key_repeated_in_the_trailer_is_noticed():
    data = table_pdf({1: CATALOG % b"", 2: PAGES})
    data = data.replace(b"/Root 1 0 R", b"/Root 1 0 R/Root 1 0 R")
    info, errors = pdf.analyze(data)
    assert not info.walked and any("repeats a key" in e for e in errors)


def test_what_was_read_past_a_repeated_key_still_counts():
    info, _ = pdf.analyze(table_pdf({1: CATALOG % (_LAUNCH + b"/Lang(a)/Lang(b)"), 2: PAGES}))
    assert info.parsed_actions == ["launch"]


def test_a_dictionary_read_in_part_means_not_read_in_full():
    info, errors = pdf.analyze(table_pdf({1: CATALOG % b"/X<</A 1 /B ?>>", 2: PAGES}))
    assert not info.walked
    assert any("could not be read whole" in e for e in errors)


def _padded(catalog: bytes, where: str) -> bytes:
    objects = {1: CATALOG % catalog, 2: PAGES}
    if where == "objects":
        objects.update({n: b"0" for n in range(3, 40)})
        return table_pdf(objects)
    if where == "catalog":
        objects[1] = CATALOG % (catalog + b"/Zz[" + b"0 " * 100 + b"]")
        return table_pdf(objects)
    objects[3] = b"[" + b"0 " * 100 + b"]"
    return table_pdf(objects).replace(b"/Root 1 0 R>>", b"/Root 1 0 R/Info 3 0 R>>")


@pytest.mark.parametrize("where", ["objects", "catalog", "info"])
@pytest.mark.parametrize("catalog,facts", [
    (_LAUNCH, ["launch"]),
    (_SUBMIT, ["outward"]),
    (b"/AA<</WC<</S/Launch/F(calc.exe)>>>>", ["launch"]),
    (b"/Names<</JavaScript<</Kids[<</Names[(a)<</S/JavaScript/JS(x)>>]>>]>>>>", ["auto-script"]),
], ids=["open-launch", "open-submit", "additional", "document-script"])
def test_padding_cannot_spend_the_limits_before_the_actions(monkeypatch, where, catalog, facts):
    monkeypatch.setattr(pdf, "_MAX_OBJECTS", 30)
    monkeypatch.setattr(pdf, "_MAX_NODES", 60)
    info, errors = pdf.analyze(_padded(catalog, where))
    assert not info.walked and any("too many" in e for e in errors)
    assert info.parsed_actions == facts


@pytest.mark.parametrize("annotation", [
    b"<</Subtype/Link/A<</S/Launch/F(calc.exe)>>>>",
    b"<</Subtype/Link/AA<</E<</S/Launch/F(calc.exe)>>>>>>",
], ids=["action", "additional"])
def test_page_actions_are_judged_before_the_rest(monkeypatch, annotation):
    monkeypatch.setattr(pdf, "_MAX_NODES", 20)
    objects = {
        1: CATALOG % b"", 2: b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
        3: b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 9 9]/Annots[4 0 R]>>", 4: annotation,
        5: b"[" + b"0 " * 100 + b"]",
    }
    info, errors = pdf.analyze(table_pdf(objects))
    assert not info.walked
    assert info.parsed_actions == ["launch"]


@pytest.mark.parametrize("limit,walked", [(2, True), (1, False)], ids=["at", "over"])
def test_the_object_limit(monkeypatch, limit, walked):
    monkeypatch.setattr(pdf, "_MAX_OBJECTS", limit)
    info, _ = pdf.analyze(table_pdf({1: CATALOG % b"", 2: PAGES}))
    assert info.walked is walked


@pytest.mark.parametrize("length,walked", [(40, True), (41, False)], ids=["at", "over"])
def test_text_past_the_limit_is_not_passed_over_quietly(monkeypatch, length, walked):
    monkeypatch.setattr(pdf, "_MAX_TEXT", 40)
    address = b"http://" + b"a" * (length - 7)
    info, errors = pdf.analyze(table_pdf({
        1: CATALOG % b"", 2: PAGES, 3: b"<</S/URI/URI(%s)>>" % address,
    }))
    assert info.walked is walked
