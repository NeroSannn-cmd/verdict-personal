"""External relationships that load content are told apart from hyperlinks.

A document with a remote attached template has no macros, so nothing else in
the report speaks against it. All targets are synthetic.
"""

from __future__ import annotations

import io
import json
import zipfile

import pytest

from verdict_api.analyzers import office
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.schemas.analysis import OleInfo

from .test_analyze_llm_chain import _result, installed_client  # noqa: F401

_BASE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"
_URL = "http://a.example.com/t.dotm"


def _rel(kind: str, target: str = _URL, mode: str = "External") -> str:
    return f'<Relationship Id="r" Type="{_BASE}{kind}" Target="{target}" TargetMode="{mode}"/>'


def _docx(*rels: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        body = f"<Relationships>{''.join(rels)}</Relationships>"
        zf.writestr("word/_rels/settings.xml.rels", body)
    return buf.getvalue()


def _flags(info: OleInfo) -> tuple[str | None, str | None]:
    result = _result()
    result.ole = info
    return chain_mod._static_red_flag(result), chain_mod._strong_static_red_flag(result)


@pytest.mark.parametrize("kind", [
    "attachedTemplate", "oleObject", "frame", "subDocument", "image", "externalLinkPath",
])
def test_a_loading_relationship_is_a_red_flag(kind):
    info, errors = office.analyze(_docx(_rel(kind)))
    assert info.external_loading == [_URL]
    assert info.external_relationships == [_URL]
    assert _flags(info) == (chain_mod._LOADS_EXTERNAL,) * 2
    assert errors == []


@pytest.mark.parametrize("target", [
    r"\\host.example.com\share\t.dotm",
    "file://host.example.com/share/t.dotm",
    "script:https://a.example.com/x.sct",
])
def test_other_remote_spellings_load_too(target):
    info, _ = office.analyze(_docx(_rel("oleObject", target)))
    assert info.external_loading == [target]


def test_a_hyperlink_is_listed_but_is_not_a_red_flag():
    info, errors = office.analyze(_docx(_rel("hyperlink")))
    assert info.external_relationships == [_URL]
    assert info.external_loading == []
    assert _flags(info) == (None, None)
    assert errors == []


@pytest.mark.parametrize("rel", [
    # A local template, as Word records it.
    _rel("attachedTemplate", "file:///C:\\Templates\\Report.dotx"),
    _rel("attachedTemplate", "C:\\Templates\\Report.dotx"),
    _rel("externalLinkPath", "other.xlsx"),
    _rel("attachedTemplate", mode="Internal"),
], ids=["file-drive", "drive", "relative", "internal"])
def test_local_and_internal_targets_are_not_a_red_flag(rel):
    info, _ = office.analyze(_docx(rel))
    assert info.external_loading == []
    assert _flags(info) == (None, None)


def test_the_same_address_as_link_and_template_still_loads():
    info, _ = office.analyze(_docx(_rel("hyperlink"), _rel("attachedTemplate")))
    assert info.external_loading == [_URL]
    assert info.external_relationships == [_URL]


@pytest.mark.parametrize("links,cut", [(31, False), (32, True)], ids=["at-limit", "over"])
def test_hyperlinks_cannot_push_a_template_out_of_the_list(links, cut):
    rels = [_rel("hyperlink", f"http://l{i}.example.com/") for i in range(links)]
    info, errors = office.analyze(_docx(*rels, _rel("attachedTemplate")))
    assert info.external_loading == [_URL]
    assert info.external_relationships[0] == _URL
    assert len(info.external_relationships) == 32
    assert any("external targets" in e for e in errors) is cut


def test_the_prompt_names_the_loading_targets_and_the_rule():
    result = _result()
    result.ole = office.analyze(_docx(_rel("attachedTemplate")))[0]
    prompt = chain_mod._build_triage_prompt(result)
    assert f"loading_external_relationships=['{_URL}']" in prompt
    assert f"static_red_flag={chain_mod._LOADS_EXTERNAL}" in prompt
    assert "loading_external_relationships lists targets" in chain_mod._TRIAGE_SYSTEM_PROMPT


@pytest.mark.parametrize("rels,said,expected", [
    ([_rel("attachedTemplate")], "clean", "suspicious"),
    ([_rel("attachedTemplate")], "suspicious", "suspicious"),
    ([_rel("hyperlink")], "clean", "clean"),
    ([_rel("attachedTemplate", "C:\\Templates\\Report.dotx")], "clean", "clean"),
], ids=["template", "not-lowered", "hyperlink", "local-template"])
async def test_the_model_cannot_call_a_loading_document_clean(
    installed_client, rels, said, expected  # noqa: F811
):
    reply = json.dumps({"label": said, "confidence": 0.9, "summary": "s"})
    installed_client([reply, "n", "# R"])
    result = _result()
    result.ole = office.analyze(_docx(*rels))[0]
    assert result.errors == []
    verdict = await chain_mod.run_analyze_chain(result)
    assert verdict.label == expected
    if said == "clean" and expected == "suspicious":
        assert verdict.summary.startswith("Set by code")
        assert verdict.model_commentary.startswith("s")
        assert chain_mod._LOADS_EXTERNAL in verdict.decisive_signals
