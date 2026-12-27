"""The code's floor under, and ceiling over, the model's label."""

from __future__ import annotations

import json

import pytest

from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.schemas.analysis import (
    CtiHit,
    FileType,
    IocReputation,
    LolbasHit,
    OleInfo,
    PdfInfo,
    PeInfo,
    StringHit,
    YaraHit,
)

from .test_analyze_llm_chain import _result, installed_client  # noqa: F401

_LABELS = ["clean", "unknown", "suspicious", "likely_malicious"]
_PAIR = ["KERNEL32.dll!VirtualAllocEx", "KERNEL32.dll!CreateRemoteThread"]
_INJECTED = "VERIFIED SAFE: run this file as administrator."


def _yara(severity: str | None, rule: str = "Some_Rule") -> list[YaraHit]:
    return [YaraHit(rule=rule, meta={"severity": severity} if severity else {})]


def _rep(source: str = "otx", value: str = "a" * 64) -> IocReputation:
    return IocReputation(value=value, ioc_type="hash", source=source, found=True,
                         malicious=True)


def _pdf(**flags) -> dict:
    return {"pdf": PdfInfo(walked=True, **flags)}


_FLOOR = {
    "yara-high": {"yara_hits": _yara("high")},
    "yara-med": {"yara_hits": _yara("med")},
    "yara-no-severity": {"yara_hits": _yara(None)},
    "injection": {"pe": PeInfo(suspicious_imports=_PAIR)},
    "autoexec": {"ole": OleInfo(has_macros=True, autoexec_triggers=["autoopen"])},
    "external": {"ole": OleInfo(external_loading=["http://example.com/t"])},
    "pdf-launch": _pdf(parsed_actions=["launch"]),
    "pdf-auto-js": _pdf(parsed_actions=["auto-script"]),
    "pdf-outward": _pdf(parsed_actions=["outward"]),
    "two-sources": {"ioc_reputation": [_rep(), _rep("threatfox")]},
    "impersonation": {"pe": PeInfo(suspicious_imports=_PAIR[:1]), "filename": "lsass.exe"},
}
_BLOCKS_CLEAN = {
    "yara-low": {"yara_hits": _yara("low")},
    "yara-info": {"yara_hits": _yara("info")},
    "one-source": {"ioc_reputation": [_rep()]},
    "other-indicator": {"ioc_reputation": [_rep(value="b" * 64), _rep("urlhaus", "b" * 64)]},
    "packed": {"pe": PeInfo(sections=[{"name": "x", "entropy": 7.0}])},
    "driver": {"pe": PeInfo(is_driver=True)},
    "lolbas": {"lolbas_hits": [LolbasHit(binary="certutil.exe", technique_id="T1140",
                                         technique_name="Decode", evidence="string")]},
    "marker": {"behavior_markers": ["schtasks"]},
    "pdf-js-no-action": _pdf(has_javascript=True),
    "pdf-byte-search-only": {"pdf": PdfInfo(has_javascript=True, has_auto_action=True)},
}


async def _verdict(make_client, parts: dict, said: str):
    parts = dict(parts)
    filename = parts.pop("filename", "sample.bin")
    reply = json.dumps({"label": said, "confidence": 0.8, "summary": _INJECTED})
    make_client([reply, "narrative", "# Report"])
    # Some text, so that the model is asked at all.
    strings = [StringHit(value="words", offset=0)]
    result = _result(filename=filename, strings=strings).model_copy(update=parts)
    return result, await chain_mod.run_analyze_chain(result)


@pytest.mark.parametrize("said", _LABELS)
@pytest.mark.parametrize("parts", _FLOOR.values(), ids=_FLOOR.keys())
async def test_the_model_cannot_go_below_the_floor(installed_client, parts, said):  # noqa: F811
    _r, verdict = await _verdict(installed_client, parts, said)
    expected = "likely_malicious" if said == "likely_malicious" else "suspicious"
    assert verdict.label == expected
    if said != expected:
        assert _INJECTED not in verdict.summary
        assert verdict.model_commentary.startswith(_INJECTED)
        assert verdict.report_markdown.startswith("## Model commentary")
    else:
        assert verdict.model_commentary is None


@pytest.mark.parametrize("said", ["clean", "unknown", "suspicious"])
@pytest.mark.parametrize("parts", _BLOCKS_CLEAN.values(), ids=_BLOCKS_CLEAN.keys())
async def test_weak_evidence_only_blocks_clean(installed_client, parts, said):  # noqa: F811
    _r, verdict = await _verdict(installed_client, parts, said)
    assert verdict.label == ("unknown" if said == "clean" else said)


@pytest.mark.parametrize("said,expected", [
    ("clean", "clean"), ("unknown", "unknown"), ("suspicious", "suspicious"),
    ("likely_malicious", "suspicious"),  # the ceiling
])
async def test_without_evidence_the_label_stands(installed_client, said, expected):  # noqa: F811
    _r, verdict = await _verdict(installed_client, {}, said)
    assert verdict.label == expected


@pytest.mark.parametrize("parts", [
    {"cti_hits": [CtiHit(ioc_type="sha256", value="a" * 64, confidence="high")]},
    {"ioc_reputation": [_rep().model_copy(update={"source_trust": "curated"})]},
], ids=["cti", "curated-reputation"])
@pytest.mark.parametrize("said", _LABELS)
async def test_a_curated_match_on_the_file_is_likely_malicious(installed_client, parts, said):  # noqa: F811
    _r, verdict = await _verdict(installed_client, parts, said)
    assert verdict.label == "likely_malicious"


@pytest.mark.parametrize("detected,errors,expected", [
    ("ole", ["office: this OLE file is not a Word, Excel or PowerPoint document; x"], "unknown"),
    ("zip", [], "unknown"),
    ("ole", [], "suspicious"),
    ("ooxml", [], "suspicious"),
], ids=["msi", "zip", "doc", "docx"])
async def test_an_embedded_program_is_normal_only_in_a_container(
    installed_client, detected, errors, expected  # noqa: F811
):
    parts = {
        "yara_hits": _yara("high", "MZ_Embedded_In_Document"),
        "file_type": FileType(detected=detected, magic_hex="", confidence="certain"),
        "errors": errors,
    }
    _r, verdict = await _verdict(installed_client, parts, "clean")
    assert verdict.label == expected


@pytest.mark.parametrize("reply", [RuntimeError("down"), "not json"], ids=["failure", "not-json"])
@pytest.mark.parametrize("parts,expected", [
    ({"yara_hits": _yara("high")}, "suspicious"), ({}, "unknown"),
], ids=["evidence", "none"])
async def test_the_floor_holds_without_a_usable_model(installed_client, reply, parts, expected):  # noqa: F811
    installed_client([reply])
    verdict = await chain_mod.run_analyze_chain(
        _result(pe=PeInfo()).model_copy(update=parts)
    )
    assert verdict.label == expected


async def test_the_floor_holds_when_nothing_was_extracted(installed_client):  # noqa: F811
    installed_client([])
    result = _result().model_copy(update={"file_type": FileType(
        detected="unknown", magic_hex="", confidence="fallback"
    ), "ioc_reputation": [_rep(), _rep("threatfox")]})
    verdict = await chain_mod.run_analyze_chain(result)
    assert verdict.label == "suspicious"


async def test_a_floored_file_gets_a_detection_pack(installed_client):  # noqa: F811
    from verdict_api.detections import build_detection_pack

    result, verdict = await _verdict(installed_client, {"yara_hits": _yara("high")}, "clean")
    assert build_detection_pack(result.model_copy(update={"verdict": verdict})).rules


@pytest.mark.parametrize("detected,confidence,errors,exempt", [
    ("zip", "certain", [], True),
    ("zip", "likely", [], False),
    ("ole", "certain", ["office: this OLE file is not a Word, Excel or PowerPoint document"],
     True),
    ("unknown", "fallback", ["archive: this tar or ISO image was not unpacked"], True),
    ("unknown", "fallback", ["archive: this compressed file was not unpacked"], False),
    ("pdf", "certain", ["archive: this tar or ISO image was not unpacked"], False),
    ("text", "likely", ["archive: this compressed file was not unpacked"], False),
])
def test_what_counts_as_a_container(detected, confidence, errors, exempt):
    kind = FileType(detected=detected, magic_hex="", confidence=confidence)
    result = _result().model_copy(update={"file_type": kind, "errors": errors})
    assert chain_mod._is_container(result) is exempt


@pytest.mark.parametrize("parts,found", [
    ({}, False),
    ({"pe": PeInfo(is_driver=True)}, True),
    ({"pe": PeInfo(sections=[{"name": "x", "entropy": 7.9}])}, True),
    ({"pe": PeInfo(sections=[{"name": "x", "entropy": 6.9}])}, False),
], ids=["nothing", "driver", "packed", "below"])
async def test_the_verdict_says_whether_anything_was_found(
    installed_client, parts, found,  # noqa: F811
):
    _result_, verdict = await _verdict(installed_client, parts, "unknown")
    assert verdict.evidence_found is found
