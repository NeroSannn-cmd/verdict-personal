"""Regression tests for the deterministic verdict overrides (Phase 0 audit).

These use the formats the real analyzers produce, not hand-simplified ones.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from verdict_api.analyzers import pe as pe_mod
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.schemas.analysis import CtiHit, IocReputation, LolbasHit, PeInfo

from ._pe import build_import_pe
from .test_analyze_llm_chain import _result, installed_client  # noqa: F401

MD5 = "1" * 32
SHA1 = "2" * 40


_SIGNATURE = {
    "signed": True, "signature_verified": True, "signature_trust_tier": "reputably_signed",
}


def _signed_pe(imports: list[str] | None = None) -> PeInfo:
    return PeInfo(
        signed=True,
        signer="Example Vendor",
        signature_verified=True,
        signature_status="verified",
        signature_trust_tier="reputably_signed",
        suspicious_imports=imports or [],
    )


def _community_hit(source: str = "otx") -> IocReputation:
    return IocReputation(
        ioc="a" * 64,
        value="a" * 64,
        ioc_type="hash",
        source=source,
        found=True,
        malicious=True,
        source_trust="community",
    )


# -- injection imports are stored as "dll!name" ----------------------------- #


@pytest.mark.parametrize("flag", [chain_mod._strong_static_red_flag, chain_mod._static_red_flag])
def test_injection_pair_in_analyzer_format_is_a_red_flag(flag):
    pe = _signed_pe(["KERNEL32.dll!VirtualAllocEx", "KERNEL32.dll!CreateRemoteThread"])
    assert flag(_result(pe=pe)) == "suspicious import pair (alloc + remote-exec)"


@pytest.mark.parametrize("imports", [
    ["KERNEL32.dll!VirtualAllocEx"],  # allocator alone is not a pair
    ["KERNEL32.dll!GetProcAddress", "USER32.dll!MessageBoxW"],
])
def test_non_pair_imports_are_not_a_strong_flag(imports):
    assert chain_mod._strong_static_red_flag(_result(pe=_signed_pe(imports))) is None


def test_signed_file_with_injection_imports_is_not_cleared():
    pe = _signed_pe(["KERNEL32.dll!VirtualAllocEx", "KERNEL32.dll!CreateRemoteThread"])
    label, _, _ = chain_mod._clamp_for_signed_software(
        _result(pe=pe), "likely_malicious", 0.9, "s"
    )
    assert label == "likely_malicious"


# -- a curated hit on the file's own MD5 or SHA1 counts --------------------- #


@pytest.mark.parametrize("ioc_type,value", [("md5", MD5), ("sha1", SHA1.upper())])
def test_own_md5_or_sha1_feed_hit_is_known_bad(ioc_type, value):
    result = _result(pe=_signed_pe(), cti_hits=[
        CtiHit(ioc_type=ioc_type, value=value, confidence="high")
    ])
    result.file_md5, result.file_sha1 = MD5, SHA1
    assert chain_mod._file_hash_known_bad(result) is True
    label, _, _ = chain_mod._clamp_for_signed_software(result, "likely_malicious", 0.9, "s")
    assert label == "likely_malicious"


def test_someone_elses_md5_is_not_known_bad():
    result = _result(cti_hits=[CtiHit(ioc_type="md5", value="3" * 32, confidence="high")])
    result.file_md5, result.file_sha1 = MD5, SHA1
    assert chain_mod._file_hash_known_bad(result) is False


# -- one community source alone never convicts, whatever the model says ----- #


async def _run(make_client, result):
    make_client([json.dumps(
        {"label": "likely_malicious", "confidence": 0.95, "summary": "Feed says bad."}
    )])
    return await chain_mod.run_analyze_chain(result)


async def test_single_community_hit_alone_does_not_convict(installed_client):  # noqa: F811
    verdict = await _run(installed_client, _result(
        pe=PeInfo(), ioc_reputation=[_community_hit()]
    ))
    assert verdict.label == "suspicious"
    assert verdict.confidence <= 0.5


@pytest.mark.parametrize("extra", ["static_flag", "lolbas", "curated", "two_sources"])
async def test_community_hit_with_other_evidence_still_convicts(installed_client, extra):  # noqa: F811
    result = _result(pe=PeInfo(), ioc_reputation=[_community_hit()])
    if extra == "static_flag":
        result.pe.suspicious_imports = [
            "KERNEL32.dll!VirtualAllocEx", "KERNEL32.dll!WriteProcessMemory"
        ]
    elif extra == "lolbas":
        result.lolbas_hits = [LolbasHit(
            binary="rundll32.exe", technique_id="T1218.011",
            technique_name="Rundll32", evidence="string",
        )]
    elif extra == "curated":
        result.cti_hits = [CtiHit(ioc_type="domain", value="c2.example.net", confidence="high")]
    else:
        result.ioc_reputation.append(_community_hit("threatfox"))
    assert (await _run(installed_client, result)).label == "likely_malicious"


# -- contrary static evidence stops a signature forcing 'clean' -------------- #


def _trusted_pe(**over) -> PeInfo:
    """Tier-2: the same signature, from a publisher on the curated allowlist."""
    over.setdefault("signature_trust_tier", "trusted_publisher")
    return _signed_pe().model_copy(update={"publisher_trusted": True, **over})


def _tier1_pe(**over) -> PeInfo:
    return _signed_pe().model_copy(update=over)


def _sections(entropy: float) -> list[dict]:
    return [{"name": ".text", "entropy": entropy}]


def _lolbas() -> list[LolbasHit]:
    return [LolbasHit(
        binary="certutil.exe", technique_id="T1140", technique_name="Decode",
        evidence="string",
    )]


# (changes to the PE, changes to the report)
_WEAK_EVIDENCE = [
    pytest.param({}, {"lolbas_hits": _lolbas()}, id="lolbas"),
    pytest.param({"is_driver": True}, {}, id="driver"),
    pytest.param(
        {"suspicious_imports": ["ntoskrnl.exe!ZwOpenProcess"]}, {}, id="kernel-import"
    ),
    pytest.param(
        {"suspicious_imports": ["HAL.dll!MmMapIoSpace"]}, {}, id="kernel-import-hal"
    ),
    pytest.param({"sections": _sections(7.0)}, {}, id="packed"),
    pytest.param({"sections": [{"name": "x", "entropy": None}]}, {}, id="unmeasured"),
]


@pytest.mark.parametrize("make_pe", [_tier1_pe, _trusted_pe], ids=["tier1", "tier2"])
@pytest.mark.parametrize("pe_over,parts", _WEAK_EVIDENCE)
@pytest.mark.parametrize("label,expected", [
    ("suspicious", "suspicious"),
    ("likely_malicious", "suspicious"),  # the soft cap still applies
])
def test_contrary_evidence_stops_the_clean_clamp(make_pe, pe_over, parts, label, expected):
    pe = make_pe().model_copy(update=pe_over)
    result = _result(pe=pe).model_copy(update=parts)
    new_label, _, _ = chain_mod._clamp_for_signed_software(result, label, 0.9, "s")
    assert new_label == expected


@pytest.mark.parametrize("pe_over", [
    {"suspicious_imports": ["KERNEL32.dll!VirtualAllocEx", "KERNEL32.dll!CreateRemoteThread"]},
], ids=["injection-pair"])
def test_trusted_publisher_does_not_clear_a_strong_flag(pe_over):
    label, conf, summary = chain_mod._clamp_for_signed_software(
        _result(pe=_trusted_pe(**pe_over)), "likely_malicious", 0.9, "s"
    )
    assert (label, conf, summary) == ("likely_malicious", 0.9, "s")


@pytest.mark.parametrize("make_pe,confidence", [(_tier1_pe, 0.8), (_trusted_pe, 0.3)])
def test_ordinary_signed_program_is_still_cleared(make_pe, confidence):
    """User-mode imports every program has, no packing, no LOLBAS, not a driver."""
    pe = make_pe().model_copy(update={
        "is_exe": True,
        "imports": ["KERNEL32.dll", "USER32.dll"],
        "suspicious_imports": [
            "KERNEL32.dll!LoadLibraryW",
            "KERNEL32.dll!GetProcAddress",
            "KERNEL32.dll!CreateProcessW",
        ],
        "sections": _sections(6.999),
    })
    label, conf, _ = chain_mod._clamp_for_signed_software(
        _result(pe=pe), "likely_malicious", 0.9, "s"
    )
    assert (label, conf) == ("clean", confidence)


@pytest.mark.parametrize("pe,parts,expected", [
    (_tier1_pe(), {}, "clean"),
    (_tier1_pe(sections=_sections(7.6)), {}, "suspicious"),
    (_tier1_pe(is_driver=True), {}, "suspicious"),
    (_tier1_pe(), {"lolbas_hits": _lolbas()}, "suspicious"),
], ids=["ordinary", "packed", "driver", "lolbas"])
def test_chain_verdict_for_a_signed_file(installed_client, pe, parts, expected):  # noqa: F811
    installed_client([
        json.dumps({"label": "suspicious", "confidence": 0.6, "summary": "s"}),
        "enrichment narrative",
        "# Report",
    ])
    verdict = asyncio.run(
        chain_mod.run_analyze_chain(_result(pe=pe).model_copy(update=parts))
    )
    assert verdict.label == expected
    cleared = any("Tier-1.5" in s for s in verdict.decisive_signals)
    assert cleared is (expected == "clean")


def test_capped_trusted_publisher_is_not_logged_as_cleared(installed_client):  # noqa: F811
    installed_client([
        json.dumps({"label": "likely_malicious", "confidence": 0.9, "summary": "s"}),
        "enrichment narrative",
        "# Report",
    ])
    result = _result(pe=_trusted_pe(sections=_sections(7.6)))
    verdict = asyncio.run(chain_mod.run_analyze_chain(result))
    assert verdict.label == "suspicious"
    assert "soft cap" in verdict.decisive_signals[0]
    assert not any("hard clamp" in s for s in verdict.decisive_signals)


def test_prompt_does_not_ask_for_clean_against_contrary_evidence():
    rules = chain_mod._TRIAGE_HARD_RULES
    assert "STILL output 'clean'" not in rules
    assert "contrary static evidence" in rules
    example = chain_mod._TRIAGE_FEW_SHOT_EXAMPLES.split("EXAMPLE F")[1]
    assert '{"label":"suspicious"' in example


@pytest.mark.parametrize("count,expected", [(63, "clean"), (64, "suspicious")])
def test_a_section_table_that_may_be_cut_is_not_cleared(count: int, expected: str):
    """The analyzer lists and measures the first 64 sections only."""
    pe = _tier1_pe(sections=[{"name": ".s", "entropy": 1.0}] * count)
    label, _, _ = chain_mod._clamp_for_signed_software(_result(pe=pe), "suspicious", 0.6, "s")
    assert label == expected


# -- catalogue markers found in the file's text are contrary evidence --------- #

_MARKERS = ["advfirewall set allprofiles state off", "files have been encrypted"]


@pytest.mark.parametrize("make_pe", [_tier1_pe, _trusted_pe], ids=["tier1", "tier2"])
@pytest.mark.parametrize("markers", [_MARKERS[:1], _MARKERS], ids=["one", "two"])
@pytest.mark.parametrize("label,expected", [
    ("suspicious", "suspicious"), ("likely_malicious", "suspicious"),
])
def test_a_behaviour_marker_stops_the_clean_clamp(make_pe, markers, label, expected):
    result = _result(pe=make_pe()).model_copy(update={"behavior_markers": markers})
    new_label, _, _ = chain_mod._clamp_for_signed_software(result, label, 0.95, "s")
    assert new_label == expected


def test_no_behaviour_marker_still_clears():
    result = _result(pe=_tier1_pe()).model_copy(update={"behavior_markers": []})
    label, _, _ = chain_mod._clamp_for_signed_software(result, "likely_malicious", 0.95, "s")
    assert label == "clean"


@pytest.mark.parametrize("markers,line", [
    ([], "behavior_markers=none"),
    (_MARKERS, f"behavior_markers={_MARKERS}"),
])
def test_the_model_is_told_about_behaviour_markers(markers, line):
    result = _result(pe=_tier1_pe()).model_copy(update={"behavior_markers": markers})
    assert line in chain_mod._build_triage_prompt(result)
    assert "behaviour marker" in chain_mod._TRIAGE_HARD_RULES


@pytest.mark.parametrize("make_pe", [_tier1_pe, _trusted_pe], ids=["tier1", "tier2"])
@pytest.mark.parametrize("error", [
    "pe.imports: the import tables were not read in full",
    "pe.imports: PEFormatError",
    "pe.sections: the section table was not read in full",
    "pe.optional_header: AttributeError",
    "pe.file_header: AttributeError",
    "yara.match: TimeoutError",
    "detect: an Office package follows other data in this file; Office analysis was not run",
])
def test_unmeasured_evidence_is_not_cleared(make_pe, error):
    result = _result(pe=make_pe()).model_copy(update={"errors": [error]})
    label, _, _ = chain_mod._clamp_for_signed_software(result, "likely_malicious", 0.9, "s")
    assert label == "suspicious"


@pytest.mark.parametrize("error", [
    "pe.exports: PEFormatError",  # exports are not evidence either way
    "ioc_extract: urls cut to 64 of 70",
])
def test_an_unrelated_error_does_not_stop_the_clamp(error):
    result = _result(pe=_tier1_pe()).model_copy(update={"errors": [error]})
    label, _, _ = chain_mod._clamp_for_signed_software(result, "likely_malicious", 0.9, "s")
    assert label == "clean"


def test_a_bad_import_directory_is_not_cleared_end_to_end():
    info, errors = pe_mod.analyze(build_import_pe(import_rva=0x00F00000))
    pe = info.model_copy(update=_SIGNATURE)
    result = _result(pe=pe).model_copy(update={"errors": errors})
    label, _, _ = chain_mod._clamp_for_signed_software(result, "likely_malicious", 0.9, "s")
    assert label == "suspicious"
    assert "analysis_incomplete=true" in chain_mod._build_triage_prompt(result)


def test_a_complete_analysis_says_so_to_the_model():
    prompt = chain_mod._build_triage_prompt(_result(pe=_tier1_pe()))
    assert "analysis_incomplete=false" in prompt


def test_the_reputably_signed_prompt_line_agrees_with_rule_10a():
    prompt = chain_mod._build_triage_prompt(_result(pe=_tier1_pe()))
    # The signer is wrapped on lines of its own, so read up to the next field.
    start = prompt.index("signature_trust=VERIFIED_REPUTABLY_SIGNED")
    line = prompt[start : prompt.index("community_reputation_consensus=", start)]
    assert "cap at suspicious" not in line
    assert "'clean' only with no contrary static evidence" in line
