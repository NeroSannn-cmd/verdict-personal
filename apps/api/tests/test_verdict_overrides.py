"""Regression tests for the deterministic verdict overrides (Phase 0 audit).

These use the formats the real analyzers produce, not hand-simplified ones.
"""

from __future__ import annotations

import json

import pytest

from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.schemas.analysis import CtiHit, IocReputation, LolbasHit, PeInfo

from .test_analyze_llm_chain import _result, installed_client  # noqa: F401

MD5 = "1" * 32
SHA1 = "2" * 40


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
    return await chain_mod.run_analyze_chain(result, tier="community")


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
