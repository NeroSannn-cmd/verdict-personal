"""What exported rules and model prompts say must be true."""

from __future__ import annotations

from verdict_api.detections import build_detection_pack
from verdict_api.llm import analyze_chain, investigate
from verdict_api.schemas.analysis import IocBundle, IocReputation

from .test_detections_build import _result

_ID = "0f8fad5b-d9cb-469f-a165-70867728950e"
_IOCS = IocBundle(domains=["c2.example.com"], urls=["http://c2.example.com/a"])


def _pack(**update):
    return build_detection_pack(_result(iocs=_IOCS).model_copy(update=update))


def _rule(pack, fmt: str) -> str:
    return next(r.content for r in pack.rules if r.format == fmt)


def test_rules_reference_the_stored_analysis() -> None:
    pack = _pack(analysis_id=_ID)
    for fmt in ("yara", "sigma", "spl", "sentinel"):
        assert f"http://localhost:3000/report/{_ID}" in _rule(pack, fmt), fmt
        assert f"/report/{'a' * 64}" not in _rule(pack, fmt), fmt


def test_unsaved_analysis_gets_no_dead_link() -> None:
    pack = _pack(analysis_id=None)
    assert all("/report/" not in r.content for r in pack.rules)


def test_indicator_rules_ask_for_review() -> None:
    pack = _pack(analysis_id=_ID)
    for fmt in ("yara", "sigma"):
        assert "Indicators come from the sample: review before blocking" in _rule(pack, fmt)
        assert "list was cut" not in _rule(pack, fmt)


def test_cut_indicator_list_is_noted_in_the_rules() -> None:
    pack = _pack(analysis_id=_ID, errors=["ioc_extract: urls cut to 64 of 65"])
    for fmt in ("yara", "sigma"):
        assert "The indicator list was cut" in _rule(pack, fmt)


def test_prompts_do_not_deny_the_reputation_lookups() -> None:
    hit = IocReputation(
        source="threatfox", value="203.0.113.5", ioc_type="ipv4", malicious=True, found=True
    )
    result = _result().model_copy(update={"ioc_reputation": [hit]})
    prompt = analyze_chain._build_triage_prompt(result)
    assert "curated_threat_feed=not_checked" in prompt
    assert "threatfox:ipv4=203.0.113.5" in prompt
    for system in (
        analyze_chain._TRIAGE_SYSTEM_PROMPT,
        analyze_chain._ENRICH_SYSTEM_PROMPT,
        analyze_chain._REPORT_SYSTEM_PROMPT,
        investigate.INVESTIGATE_SYSTEM_PROMPT,
    ):
        assert "no curated threat-intelligence feed was checked" in system
        assert "no threat-intelligence feed was checked" not in system
        assert "under ioc_reputation" in system
