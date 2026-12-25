"""No threat-intel feed is checked. The report and every prompt must say that,
and must never present it as "there were no hits"."""

from __future__ import annotations

import io
import re

import pytest
from fastapi.testclient import TestClient

from verdict_api.config import settings
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.llm import investigate
from verdict_api.main import app
from verdict_api.schemas.analysis import CtiHit, IocBundle, PeInfo

from .test_analyze_llm_chain import _result

# Wording that claims a feed was consulted, or treats an empty one as exoneration.
_CLAIMS_A_FEED = re.compile(
    r"45\s?M|zero[- ](cti|hits?|threat)|no (curated )?cti hits?|cti_coverage"
    r"|\bcti\b|threat[- ]intel(ligence)? (feed|hit)s?\b.{0,40}\b(zero|none|no )",
    re.IGNORECASE,
)

_PROMPTS = {
    "triage": chain_mod._TRIAGE_SYSTEM_PROMPT,
    "enrich": chain_mod._ENRICH_SYSTEM_PROMPT,
    "report": chain_mod._REPORT_SYSTEM_PROMPT,
    "investigate": investigate.INVESTIGATE_SYSTEM_PROMPT,
    "tools": repr(investigate._anthropic_tool_specs()),
}


@pytest.mark.parametrize("name", _PROMPTS)
def test_no_prompt_claims_a_feed_was_checked(name):
    found = _CLAIMS_A_FEED.search(_PROMPTS[name])
    assert found is None, found


@pytest.mark.parametrize("name", ["triage", "enrich", "report", "investigate"])
def test_every_system_prompt_says_no_feed_was_checked(name):
    assert chain_mod.NO_FEED_NOTICE in _PROMPTS[name]


def test_there_is_no_feed_lookup_tool():
    assert "cti_lookup" not in investigate._REGISTRY


@pytest.mark.parametrize("iocs", [
    IocBundle(),
    IocBundle(ipv4=["203.0.113.9"], domains=["example.com"]),
])
def test_triage_prompt_reports_the_feed_as_not_checked(iocs):
    prompt = chain_mod._build_triage_prompt(_result(iocs=iocs))
    assert "threat_feed=not_checked" in prompt
    assert "cti_hits=" not in prompt
    assert _CLAIMS_A_FEED.search(prompt) is None


def test_a_hit_that_is_present_still_reaches_the_prompt():
    hit = CtiHit(ioc_type="domain", value="c2.example.net", confidence="high")
    prompt = chain_mod._build_triage_prompt(_result(cti_hits=[hit]))
    assert "c2.example.net" in prompt.split("cti_hits=")[1]


def test_report_says_no_feed_was_checked(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    body = TestClient(app).post(
        "/v1/analyze", files={"file": ("a.txt", io.BytesIO(b"see http://example.com/x"))}
    ).json()
    assert body["threat_feed_checked"] is False
    assert body["cti_hits"] == []


def test_signed_software_note_does_not_claim_a_feed_miss():
    pe = PeInfo(signature_verified=True, signature_trust_tier="reputably_signed")
    label, _, summary = chain_mod._clamp_for_signed_software(
        _result(pe=pe), "suspicious", 0.6, "s"
    )
    assert label == "clean"
    assert "no curated threat feed was checked" in summary
    assert "threat-intel hit" not in summary
