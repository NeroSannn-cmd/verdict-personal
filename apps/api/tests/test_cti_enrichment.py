"""Coverage for the CTI enrichment module + its pipeline integration.

Pure-Python tests on helpers, plus monkeypatched DB tests that don't touch
Neon. No Sonnet here — the pipeline tests only exercise the prompt shape
and the `_SECTION_HEADINGS` / parser contract.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from verdict_api.correlation.pipeline import (
    _SECTION_HEADINGS,
    _build_user_prompt,
    _parse_sections,
)
from verdict_api.enrichment import cti as cti_enrichment
from verdict_api.enrichment.cti import (
    CtiMatch,
    _build_candidates,
    _classify_hash,
    format_prompt_block,
    lookup_iocs,
)

# --------------------------------------------------------------------------- #
# _classify_hash
# --------------------------------------------------------------------------- #

def test_classify_hash_md5():
    assert _classify_hash("a" * 32) == "md5"


def test_classify_hash_sha1():
    assert _classify_hash("a" * 40) == "sha1"


def test_classify_hash_sha256():
    assert _classify_hash("a" * 64) == "sha256"


def test_classify_hash_unknown_length_returns_none():
    # Not a real hash length — must be dropped rather than guessed.
    assert _classify_hash("a" * 50) is None
    assert _classify_hash("") is None


# --------------------------------------------------------------------------- #
# _build_candidates
# --------------------------------------------------------------------------- #

def test_build_candidates_empty_returns_empty_arrays():
    types, values = _build_candidates({})
    assert types == []
    assert values == []


def test_build_candidates_flattens_all_four_categories():
    iocs = {
        "ipv4": ["203.0.113.1"],
        "urls": ["https://evil.example.com/beacon"],
        "domains": ["evil.example.com"],
        "hashes": ["a" * 64],  # sha256
    }
    types, values = _build_candidates(iocs)
    # Parallel arrays — types and values line up
    assert len(types) == len(values) == 4
    paired = set(zip(types, values, strict=True))
    assert ("ipv4", "203.0.113.1") in paired
    assert ("url", "https://evil.example.com/beacon") in paired
    assert ("domain", "evil.example.com") in paired
    assert ("sha256", "a" * 64) in paired


def test_build_candidates_drops_malformed_hashes():
    iocs = {"hashes": ["a" * 32, "b" * 41, "c" * 64]}  # md5, garbage, sha256
    types, values = _build_candidates(iocs)
    assert ("md5", "a" * 32) in list(zip(types, values, strict=True))
    assert ("sha256", "c" * 64) in list(zip(types, values, strict=True))
    # The 41-char hash has no matching enum; dropped entirely.
    assert "b" * 41 not in values


def test_build_candidates_normalises_hash_to_lowercase():
    # Wazuh sometimes emits uppercase hashes; the CTI feed stores lowercase.
    iocs = {"hashes": [("ABCDEF" * 10 + "ABCD")[:64]]}  # 64 chars, uppercase
    _, values = _build_candidates(iocs)
    assert values == [values[0].lower()]


def test_build_candidates_caps_per_type():
    # Cap is 16 per category; burst of 50 IPs must not balloon the query.
    iocs = {"ipv4": [f"203.0.113.{i}" for i in range(50)]}
    types, values = _build_candidates(iocs)
    assert len(values) == 16
    assert all(t == "ipv4" for t in types)


# --------------------------------------------------------------------------- #
# CtiMatch / format_prompt_block
# --------------------------------------------------------------------------- #

def _sample_match(**overrides) -> CtiMatch:
    base = dict(
        ioc_type="ipv4",
        value="203.0.113.1",
        confidence="high",
        attack_type="ransomware",
        malware_family="BlackBasta",
        tags=["c2", "active"],
        last_seen=datetime(2026, 4, 18, tzinfo=UTC),
        source="cti-feed",
    )
    base.update(overrides)
    return CtiMatch(**base)


def test_to_prompt_line_includes_core_fields():
    line = _sample_match().to_prompt_line()
    assert "203.0.113.1" in line
    assert "BlackBasta" in line
    assert "ransomware" in line
    assert "2026-04-18" in line
    assert "confidence=high" in line


def test_to_prompt_line_handles_missing_family_and_attack():
    match = _sample_match(attack_type=None, malware_family=None, tags=[], source=None)
    line = match.to_prompt_line()
    # Fallback glyphs, no crash
    assert "family=-" in line
    assert "attack=-" in line
    assert "tags=" not in line  # no tags → no tag suffix
    assert "src=" not in line   # no source → no src suffix


def test_format_prompt_block_empty_uses_explicit_fallback():
    text = format_prompt_block([])
    # The prompt relies on this exact wording — the Sonnet instruction
    # in pipeline.py tells the model to echo it when there are no hits.
    assert "no extracted IOCs matched the local CTI feed" in text


def test_format_prompt_block_with_matches_is_multiline():
    matches = [_sample_match(), _sample_match(value="198.51.100.7", confidence="confirmed")]
    text = format_prompt_block(matches)
    assert text.startswith("CTI MATCHES (2 hits")
    assert "203.0.113.1" in text
    assert "198.51.100.7" in text
    assert text.count("\n") >= 2  # one per match


# --------------------------------------------------------------------------- #
# lookup_iocs
# --------------------------------------------------------------------------- #

@pytest.mark.asyncio
async def test_lookup_iocs_returns_empty_when_pool_unavailable(monkeypatch):
    async def fake_get_pool():
        return None

    monkeypatch.setattr(cti_enrichment, "get_pool", fake_get_pool)
    result = await lookup_iocs({"ipv4": ["203.0.113.1"]})
    assert result == []


@pytest.mark.asyncio
async def test_lookup_iocs_returns_empty_when_no_candidates(monkeypatch):
    # Pool is available but there are no IOCs to look up. Must short-circuit
    # before touching the DB — verified by asserting run_db is never called.
    called = {"count": 0}

    class _FakePool:
        def connection(self):
            raise AssertionError("pool should not be opened when there are no candidates")

    async def fake_get_pool():
        return _FakePool()

    async def fake_run_db(*a, **kw):
        called["count"] += 1
        return []

    monkeypatch.setattr(cti_enrichment, "get_pool", fake_get_pool)
    monkeypatch.setattr(cti_enrichment, "run_db", fake_run_db)
    result = await lookup_iocs({})
    assert result == []
    assert called["count"] == 0


@pytest.mark.asyncio
async def test_lookup_iocs_decodes_rows_into_cti_matches(monkeypatch):
    scripted_rows = [
        ("ipv4", "203.0.113.1", "high", "ransomware", "BlackBasta",
         ["c2"], datetime(2026, 4, 18, tzinfo=UTC), "cti-feed"),
        ("sha256", "a" * 64, "confirmed", None, None,
         [], datetime(2026, 4, 1, tzinfo=UTC), None),
    ]

    class _FakePool:
        pass

    async def fake_get_pool():
        return _FakePool()

    async def fake_run_db(fn, pool, types, values):
        # Parallel arrays present and non-empty
        assert isinstance(types, list) and isinstance(values, list)
        assert len(types) == len(values) >= 1
        return [
            CtiMatch(
                ioc_type=r[0], value=r[1], confidence=r[2],
                attack_type=r[3], malware_family=r[4],
                tags=list(r[5] or []), last_seen=r[6], source=r[7],
            )
            for r in scripted_rows
        ]

    monkeypatch.setattr(cti_enrichment, "get_pool", fake_get_pool)
    monkeypatch.setattr(cti_enrichment, "run_db", fake_run_db)

    result = await lookup_iocs({"ipv4": ["203.0.113.1"], "hashes": ["a" * 64]})
    assert len(result) == 2
    assert result[0].value == "203.0.113.1"
    assert result[0].malware_family == "BlackBasta"
    assert result[1].ioc_type == "sha256"
    assert result[1].attack_type is None


@pytest.mark.asyncio
async def test_lookup_iocs_swallows_query_exceptions(monkeypatch):
    # A DB error must not propagate — correlation is best-effort.
    class _FakePool:
        pass

    async def fake_get_pool():
        return _FakePool()

    async def fake_run_db(*a, **kw):
        raise RuntimeError("neon went away")

    monkeypatch.setattr(cti_enrichment, "get_pool", fake_get_pool)
    monkeypatch.setattr(cti_enrichment, "run_db", fake_run_db)

    result = await lookup_iocs({"ipv4": ["203.0.113.1"]})
    assert result == []


# --------------------------------------------------------------------------- #
# Pipeline integration
# --------------------------------------------------------------------------- #

def test_section_headings_include_threat_intel_between_evidence_and_mitre():
    idx_evidence = _SECTION_HEADINGS.index("Evidence")
    idx_ti = _SECTION_HEADINGS.index("Threat Intel")
    idx_mitre = _SECTION_HEADINGS.index("MITRE ATT&CK")
    assert idx_evidence < idx_ti < idx_mitre


def test_build_user_prompt_includes_cti_block_and_section_heading():
    alert = {
        "rule": {"id": "5712", "level": 10, "description": "brute force", "groups": ["sshd"]},
        "agent": {"name": "victim-01"},
        "data": {"srcip": "203.0.113.1"},
        "full_log": "Failed password for root from 203.0.113.1 port 22 ssh2",
        "timestamp": "2026-04-21T01:00:00Z",
    }
    iocs = {"ipv4": ["203.0.113.1"], "urls": [], "hashes": [], "domains": []}
    prompt = _build_user_prompt(alert, iocs, [], [_sample_match()], [])
    assert "CTI MATCHES (1 hits" in prompt
    assert "203.0.113.1" in prompt
    assert "### Threat Intel" in prompt
    # Empty-match fallback wording belongs to format_prompt_block; if the
    # pipeline accidentally always renders the fallback we'd see it here too.
    assert "no extracted IOCs matched" not in prompt


def test_build_user_prompt_uses_fallback_when_no_cti_matches():
    alert = {"rule": {"id": "5712", "level": 10}, "agent": {"name": "victim-01"}, "data": {}}
    prompt = _build_user_prompt(
        alert, {"ipv4": [], "urls": [], "hashes": [], "domains": []}, [], [], []
    )
    assert "no extracted IOCs matched the local CTI feed" in prompt


def test_parse_sections_roundtrips_threat_intel():
    # The `&` in "MITRE ATT&CK" is the risky heading; confirm "Threat Intel"
    # (plain ASCII, spaces) also round-trips cleanly.
    markdown = (
        "### Summary\nShort summary.\n\n"
        "### Attack Pattern\nAP text.\n\n"
        "### Affected Assets\nAA text.\n\n"
        "### Evidence\nTimeline here.\n\n"
        "### Threat Intel\n`203.0.113.1` — BlackBasta C2, high confidence.\n\n"
        "### Historical Sightings\nIP first seen 11 days ago.\n\n"
        "### MITRE ATT&CK\nT1110.001 — Password Guessing.\n\n"
        "### Recommended Actions\n- Block IP.\n\n"
        "### Confidence\nConfidence: HIGH — reason.\n"
    )
    sections = _parse_sections(markdown)
    assert "Threat Intel" in sections
    assert "BlackBasta" in sections["Threat Intel"]
    # The full required set is present.
    for h in _SECTION_HEADINGS:
        assert h in sections, f"missing section: {h}"
