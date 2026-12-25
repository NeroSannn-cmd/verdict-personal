"""Tests for enrichment/related.py — related-indicator reconciliation.

The invariant under test (P1 #9, 2026-06-26): after the builder runs, EVERY
enrichment-derived indicator the LLM narrative could cite has a structured home.
Concretely, for a synthetic ``AnalysisResult``, each ``cti_hit`` value and each
``ioc_reputation`` value — excluding the sample's own sha256 and excluding values
already extracted into ``iocs`` — appears in ``iocs`` OR in
``related_indicators``. Nothing the prose names is left homeless, which is what
made the IOC section appear to disagree with the report (QA 2026-06-26).

Also pins:
- the SteamSetup-style case: a reputation hash hit on the file's OWN hash must
  NOT surface as a related indicator (it IS the file);
- empty inputs → empty list, never raises;
- dedup by (value, indicator_type) across feeds, curated provenance winning.
"""

from __future__ import annotations

from datetime import UTC, datetime

from verdict_api.enrichment.related import build_related_indicators
from verdict_api.schemas.analysis import (
    AnalysisResult,
    CtiHit,
    FileType,
    IocBundle,
    IocReputation,
    RelatedIndicator,
)

# A valid-shaped sample sha256 (64 hex chars) for the SteamSetup case.
_SELF_SHA = "a" * 64
_OTHER_HASH = "b" * 64


def _cti(value: str, ioc_type: str, **kw) -> CtiHit:
    return CtiHit(
        ioc_type=ioc_type,
        value=value,
        confidence=kw.get("confidence", "high"),
        malware_family=kw.get("malware_family"),
        attack_type=kw.get("attack_type"),
        source=kw.get("source", "cti-feed"),
    )


def _rep(value: str, ioc_type: str, **kw) -> IocReputation:
    return IocReputation(
        value=value,
        ioc_type=ioc_type,
        source=kw.get("source", "otx"),
        found=kw.get("found", True),
        source_trust=kw.get("source_trust", "community"),
        malicious=kw.get("malicious"),
        score=kw.get("score"),
        label=kw.get("label"),
        malware=kw.get("malware", []),
    )


# --------------------------------------------------------------------------- #
# Empty / no-op inputs
# --------------------------------------------------------------------------- #


def test_empty_inputs_return_empty_list():
    assert build_related_indicators([], [], IocBundle()) == []


def test_empty_inputs_with_self_sha_does_not_raise():
    assert build_related_indicators([], [], IocBundle(), self_sha256=_SELF_SHA) == []


# --------------------------------------------------------------------------- #
# Provenance + origin mapping
# --------------------------------------------------------------------------- #


def test_cti_hit_maps_to_curated_origin():
    out = build_related_indicators(
        [_cti("evil.example.com", "domain", malware_family="Emotet", source="ThreatFox")],
        [],
        IocBundle(),
    )
    assert len(out) == 1
    ind = out[0]
    assert ind.value == "evil.example.com"
    assert ind.indicator_type == "domain"
    assert ind.origin == "cti"
    assert ind.source_trust == "curated"
    assert ind.malware_family == "Emotet"
    assert "curated" in (ind.label or "")


def test_reputation_hit_maps_to_community_origin():
    out = build_related_indicators(
        [],
        [_rep("203.0.113.7", "ipv4", source="abuseipdb", label="abuse score 100/100")],
        IocBundle(),
    )
    assert len(out) == 1
    ind = out[0]
    assert ind.origin == "reputation"
    assert ind.source_trust == "community"
    assert "advisory" in (ind.label or "")


def test_reputation_not_found_is_skipped():
    # A "no record" reputation entry is not an indicator — nothing to surface.
    out = build_related_indicators(
        [],
        [_rep("203.0.113.7", "ipv4", found=False)],
        IocBundle(),
    )
    assert out == []


# --------------------------------------------------------------------------- #
# Exclusions: sample-extracted IOCs + the file's own hash
# --------------------------------------------------------------------------- #


def test_extracted_iocs_are_not_duplicated_as_related():
    # The domain is already in the sample's own bytes → it has a home in `iocs`,
    # so the builder must NOT also emit it as "related".
    extracted = IocBundle(domains=["evil.example.com"])
    out = build_related_indicators(
        [_cti("evil.example.com", "domain")],
        [_rep("evil.example.com", "domain")],
        extracted,
    )
    assert out == []


def test_extracted_match_is_case_insensitive():
    extracted = IocBundle(domains=["EVIL.example.com"])
    out = build_related_indicators(
        [_cti("evil.example.com", "domain")],
        [],
        extracted,
    )
    assert out == []


def test_steamsetup_self_hash_is_not_related():
    # SteamSetup.exe shape: a community reputation hit on the file's OWN sha256.
    # That hit IS the file, not a related indicator — it must be excluded.
    out = build_related_indicators(
        [],
        [_rep(_SELF_SHA, "hash", source="otx", label="1 community pulse")],
        IocBundle(),
        self_sha256=_SELF_SHA,
    )
    assert out == [], "the sample's own hash must never appear in related_indicators"


def test_self_hash_excluded_but_other_hash_kept():
    out = build_related_indicators(
        [],
        [
            _rep(_SELF_SHA, "hash"),
            _rep(_OTHER_HASH, "hash", label="related dropper"),
        ],
        IocBundle(),
        self_sha256=_SELF_SHA,
    )
    values = [i.value for i in out]
    assert _SELF_SHA not in values
    assert _OTHER_HASH in values


def test_self_hash_match_is_case_insensitive():
    out = build_related_indicators(
        [_cti(_SELF_SHA.upper(), "hash")],
        [],
        IocBundle(),
        self_sha256=_SELF_SHA,
    )
    assert out == []


# --------------------------------------------------------------------------- #
# Dedup
# --------------------------------------------------------------------------- #


def test_dedup_across_feeds_curated_wins():
    # Same indicator from both a CTI hit and a reputation hit — emitted once,
    # and the curated (CTI) provenance wins because CTI is iterated first.
    out = build_related_indicators(
        [_cti("203.0.113.9", "ipv4", malware_family="Qakbot")],
        [_rep("203.0.113.9", "ipv4", malicious=True)],
        IocBundle(),
    )
    assert len(out) == 1
    assert out[0].origin == "cti"
    assert out[0].source_trust == "curated"


def test_dedup_within_same_feed():
    out = build_related_indicators(
        [_cti("dup.example.com", "domain"), _cti("dup.example.com", "domain")],
        [],
        IocBundle(),
    )
    assert len(out) == 1


def test_determinism_same_inputs_same_output():
    cti = [_cti("a.example.com", "domain"), _cti("b.example.com", "domain")]
    rep = [_rep("203.0.113.1", "ipv4")]
    first = build_related_indicators(cti, rep, IocBundle())
    second = build_related_indicators(cti, rep, IocBundle())
    assert [i.model_dump() for i in first] == [i.model_dump() for i in second]


# --------------------------------------------------------------------------- #
# THE INVARIANT: nothing the narrative could cite is homeless
# --------------------------------------------------------------------------- #


def _make_result(
    cti_hits: list[CtiHit],
    ioc_reputation: list[IocReputation],
    iocs: IocBundle,
) -> AnalysisResult:
    """Build a synthetic envelope, then run the builder to populate
    related_indicators exactly as the route does before serialising."""
    result = AnalysisResult(
        sha256=_SELF_SHA,
        size_bytes=1234,
        received_at=datetime.now(UTC),
        file_type=FileType(detected="pe", magic_hex="4d5a", confidence="certain"),
        iocs=iocs,
        cti_hits=cti_hits,
        ioc_reputation=ioc_reputation,
        latency_ms=5,
    )
    result.related_indicators = build_related_indicators(
        cti_hits=result.cti_hits,
        ioc_reputation=result.ioc_reputation,
        extracted=result.iocs,
        self_sha256=result.sha256,
    )
    return result


def test_every_enrichment_indicator_has_a_structured_home():
    iocs = IocBundle(
        domains=["self-extracted.example.com"],
        ipv4=["198.51.100.20"],
    )
    cti_hits = [
        # New pivot — not extracted, not the file → must land in related.
        _cti("c2.example.com", "domain", malware_family="Emotet"),
        # Already extracted → already homed in iocs, must NOT duplicate.
        _cti("self-extracted.example.com", "domain"),
    ]
    ioc_reputation = [
        # New pivot via reputation → must land in related.
        _rep(_OTHER_HASH, "hash", malicious=True, label="related sample"),
        # Hit on the file's OWN hash → IS the file, excluded by design.
        _rep(_SELF_SHA, "hash", label="self pulse"),
        # No-record reputation entry → not an indicator, excluded.
        _rep("203.0.113.55", "ipv4", found=False),
    ]

    result = _make_result(cti_hits, ioc_reputation, iocs)

    # The set of values that live in the sample's own IOC bundle.
    extracted_values = {
        v.lower()
        for bucket in (
            iocs.ipv4, iocs.ipv6, iocs.domains, iocs.urls, iocs.hashes, iocs.emails
        )
        for v in bucket
    }
    related_values = {i.value.lower() for i in result.related_indicators}

    # Every enrichment-derived value that is NOT the sample's own hash and NOT
    # already extracted must have a home in iocs OR related_indicators.
    homeless: list[str] = []
    candidates: list[str] = [h.value for h in cti_hits]
    candidates += [r.value for r in ioc_reputation if r.found]
    for value in candidates:
        vlow = value.lower()
        if vlow == _SELF_SHA.lower():
            continue  # the file itself, legitimately not "related"
        if vlow in extracted_values:
            continue  # homed in iocs already
        if vlow in related_values:
            continue  # homed in related_indicators
        homeless.append(value)

    assert not homeless, f"narrative-citable indicators with no structured home: {homeless}"

    # And the converse: the SteamSetup self-hash is genuinely absent.
    assert _SELF_SHA.lower() not in related_values
    # The two real pivots are present.
    assert "c2.example.com" in related_values
    assert _OTHER_HASH.lower() in related_values


def test_builder_output_is_all_related_indicator_models():
    out = build_related_indicators(
        [_cti("x.example.com", "domain")],
        [_rep("203.0.113.2", "ipv4")],
        IocBundle(),
    )
    assert all(isinstance(i, RelatedIndicator) for i in out)
