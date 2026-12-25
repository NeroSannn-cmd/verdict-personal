"""Tests for enrichment/ioc_describe.py — per-IOC descriptors.

Contract:
1. Every IOC value in the bundle gets exactly one descriptor (no gaps).
2. Priority: known OS artifact > CTI threat context > type-generic baseline.
3. Keyed lowercased; deterministic; never raises on odd input.
"""

from __future__ import annotations

from verdict_api.enrichment.ioc_describe import describe_iocs
from verdict_api.schemas.analysis import CtiHit, IocBundle


def test_every_ioc_gets_a_descriptor():
    bundle = IocBundle(
        ipv4=["198.51.100.5"],
        ipv6=["2001:db8::1"],
        domains=["evil.example.com"],
        urls=["https://evil.example.com/x.exe"],
        emails=["a@example.com"],
        hashes=["d41d8cd98f00b204e9800998ecf8427e"],
    )
    d = describe_iocs(bundle)
    # One entry per value, all present, none blank.
    for v in (
        "198.51.100.5",
        "2001:db8::1",
        "evil.example.com",
        "https://evil.example.com/x.exe",
        "a@example.com",
        "d41d8cd98f00b204e9800998ecf8427e",
    ):
        assert v.lower() in d, f"{v} missing a descriptor"
        assert d[v.lower()].strip(), f"{v} has a blank descriptor"


def test_type_generic_baselines():
    bundle = IocBundle(
        ipv4=["198.51.100.5"],
        ipv6=["2001:db8::1"],
        domains=["host.example.org"],
        urls=["http://x.example/y"],
        emails=["b@example.net"],
    )
    d = describe_iocs(bundle)
    assert "IPv4" in d["198.51.100.5"]
    assert "IPv6" in d["2001:db8::1"]
    assert "Domain" in d["host.example.org"]
    assert "URL" in d["http://x.example/y"]
    assert "Email" in d["b@example.net"]


def test_hash_kind_by_length():
    bundle = IocBundle(hashes=[
        "d41d8cd98f00b204e9800998ecf8427e",  # 32 — MD5
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # 40 — SHA-1
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # 64
    ])
    d = describe_iocs(bundle)
    assert "MD5" in d["d41d8cd98f00b204e9800998ecf8427e"]
    assert "SHA-1" in d["da39a3ee5e6b4b0d3255bfef95601890afd80709"]
    assert "SHA-256" in d[
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    ]


def test_cti_context_augments_baseline():
    bundle = IocBundle(ipv4=["198.51.100.5"])
    cti = [CtiHit(
        ioc_type="ipv4", value="198.51.100.5", confidence="high",
        malware_family="Emotet", attack_type="C2",
    )]
    d = describe_iocs(bundle, cti)
    desc = d["198.51.100.5"]
    assert "IPv4" in desc
    assert "Emotet" in desc
    assert "C2" in desc
    assert "high" in desc.lower()


def test_cti_hit_without_family_still_flags_known_bad():
    bundle = IocBundle(domains=["bad.example.com"])
    cti = [CtiHit(ioc_type="domain", value="bad.example.com", confidence="medium")]
    d = describe_iocs(bundle, cti)
    desc = d["bad.example.com"]
    assert "threat-intel" in desc.lower() or "cti" in desc.lower()
    assert "medium" in desc.lower()


def test_known_os_artifact_wins_over_baseline():
    # A bare `foo.so`-style artifact that survived extraction as a "domain".
    # `ld-linux.so` is a known loader in OS_ARTIFACT_DESCRIPTIONS.
    bundle = IocBundle(domains=["ld-linux.so"])
    d = describe_iocs(bundle)
    assert "loader" in d["ld-linux.so"].lower()


def test_os_artifact_wins_even_with_cti_hit():
    """OS-artifact descriptor is most specific — it beats CTI context."""
    bundle = IocBundle(domains=["libc.so"])
    cti = [CtiHit(ioc_type="domain", value="libc.so", confidence="low",
                  malware_family="Bogus")]
    d = describe_iocs(bundle, cti)
    assert "C standard library" in d["libc.so"]
    assert "Bogus" not in d["libc.so"]


def test_cti_value_matched_case_insensitively():
    bundle = IocBundle(domains=["Evil.Example.Com"])
    cti = [CtiHit(ioc_type="domain", value="evil.example.com", confidence="high",
                  malware_family="Qakbot")]
    # Domains arrive lowercased from extraction in practice, but the matcher must
    # not depend on exact case to find the CTI hit.
    d = describe_iocs(bundle, cti)
    assert "Qakbot" in d["evil.example.com"]


def test_malware_context_enriches_baseline():
    bundle = IocBundle(ipv4=["198.51.100.5"])
    d = describe_iocs(bundle, None, {"198.51.100.5": "malware"})
    desc = d["198.51.100.5"]
    assert "IPv4" in desc
    assert "malware-operational" in desc


def test_contact_context_enriches_baseline():
    bundle = IocBundle(emails=["team@example.com"])
    d = describe_iocs(bundle, None, {"team@example.com": "contact"})
    desc = d["team@example.com"]
    assert "Email" in desc
    assert "contact-information" in desc


def test_neutral_context_keeps_plain_baseline():
    bundle = IocBundle(ipv4=["198.51.100.5"])
    d = describe_iocs(bundle, None, {"198.51.100.5": "neutral"})
    # neutral carries no signal — descriptor must equal the plain baseline.
    assert d["198.51.100.5"] == "IPv4 network address"


def test_cti_outranks_self_evaluated_context():
    # A CTI hit is ground truth and must win over the heuristic context.
    bundle = IocBundle(ipv4=["198.51.100.5"])
    cti = [CtiHit(ioc_type="ipv4", value="198.51.100.5", confidence="high",
                  malware_family="Emotet", attack_type="C2")]
    d = describe_iocs(bundle, cti, {"198.51.100.5": "contact"})
    desc = d["198.51.100.5"]
    assert "Emotet" in desc
    # The contact-context suffix must NOT appear — CTI terminated the lookup.
    assert "contact-information" not in desc


def test_os_artifact_outranks_self_evaluated_context():
    bundle = IocBundle(domains=["libc.so"])
    d = describe_iocs(bundle, None, {"libc.so": "malware"})
    assert "C standard library" in d["libc.so"]
    assert "malware-operational" not in d["libc.so"]


def test_context_matched_case_insensitively():
    bundle = IocBundle(domains=["Evil.Example.Com"])
    d = describe_iocs(bundle, None, {"evil.example.com": "malware"})
    assert "malware-operational" in d["evil.example.com"]


def test_empty_bundle_returns_empty_map():
    assert describe_iocs(IocBundle()) == {}
    assert describe_iocs(IocBundle(), []) == {}
    assert describe_iocs(IocBundle(), [], {}) == {}


def test_duplicate_value_assigned_once():
    # Same value appearing twice in a list must not duplicate or crash.
    bundle = IocBundle(ipv4=["198.51.100.5", "198.51.100.5"])
    d = describe_iocs(bundle)
    assert list(d.keys()) == ["198.51.100.5"]
