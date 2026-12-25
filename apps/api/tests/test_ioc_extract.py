"""Tests for enrichment/ioc_extract.py.

Two surfaces to exercise:
- ``extract_from_alert(payload)`` — Wazuh-style JSON in, ``IocBundle`` out
- ``extract_from_analysis(...)`` — analyser outputs in, ``IocBundle`` out

Plus the ``bundle_to_legacy_dict`` adapter that keeps the alerts route's
public response shape stable.

Coverage goals:
1. Behaviour parity with the pre-M2 ``routes/alerts.py::_extract_iocs`` —
   same alert produces the same legacy dict.
2. Per-category caps (IPV4/URL/HASH/DOMAIN/EMAIL/IPV6).
3. Private/RFC1918 IPv4 dropped.
4. Domain noise filter (wazuh.* internal hostnames).
5. Hash normalised lowercase.
6. Garbage / pathological inputs never raise (recursion limit, mixed types).
7. Analyser-output path picks up IOCs from strings + PE imports +
   Office external rels + PDF embedded filenames.
8. ``_MAX_BLOB_BYTES`` short-circuit on giant payloads.
"""

from __future__ import annotations

from verdict_api.enrichment.ioc_extract import (
    _CAP_DOMAIN,
    _CAP_EMAIL,
    _CAP_HASH,
    _CAP_IPV4,
    _CAP_URL,
    _MAX_BLOB_BYTES,
    bundle_to_legacy_dict,
    extract_from_alert,
    extract_from_analysis,
)
from verdict_api.schemas.analysis import (
    IocBundle,
    OleInfo,
    PdfInfo,
    PeInfo,
    StringHit,
)

# --------------------------------------------------------------------------- #
# Alert pipeline — parity + correctness                                       #
# --------------------------------------------------------------------------- #


def test_alert_pipeline_basic_shapes():
    payload = {
        "rule": {"description": "Suspicious connection"},
        "data": {
            "srcip": "203.0.113.42",
            "url": "https://evil.example.com/payload.exe",
            "md5": "d41d8cd98f00b204e9800998ecf8427e",
            "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        },
        "full_log": "GET https://evil.example.com/payload.exe from 203.0.113.42",
    }
    b = extract_from_alert(payload)
    assert "203.0.113.42" in b.ipv4
    assert any(u.startswith("https://evil.example.com/") for u in b.urls)
    assert "d41d8cd98f00b204e9800998ecf8427e" in b.hashes
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in b.hashes
    assert "evil.example.com" in b.domains


def test_private_ipv4_dropped():
    """RFC1918 + loopback IPs must NOT appear in the bundle."""
    payload = {
        "ips": [
            "10.0.0.5",
            "192.168.1.100",
            "172.16.0.1",
            "172.31.255.254",
            "127.0.0.1",
            "0.0.0.0",
            "8.8.8.8",       # public — keep
            "203.0.113.7",   # public — keep
        ]
    }
    b = extract_from_alert(payload)
    private = {"10.0.0.5", "192.168.1.100", "172.16.0.1", "172.31.255.254", "127.0.0.1", "0.0.0.0"}
    assert not (private & set(b.ipv4))
    assert "8.8.8.8" in b.ipv4
    assert "203.0.113.7" in b.ipv4


def test_domain_noise_filter():
    """Internal Wazuh hostnames must NOT make it into the bundle."""
    payload = {
        "blob": "talking to wazuh.manager and wazuh.indexer about evil.example.com"
    }
    b = extract_from_alert(payload)
    assert "wazuh.manager" not in b.domains
    assert "wazuh.indexer" not in b.domains
    assert "evil.example.com" in b.domains


def test_domain_filename_filter():
    """Filenames matching `name.ext` shape must NOT be extracted as domains.

    The Wazuh-forwarded syslog blob in the testbed surfaced `simbox.log` in
    the Discord IOC list (2026-05-17). The domain regex `host.tld` matches
    any `name.ext`; filter on a rightmost-label denylist of common file
    extensions.
    """
    payload = {
        "blob": (
            "wrote /var/log/simbox.log and ran payload.exe via system.dll, "
            "config at server.conf, archive backup.tar.gz, screenshot.png; "
            "also reached evil.example.com and api.attacker.io"
        )
    }
    b = extract_from_alert(payload)
    # File-extension FPs must be filtered:
    for fp in ("simbox.log", "payload.exe", "system.dll", "server.conf",
               "backup.tar.gz", "screenshot.png"):
        assert fp not in b.domains, f"{fp} leaked into b.domains"
    # Real domains must still come through:
    assert "evil.example.com" in b.domains
    assert "api.attacker.io" in b.domains


def test_hashes_lowercased():
    """The CTI feed stores lowercase; extractor normalises at ingest."""
    payload = {
        "md5_upper": "D41D8CD98F00B204E9800998ECF8427E",
    }
    b = extract_from_alert(payload)
    assert "d41d8cd98f00b204e9800998ecf8427e" in b.hashes
    assert "D41D8CD98F00B204E9800998ECF8427E" not in b.hashes


def test_ipv4_cap():
    """An alert with 100 IPs is capped at the IPV4 limit."""
    ips = [f"203.0.113.{i}" for i in range(1, 101)]
    payload = {"ips": ips}
    b = extract_from_alert(payload)
    assert len(b.ipv4) <= _CAP_IPV4


def test_url_cap():
    urls = [f"https://example{i}.com/path" for i in range(40)]
    payload = {"urls": urls}
    b = extract_from_alert(payload)
    assert len(b.urls) <= _CAP_URL


def test_hash_cap():
    hashes = [f"{i:032x}" for i in range(40)]  # 40 distinct md5-shaped hex
    payload = {"hashes": hashes}
    b = extract_from_alert(payload)
    assert len(b.hashes) <= _CAP_HASH


def test_domain_cap():
    doms = [f"sub{i}.example.com" for i in range(100)]
    payload = {"domains": doms}
    b = extract_from_alert(payload)
    assert len(b.domains) <= _CAP_DOMAIN


def test_email_extracted_and_lowercased():
    payload = {"msg": "phish from Attacker@Example.COM landed in inbox"}
    b = extract_from_alert(payload)
    assert "attacker@example.com" in b.emails


def test_email_cap():
    emails = [f"user{i}@example.com" for i in range(40)]
    payload = {"emails": emails}
    b = extract_from_alert(payload)
    assert len(b.emails) <= _CAP_EMAIL


def test_ipv6_extracted():
    """Loose IPv6 form picked up; loopback skipped."""
    payload = {"v6": "2001:db8::1 talking to ::1"}
    b = extract_from_alert(payload)
    # 2001:db8::1 — public ipv6 doc-prefix, must be present.
    assert any("2001:db8" in v for v in b.ipv6)
    # ::1 — loopback, must be filtered.
    assert "::1" not in b.ipv6


def test_returns_iocbundle():
    """Public surface returns Pydantic ``IocBundle``, not a dict."""
    b = extract_from_alert({"x": "8.8.8.8"})
    assert isinstance(b, IocBundle)


# --------------------------------------------------------------------------- #
# Empty / pathological / never-raises contract                                #
# --------------------------------------------------------------------------- #


def test_empty_payload():
    assert extract_from_alert({}) == IocBundle()
    assert extract_from_alert([]) == IocBundle()
    assert extract_from_alert(None) == IocBundle()
    assert extract_from_alert("") == IocBundle()


def test_garbage_payload_never_raises():
    """Non-JSON-like types must not blow up the walker."""
    weird_inputs = [
        12345,
        3.14,
        True,
        b"\x00\x01\x02",
        object(),
        {"k": object()},
        [object(), {"x": [object()]}],
    ]
    for inp in weird_inputs:
        b = extract_from_alert(inp)
        assert isinstance(b, IocBundle)


def test_deeply_nested_payload():
    """Pathological-but-not-malicious nesting still terminates."""
    payload: dict = {"k": "leaf 8.8.8.8"}
    for _ in range(200):
        payload = {"k": payload}
    b = extract_from_alert(payload)
    # We just need it to return without raising; whether the leaf survives the
    # blob-budget walk depends on the depth, so don't over-assert.
    assert isinstance(b, IocBundle)


def test_blob_budget_short_circuits():
    """A 10 MB string in a single field doesn't drag the regex engine past
    the blob budget."""
    huge = "x" * (_MAX_BLOB_BYTES * 2)
    payload = {"blob": huge + " 8.8.8.8"}  # IOC past the budget — should be dropped
    b = extract_from_alert(payload)
    # The IOC is past the budget, so it shouldn't appear.
    assert "8.8.8.8" not in b.ipv4
    # And we shouldn't have blown up.
    assert isinstance(b, IocBundle)


# --------------------------------------------------------------------------- #
# Legacy dict adapter — keeps the alerts route response shape stable          #
# --------------------------------------------------------------------------- #


def test_legacy_dict_shape_unchanged():
    """``bundle_to_legacy_dict`` MUST emit exactly the four keys the old
    ``routes/alerts.py::_extract_iocs`` shipped. External consumers parse
    this shape — adding/dropping a key is an API-level change."""
    b = IocBundle(
        ipv4=["1.2.3.4"],
        ipv6=["2001:db8::1"],
        domains=["evil.com"],
        urls=["https://evil.com/x"],
        hashes=["d41d8cd98f00b204e9800998ecf8427e"],
        emails=["a@b.com"],
    )
    legacy = bundle_to_legacy_dict(b)
    assert set(legacy.keys()) == {"ipv4", "urls", "hashes", "domains"}
    assert legacy["ipv4"] == ["1.2.3.4"]
    assert legacy["urls"] == ["https://evil.com/x"]
    assert legacy["hashes"] == ["d41d8cd98f00b204e9800998ecf8427e"]
    assert legacy["domains"] == ["evil.com"]
    # ipv6 + emails MUST NOT leak into the legacy shape.
    assert "ipv6" not in legacy
    assert "emails" not in legacy


# --------------------------------------------------------------------------- #
# Analyse pipeline — pulls IOCs from analyser outputs                         #
# --------------------------------------------------------------------------- #


def test_analysis_pipeline_pulls_from_strings():
    strings = [
        StringHit(encoding="ascii", value="http://evil.example.com/payload.exe", offset=0),
        StringHit(encoding="ascii", value="user@example.com", offset=100),
        StringHit(encoding="ascii", value="8.8.4.4", offset=200),
        StringHit(encoding="ascii", value="boring string with no iocs", offset=300),
    ]
    b = extract_from_analysis(raw_strings=strings)
    assert any("evil.example.com" in u for u in b.urls)
    assert "user@example.com" in b.emails
    assert "8.8.4.4" in b.ipv4


def test_analysis_pipeline_pulls_from_pe():
    """PE imports that happen to contain a domain shape (rare but real for
    .dll names like ``api.evil.com``) come through."""
    pe = PeInfo(
        machine="amd64",
        is_dll=False,
        is_exe=True,
        is_driver=False,
        imports=["kernel32.dll", "api.attacker.example.com"],
        suspicious_imports=["VirtualAllocEx"],
    )
    b = extract_from_analysis(pe=pe)
    assert "api.attacker.example.com" in b.domains


def test_analysis_pipeline_pulls_from_office_external_rels():
    """Remote template injection — URL in OLE external_relationships must
    surface in the bundle."""
    ole = OleInfo(
        has_macros=False,
        macro_count=0,
        external_relationships=["http://templates.evil.example.com/payload.dotm"],
    )
    b = extract_from_analysis(ole=ole)
    assert any("templates.evil.example.com" in u for u in b.urls)


def test_analysis_pipeline_pulls_from_pdf_embedded_filenames():
    """Embedded PDF filenames flow into the domain regex. A filename like
    ``payload-evil.example.com.exe`` produces a domain match — useful, since
    the filename itself is exactly the kind of indicator analysts want
    flagged (subdomain-as-filename smuggling shape)."""
    pdf = PdfInfo(embedded_filenames=["payload-from-evil.example.com.exe"])
    b = extract_from_analysis(pdf=pdf)
    # Some domain-like fragment must surface — exact match is "the whole
    # filename viewed as a hostname", which is correct loose-regex behaviour.
    assert any("evil.example.com" in d for d in b.domains)


def test_analysis_pipeline_empty_inputs():
    """No analyser inputs → empty bundle, not a crash."""
    assert extract_from_analysis() == IocBundle()
    assert extract_from_analysis(raw_strings=[]) == IocBundle()
    assert extract_from_analysis(pe=None, ole=None, pdf=None) == IocBundle()


def test_analysis_pipeline_combines_sources():
    """Hash from PDF, URL from strings, both come through."""
    strings = [
        StringHit(
            encoding="ascii",
            value="seen 9.9.9.9 contacting https://malware.example.org/c2",
            offset=0,
        ),
    ]
    pdf = PdfInfo(embedded_filenames=["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"])  # md5-shaped
    b = extract_from_analysis(raw_strings=strings, pdf=pdf)
    assert "9.9.9.9" in b.ipv4
    assert any("malware.example.org" in u for u in b.urls)
    assert "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" in b.hashes


# --------------------------------------------------------------------------- #
# 2026-05-21 layer-1 hardening — network/broadcast IPv4 + noise domain        #
# --------------------------------------------------------------------------- #
#
# Surfaced by verdict-technical-deck.pdf false-positive: `147.0.0.0` was
# extracted from PDF text layer (page coordinate fragment) and `yz.fa` from
# a hyphenated word break. Both got LLM-weighted as IOCs. These tests pin
# the new filters so a future refactor doesn't silently reintroduce them.


def test_network_ipv4_dropped_at_extraction():
    """Network-shape IPv4 (last octet 0 or 255) must NOT survive extraction.

    These addresses are almost always text-fragment noise (page coords,
    version strings, CIDR-prefix references) rather than real host IOCs.
    Real malware hosts effectively never end in .0 or .255.
    """
    from verdict_api.enrichment.ioc_extract import _is_network_or_broadcast_ipv4

    # Drops:
    assert _is_network_or_broadcast_ipv4("147.0.0.0") is True   # netblock prefix
    assert _is_network_or_broadcast_ipv4("10.20.0.0") is True   # network addr
    assert _is_network_or_broadcast_ipv4("192.168.1.255") is True  # broadcast
    assert _is_network_or_broadcast_ipv4("1.0.0.0") is True     # version string
    assert _is_network_or_broadcast_ipv4("256.1.1.1") is True   # out of range

    # Keeps:
    assert _is_network_or_broadcast_ipv4("147.0.0.42") is False
    assert _is_network_or_broadcast_ipv4("8.8.8.8") is False
    assert _is_network_or_broadcast_ipv4("203.0.113.7") is False


def test_network_ipv4_dropped_in_full_pipeline():
    """End-to-end: network-shape IPv4 fragments don't make it into the bundle."""
    payload = {
        "text": (
            "Version 1.0.0.0 spec mentions 147.0.0.0/8 as Akamai, "
            "host 147.0.0.42 is a real Akamai server. "
            "Subnet 10.20.0.0/16 broadcasts to 10.20.0.255."
        )
    }
    b = extract_from_alert(payload)
    assert "147.0.0.42" in b.ipv4
    assert "147.0.0.0" not in b.ipv4
    assert "1.0.0.0" not in b.ipv4
    assert "10.20.0.255" not in b.ipv4
    # 10.20.0.0 is also a network shape AND RFC1918 — doubly dropped.
    assert "10.20.0.0" not in b.ipv4


def test_noise_domain_dropped_single_char_obscure_tld():
    """Two-label domain, ≤2-char first label, non-abuse TLD → drop."""
    from verdict_api.enrichment.ioc_extract import _is_likely_noise_domain

    # Drops (text-fragment shape):
    assert _is_likely_noise_domain("yz.fa") is True
    assert _is_likely_noise_domain("q.no") is True
    assert _is_likely_noise_domain("ab.li") is True

    # Keeps (abuse TLD, even with short first label):
    assert _is_likely_noise_domain("q.tk") is False
    assert _is_likely_noise_domain("x.xyz") is False
    assert _is_likely_noise_domain("ab.com") is False
    # Keeps (multi-label — almost always real subdomain path):
    assert _is_likely_noise_domain("mail.google.com") is False
    assert _is_likely_noise_domain("a.b.fa") is False
    # Keeps (longer first label):
    assert _is_likely_noise_domain("evil-c2.io") is False


def test_noise_domain_dropped_in_full_pipeline():
    """End-to-end: PDF-text-noise domains don't make it into the bundle."""
    payload = {
        "text": (
            "Word break artefacts: yz.fa and q.no appear in chart axis "
            "labels. Real domain example.com and evil-c2.io are kept."
        )
    }
    b = extract_from_alert(payload)
    assert "example.com" in b.domains
    assert "evil-c2.io" in b.domains
    assert "yz.fa" not in b.domains
    assert "q.no" not in b.domains


# --------------------------------------------------------------------------- #
# 2026-05-21 layer-2 hardening — IOC context classifier                       #
# --------------------------------------------------------------------------- #
#
# The verdict-technical-deck.pdf case proved that purely-syntactic IOC
# extraction is not enough. The uploader's own contact email gets
# extracted just as readily as a C2 domain. The classifier is the
# pure-logic-from-the-perspective-of-a-security-analyst workaround:
# scan a ±64-char window for contact-vs-malware vocabulary.


def test_classify_contact_context():
    """Email and domain near 'Contact:' / 'follow us' → context='contact'."""
    from verdict_api.enrichment.ioc_extract import classify_ioc_contexts

    bundle = IocBundle(
        domains=["example.org", "example.com"],
        emails=["analyst@example.org", "team@example.com"],
    )
    strings = [
        StringHit(
            length=30,
            encoding="ascii",
            value="Contact: analyst@example.org",
            offset=0,
        ),
        StringHit(
            length=40,
            encoding="ascii",
            value="Visit example.org for product info",
            offset=0,
        ),
        StringHit(
            length=30,
            encoding="ascii",
            value="Reach us at team@example.com",
            offset=0,
        ),
        StringHit(
            length=40,
            encoding="ascii",
            value="Find us at example.com on social media",
            offset=0,
        ),
    ]
    classifications = classify_ioc_contexts(bundle, strings)
    assert classifications["analyst@example.org"] == "contact"
    assert classifications["team@example.com"] == "contact"
    assert classifications["example.org"] == "contact"
    assert classifications["example.com"] == "contact"


def test_classify_malware_context():
    """IP near 'C2 callback' / 'beacon' / 'exfil' → context='malware'."""
    from verdict_api.enrichment.ioc_extract import classify_ioc_contexts

    bundle = IocBundle(
        ipv4=["198.51.100.5", "198.51.100.6"],
        domains=["evil.example.org"],
    )
    strings = [
        StringHit(
            length=40,
            encoding="ascii",
            value="C2 callback to 198.51.100.5 beacon 30s",
            offset=0,
        ),
        StringHit(
            length=40,
            encoding="ascii",
            value="Exfiltrating data to 198.51.100.6:443",
            offset=0,
        ),
        StringHit(
            length=40,
            encoding="ascii",
            value="dropper downloads payload from evil.example.org",
            offset=0,
        ),
    ]
    classifications = classify_ioc_contexts(bundle, strings)
    assert classifications["198.51.100.5"] == "malware"
    assert classifications["198.51.100.6"] == "malware"
    assert classifications["evil.example.org"] == "malware"


def test_classify_malware_wins_over_contact():
    """If both signals appear in the SAME window, malware takes precedence.

    A "contact us for our C2 beacon" mix is rare in real samples; if it
    appears, the malware signal is the safer call (analyst would
    investigate, not dismiss).
    """
    from verdict_api.enrichment.ioc_extract import classify_ioc_contexts

    bundle = IocBundle(domains=["dual.example.com"])
    strings = [
        StringHit(
            length=60,
            encoding="ascii",
            # Window of ±64 chars around dual.example.com captures both.
            value="Contact us at dual.example.com C2 beacon callback every 60s",
            offset=0,
        ),
    ]
    classifications = classify_ioc_contexts(bundle, strings)
    assert classifications["dual.example.com"] == "malware"


def test_classify_neutral_when_no_signal():
    """IOC with neutral surrounding text → 'neutral' (LLM decides)."""
    from verdict_api.enrichment.ioc_extract import classify_ioc_contexts

    bundle = IocBundle(ipv4=["8.8.8.8"], domains=["example.com"])
    strings = [
        StringHit(
            length=30,
            encoding="ascii",
            value="DNS resolver 8.8.8.8 default",
            offset=0,
        ),
        StringHit(
            length=30,
            encoding="ascii",
            value="See also: example.com docs",
            offset=0,
        ),
    ]
    classifications = classify_ioc_contexts(bundle, strings)
    # No contact/malware tokens within ±64 chars → neutral.
    assert classifications["8.8.8.8"] == "neutral"
    assert classifications["example.com"] == "neutral"


def test_classify_empty_inputs_return_empty_dict():
    """Robustness: garbage / empty input must not raise."""
    from verdict_api.enrichment.ioc_extract import classify_ioc_contexts

    assert classify_ioc_contexts(IocBundle(), []) == {}
    assert classify_ioc_contexts(IocBundle(), None) == {}
    # IOCs but no strings → all stay neutral (can't classify).
    out = classify_ioc_contexts(IocBundle(ipv4=["1.2.3.4"]), [])
    assert out == {}


# --------------------------------------------------------------------------- #
# 2026-06-03 — IANA TLD validation (the "what IS a domain IOC" fix)            #
# --------------------------------------------------------------------------- #
#
# Surfaced live: a clean .pptx upload listed 32 "domain" IOCs that were all
# ZIP-internal Office Open XML part names — `presentation.xml.rels`,
# `slide1.xmlpk` (the `pk` is the PK\x03\x04 ZIP local-file-header signature
# glued onto the member name by the strings extractor), `printersettings1.bin`,
# `7if.qj`. The domain regex accepted ANY `[a-z]{2,}` rightmost label as a
# TLD. The fix validates the rightmost label against the real IANA TLD
# registry (enrichment/_tlds.py). These tests pin that behaviour so a refactor
# can't silently reintroduce the over-match.

# The verbatim 32-row "IOCs (domain)" list from the live screenshot, plus the
# remaining slide* parts the table scrolled past. Every one is a ZIP/Office
# artifact, none is a real domain.
_PPTX_ZIP_PART_NOISE = [
    "7if.qj", "app.xmlpk", "core.xmlpk", "her.fbk",
    "presentation.xml.rels", "presentation.xml.relspk", "presentation.xmlpk",
    "presprops.xmlpk", "printersettings1.bin", "printersettings1.binpk",
    "slide1.xml.rels", "slide1.xml.relspk", "slide1.xmlpk",
    "slide10.xml.rels", "slide10.xml.relspk", "slide10.xmlpk",
    "slide11.xml.rels", "slide11.xml.relspk", "slide11.xmlpk",
    "tablestyles.xmlpk", "theme1.xmlpk", "viewprops.xmlpk",
]


def test_pptx_zip_part_names_not_domains():
    """The live regression: ZIP/Office part names must NOT be domain IOCs.

    None of `presentation.xml.rels`, `slide1.xmlpk`, `printersettings1.bin`,
    `7if.qj` has a real IANA TLD as its rightmost label, so all are dropped.
    """
    blob = " ".join(_PPTX_ZIP_PART_NOISE)
    b = extract_from_alert({"strings": _PPTX_ZIP_PART_NOISE})
    assert b.domains == [], f"ZIP-part noise leaked as domains: {b.domains}"
    # And via the analyse pipeline (the path the screenshot came from):
    hits = [StringHit(encoding="ascii", value=v, offset=i)
            for i, v in enumerate(_PPTX_ZIP_PART_NOISE)]
    b2 = extract_from_analysis(raw_strings=hits)
    assert b2.domains == [], f"ZIP-part noise leaked via analysis: {b2.domains}"
    assert blob  # sanity: the blob was non-empty, so we truly filtered


def test_invalid_tld_dropped():
    """A `host.tld` shape with a non-IANA rightmost label is not a domain."""
    payload = {"text": "foo.invalidtld bar.notatld baz.zzqq host.localdomain"}
    b = extract_from_alert(payload)
    assert b.domains == []


def test_real_tlds_still_pass():
    """Legit domains across classic, ccTLD, new-gTLD, and punycode survive."""
    payload = {
        "text": (
            "evil-c2.com mail.google.com update.attacker.xyz host.io "
            "phish.app dev.example.ai a.co bad.ru "
            # punycode IDN TLD (Russian .рф):
            "пример.xn--p1ai"
        )
    }
    b = extract_from_alert(payload)
    for d in ("evil-c2.com", "mail.google.com", "update.attacker.xyz",
              "host.io", "phish.app", "dev.example.ai", "a.co", "bad.ru"):
        assert d in b.domains, f"real domain {d} was dropped"


def test_real_domain_glued_to_zip_signature_recovered():
    """A real domain immediately followed by the `PK` ZIP signature.

    `evil.comPK` (domain + PK\\x03\\x04 header bytes rendered as text) — the
    rightmost label becomes `compk`, not a TLD, so the whole token is dropped.
    This is the correct conservative call: we'd rather drop a PK-glued token
    than emit the wrong domain. A genuinely separate `evil.com` token elsewhere
    in the blob still extracts cleanly.
    """
    payload = {"text": "junkPK evil.comPK and separately evil.com here"}
    b = extract_from_alert(payload)
    assert "evil.com" in b.domains
    assert "evil.compk" not in b.domains


def test_shared_library_so_not_domains():
    """ELF shared objects / loaders must NOT be extracted as ccTLD domains.

    `.so` (Somalia), `.ko`, `.dylib` collide with the domain regex via real
    ccTLDs. `libc.so` etc. are libraries, not network infrastructure. See
    enrichment._os_artifacts for the shape+allowlist discriminator.
    """
    blob = (
        "loaded libc.so.6 and libssl.so.1.1 via ld-linux-x86-64.so.2; "
        "also libpthread.so.0, libm.so, libcrypto.so, /usr/lib/libfoo.dylib, "
        "and the kernel module nf_tables.ko"
    )
    b = extract_from_alert({"blob": blob})
    for lib in (
        "libc.so",
        "libc.so.6",
        "libssl.so",
        "libssl.so.1.1",
        "ld-linux-x86-64.so",
        "ld-linux-x86-64.so.2",
        "libpthread.so",
        "libpthread.so.0",
        "libm.so",
        "libcrypto.so",
        "libfoo.dylib",
        "nf_tables.ko",
    ):
        assert lib not in b.domains, f"{lib} leaked into domains"


def test_shared_library_so_via_analysis_pipeline():
    """Same discriminator must hold on the analyse path (strings extractor)."""
    hits = [
        StringHit(encoding="ascii", value=v, offset=i)
        for i, v in enumerate(
            ["libc.so.6", "libssl.so", "ld-musl-x86_64.so.1", "libobjc.dylib"]
        )
    ]
    b = extract_from_analysis(raw_strings=hits)
    for lib in ("libc.so", "libssl.so", "ld-musl-x86_64.so", "libobjc.dylib"):
        assert lib not in b.domains, f"{lib} leaked via analysis"


def test_real_ccTLD_domains_survive_os_artifact_filter():
    """The OS-artifact filter must NOT eat legitimate `.so`/`.pl`/`.rs` domains.

    A bare `name.so` with no `lib` prefix and no version suffix is genuinely
    ambiguous with a Somali domain — we keep it as a domain (false-positive we
    accept over killing real ccTLD IOCs). `.pl`/`.rs`/`.ml` real domains pass.
    """
    payload = {
        "text": (
            "c2 at evil.example.com, mirror at shop.example.pl, "
            "repo at git.example.rs, news at portal.example.ml, "
            "and a bare host google.so"
        )
    }
    b = extract_from_alert(payload)
    for d in (
        "evil.example.com",
        "shop.example.pl",
        "git.example.rs",
        "portal.example.ml",
        "google.so",
    ):
        assert d in b.domains, f"real domain {d} was wrongly dropped"


def test_os_artifact_descriptor_lookup():
    """The descriptor surface resolves exact names and versioned `.so` bases."""
    from verdict_api.enrichment._os_artifacts import os_artifact_description

    assert os_artifact_description("libc.so") is not None
    assert os_artifact_description("libc.so.6") is not None  # versioned base
    assert os_artifact_description("LIBC.SO") is not None  # case-insensitive
    assert os_artifact_description("kernel32.dll") is not None
    assert os_artifact_description("svchost.exe") is not None
    assert os_artifact_description("evil.example.com") is None
    assert os_artifact_description("") is None


def test_tld_snapshot_loaded():
    """The bundled IANA snapshot is present and sane (guards a bad regen)."""
    from verdict_api.enrichment._tlds import IANA_TLDS

    assert len(IANA_TLDS) > 1000  # ~1437 as of the 2026-06 snapshot
    assert "com" in IANA_TLDS and "io" in IANA_TLDS and "xyz" in IANA_TLDS
    # Noise labels from the live bug must be absent:
    for bad in ("qj", "fbk", "xmlpk", "rels", "relspk", "binpk", "bin"):
        assert bad not in IANA_TLDS
