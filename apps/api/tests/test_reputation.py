"""Tests for third-party IOC reputation enrichment (``enrichment/reputation.py``).

This is enrichment/'s SECOND outbound-HTTP primitive (after ``osv``) and the
first that egresses sample-derived IOC values. The tests pin the invariants that
matter most for that egress:

1. **Host allowlist** — ``_allowed`` accepts only https + the exact feed host,
   rejecting http://, userinfo-spoof, suffix-trick, and wrong-host URLs.
2. **Flag + key gating** — ``enrich_reputation`` returns ``[]`` (no egress at
   all) when the feature flag is off OR no key is configured.
3. **Bounded fan-out** — at most ``_MAX_IOCS`` candidates, ``_MAX_PER_TYPE`` per
   type, in the documented priority order.
4. **Fail-open** — a network/timeout/oversized/bad-JSON error on any single
   lookup degrades that lookup to ``None`` and never raises.
5. **Per-source parsing** — AbuseIPDB clean-vs-malicious threshold, OTX
   pulses-only emit, ThreatFox + URLhaus match-only emit.

We mock ``httpx.AsyncClient`` (no respx in deps), mirroring test_osv.
"""

from __future__ import annotations

from typing import Any

import pytest

from verdict_api.enrichment import outbound, reputation
from verdict_api.enrichment.ioc_extract import _bundle_from_blob
from verdict_api.schemas.analysis import IocBundle


@pytest.fixture(autouse=True)
def _keys_and_flag(monkeypatch):
    """Default: flag ON + all three keys set, so individual tests opt OUT."""
    monkeypatch.setattr(reputation.settings, "analyze_reputation_enabled", True)
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", "k-abuse")
    monkeypatch.setattr(reputation.settings, "otx_api_key", "k-otx")
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", "k-ch")


# --------------------------------------------------------------------------- #
# _allowed — host allowlist                                                    #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "url,host",
    [
        ("https://api.abuseipdb.com/api/v2/check", "api.abuseipdb.com"),
        ("https://otx.alienvault.com/api/v1/indicators/IPv4/1.2.3.4/general", "otx.alienvault.com"),
        ("https://threatfox-api.abuse.ch/api/v1/", "threatfox-api.abuse.ch"),
    ],
)
def test_allowed_accepts_canonical(url, host):
    assert reputation._allowed(url, host) is True


@pytest.mark.parametrize(
    "url,host",
    [
        ("http://api.abuseipdb.com/x", "api.abuseipdb.com"),          # non-https
        ("https://api.abuseipdb.com.evil.test/x", "api.abuseipdb.com"),  # suffix trick
        ("https://api.abuseipdb.com@evil.test/x", "api.abuseipdb.com"),  # userinfo trick
        ("https://evil.test/api.abuseipdb.com", "api.abuseipdb.com"),    # host is evil
        ("file:///etc/passwd", "api.abuseipdb.com"),
        ("", "api.abuseipdb.com"),
    ],
)
def test_allowed_rejects_everything_else(url, host):
    assert reputation._allowed(url, host) is False


# --------------------------------------------------------------------------- #
# _select_candidates — priority + caps                                         #
# --------------------------------------------------------------------------- #
def test_select_candidates_priority_order():
    bundle = IocBundle(
        ipv4=["1.1.1.1"], domains=["evil.example.com"], urls=["https://x.example.com/a"],
        hashes=["a" * 64], emails=["a@b.test"],
    )
    out = reputation._select_candidates(bundle)
    # hashes first, then ipv4, ipv6, domains, urls. Emails never enriched.
    assert (out[0].ioc_type, out[0].value) == ("hash", "a" * 64)
    assert any((c.ioc_type, c.value) == ("ipv4", "1.1.1.1") for c in out)
    assert not any(c.ioc_type == "email" for c in out)


def test_select_candidates_caps_total_and_per_type():
    bundle = IocBundle(
        ipv4=[f"8.8.4.{i}" for i in range(20)],
        domains=[f"d{i}.example.com" for i in range(20)],
    )
    out = reputation._select_candidates(bundle)
    assert len(out) <= reputation._MAX_IOCS
    assert sum(1 for c in out if c.ioc_type == "ipv4") <= reputation._MAX_PER_TYPE


def test_candidate_values_returns_queried_values_when_active():
    # _keys_and_flag (autouse) has the flag ON + all keys set.
    bundle = IocBundle(
        ipv4=["1.1.1.1"], domains=["evil.example.com"], hashes=["a" * 64], emails=["a@b.test"],
    )
    vals = reputation.reputation_candidate_values(bundle)
    # Mirrors _select_candidates: the queried VALUES (no types), emails excluded.
    assert "1.1.1.1" in vals and "evil.example.com" in vals and "a" * 64 in vals
    assert "a@b.test" not in vals
    assert vals == [c.value for c in reputation._select_candidates(bundle)]


def test_candidate_values_empty_when_flag_off(monkeypatch):
    monkeypatch.setattr(reputation.settings, "analyze_reputation_enabled", False)
    assert reputation.reputation_candidate_values(IocBundle(ipv4=["1.1.1.1"])) == []


def test_candidate_values_empty_when_no_key(monkeypatch):
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)
    assert reputation.reputation_candidate_values(IocBundle(ipv4=["1.1.1.1"])) == []


def test_candidate_values_empty_for_none_bundle():
    assert reputation.reputation_candidate_values(None) == []


def test_reputation_checked_field_is_self_capping():
    """The schema field caps list length + element length defensively."""
    from verdict_api.schemas.analysis import AnalysisResult

    r = AnalysisResult(
        sha256="a" * 64,
        size_bytes=1,
        received_at="2026-06-19T00:00:00Z",
        file_type={"detected": "text", "magic_hex": "00", "confidence": "certain"},
        latency_ms=1,
        reputation_checked=[f"v{i}" for i in range(200)] + ["x" * 9000],
    )
    assert len(r.reputation_checked) == 64
    assert all(len(s) <= 512 for s in r.reputation_checked)


# --------------------------------------------------------------------------- #
# Mock httpx.AsyncClient (get + post)                                          #
# --------------------------------------------------------------------------- #
class _Resp:
    def __init__(self, status_code: int = 200, body: Any = None, content: bytes | None = None):
        self.status_code = status_code
        self._body = body if body is not None else {}
        self.content = content if content is not None else b"{}"

    def json(self) -> Any:
        return self._body


class _MockClient:
    """Drop-in for httpx.AsyncClient. ``handler(method, url, kwargs) -> _Resp``."""

    def __init__(self, handler):
        self._handler = handler
        self.calls: list[tuple[str, str]] = []

    def __call__(self, *a: Any, **k: Any) -> _MockClient:
        return self

    async def __aenter__(self) -> _MockClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def get(self, url: str, **kw: Any) -> _Resp:
        self.calls.append(("GET", url))
        return self._handler("GET", url, kw)

    async def post(self, url: str, **kw: Any) -> _Resp:
        self.calls.append(("POST", url))
        return self._handler("POST", url, kw)


def _install(monkeypatch, handler) -> _MockClient:
    mock = _MockClient(handler)
    monkeypatch.setattr(reputation.httpx, "AsyncClient", mock)
    return mock


# --------------------------------------------------------------------------- #
# Flag + key gating — no egress at all                                         #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_flag_off_returns_empty_without_egress(monkeypatch):
    monkeypatch.setattr(reputation.settings, "analyze_reputation_enabled", False)

    def _boom(*a, **k):
        raise AssertionError("must not egress when flag off")

    _install(monkeypatch, _boom)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["1.1.1.1"]))
    assert out == []


@pytest.mark.asyncio
async def test_no_key_returns_empty_without_egress(monkeypatch):
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _boom(*a, **k):
        raise AssertionError("must not egress when no key configured")

    _install(monkeypatch, _boom)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["1.1.1.1"]))
    assert out == []


@pytest.mark.asyncio
async def test_none_bundle_and_empty_bundle(monkeypatch):
    _install(monkeypatch, lambda *a, **k: _Resp())
    assert await reputation.enrich_reputation(None) == []
    assert await reputation.enrich_reputation(IocBundle()) == []


# --------------------------------------------------------------------------- #
# AbuseIPDB parsing                                                            #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_abuseipdb_malicious_and_clean(monkeypatch):
    # Only AbuseIPDB key set so the IP routes to a single source.
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _h(method, url, kw):
        return _Resp(body={"data": {
            "abuseConfidenceScore": 90, "totalReports": 12,
            "usageType": "Data Center", "countryCode": "RU",
        }})

    _install(monkeypatch, _h)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["1.2.3.4"]))
    assert len(out) == 1
    r = out[0]
    assert r.source == "abuseipdb" and r.malicious is True and r.score == 90
    assert r.source_trust == "community"
    assert "RU" in r.categories

    def _clean(method, url, kw):
        return _Resp(body={"data": {"abuseConfidenceScore": 0, "totalReports": 0}})

    _install(monkeypatch, _clean)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["8.8.8.8"]))
    assert len(out) == 1 and out[0].malicious is False and out[0].found is True


# --------------------------------------------------------------------------- #
# OTX — pulses-only emit                                                       #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_otx_emits_only_with_pulses(monkeypatch):
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _hit(method, url, kw):
        return _Resp(body={"pulse_info": {"count": 3, "pulses": [
            {"name": "Emotet campaign", "malware_families": [{"display_name": "Emotet"}]},
        ]}})

    _install(monkeypatch, _hit)
    out = await reputation.enrich_reputation(IocBundle(hashes=["c" * 64]))
    assert len(out) == 1 and out[0].source == "otx" and "Emotet" in out[0].malware

    def _no_pulse(method, url, kw):
        return _Resp(body={"pulse_info": {"count": 0, "pulses": []}})

    _install(monkeypatch, _no_pulse)
    out = await reputation.enrich_reputation(IocBundle(domains=["clean.example.com"]))
    assert out == []


@pytest.mark.asyncio
async def test_otx_pulses_without_family_is_advisory(monkeypatch):
    """OTX pulses with NO named malware family must NOT read as malicious.

    This is the SteamSetup.exe false-positive root cause: a legit signed
    installer's hash had community pulses (no malware family) and the old
    ``min(100, count*10)`` heuristic flagged it ``malicious=True`` score 30+.
    A bare pulse count is community noise — record present, no verdict.
    """
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _pulses_no_family(method, url, kw):
        # 3 community pulses, every one lacking a malware_families entry.
        return _Resp(body={"pulse_info": {"count": 3, "pulses": [
            {"name": "Suspicious installer sighting"},
            {"name": "Community watchlist", "malware_families": []},
            {"name": "Generic report", "malware_families": [{"foo": "bar"}]},
        ]}})

    _install(monkeypatch, _pulses_no_family)
    out = await reputation.enrich_reputation(IocBundle(hashes=["a" * 64]))
    assert len(out) == 1
    r = out[0]
    assert r.source == "otx" and r.found is True
    # The load-bearing assertions: no definitive verdict, no fabricated score.
    assert r.malicious is None
    assert r.score is None
    assert r.malware == []
    assert r.source_trust == "community"
    # Label advertises the advisory/no-family nature.
    assert r.label is not None and "no named family" in r.label


@pytest.mark.asyncio
async def test_otx_named_family_is_malicious(monkeypatch):
    """A pulse with a named malware family IS a real signal ⇒ malicious=True."""
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _named(method, url, kw):
        return _Resp(body={"pulse_info": {"count": 4, "pulses": [
            {"name": "TrickBot infra", "malware_families": [{"display_name": "TrickBot"}]},
        ]}})

    _install(monkeypatch, _named)
    out = await reputation.enrich_reputation(IocBundle(hashes=["b" * 64]))
    assert len(out) == 1
    r = out[0]
    assert r.source == "otx" and r.malicious is True
    assert "TrickBot" in r.malware
    assert r.score == 40  # count(4) * 10
    assert r.source_trust == "community"


# --------------------------------------------------------------------------- #
# ThreatFox + URLhaus — match-only emit                                        #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_threatfox_match(monkeypatch):
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)

    def _h(method, url, kw):
        if "threatfox" in url:
            return _Resp(body={"query_status": "ok", "data": [
                {"malware_printable": "Cobalt Strike", "threat_type": "botnet_cc",
                 "confidence_level": 75, "tags": ["cs", "c2"]},
            ]})
        return _Resp(body={"query_status": "no_results"})  # urlhaus miss

    _install(monkeypatch, _h)
    out = await reputation.enrich_reputation(IocBundle(domains=["c2.example.com"]))
    tf = [r for r in out if r.source == "threatfox"]
    assert len(tf) == 1 and tf[0].malicious is True
    assert "Cobalt Strike" in tf[0].malware and tf[0].score == 75
    # ThreatFox is a curated abuse feed but still third-party OSINT, not
    # first-party curated CTI — so it stays source_trust="community".
    assert tf[0].source_trust == "community"


@pytest.mark.asyncio
async def test_urlhaus_match(monkeypatch):
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)

    def _h(method, url, kw):
        if "urlhaus" in url:
            return _Resp(body={
                "query_status": "ok", "threat": "malware_download",
                "url_status": "online", "tags": ["elf", "mirai"],
                "urlhaus_reference": "https://urlhaus.abuse.ch/url/123/",
            })
        return _Resp(body={"query_status": "no_results"})  # threatfox miss

    _install(monkeypatch, _h)
    out = await reputation.enrich_reputation(IocBundle(urls=["http://bad.example.com/x"]))
    uh = [r for r in out if r.source == "urlhaus"]
    assert len(uh) == 1 and uh[0].malicious is True
    assert uh[0].source_trust == "community"
    assert any("malware_download" in c for c in uh[0].categories)
    assert uh[0].references == ["https://urlhaus.abuse.ch/url/123/"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bundle",
    [
        IocBundle(domains=["shared.example.com"]),
        IocBundle(ipv4=["203.0.113.9"]),
    ],
)
async def test_a_listed_domain_or_address_is_not_called_malicious(monkeypatch, bundle):
    """Anyone can get a popular domain listed, so a listing is shown, not counted."""
    monkeypatch.setattr(reputation.settings, "abuseipdb_api_key", None)
    # Documentation addresses are never sent, so let this one through.
    monkeypatch.setattr(outbound, "_public_ipv4", lambda _: True)

    def _h(method, url, kw):
        if "otx" in url:
            return _Resp(body={"pulse_info": {"count": 2, "pulses": [
                {"name": "x", "malware_families": [{"display_name": "Emotet"}]},
            ]}})
        if "urlhaus" in url:
            return _Resp(body={"query_status": "ok", "urls": [{"url_status": "online"}]})
        return _Resp(body={"query_status": "no_results"})

    _install(monkeypatch, _h)
    out = await reputation.enrich_reputation(bundle)
    listed = [r for r in out if r.source in ("otx", "urlhaus")]
    assert {r.source for r in listed} == {"otx", "urlhaus"}
    assert all(r.malicious is None and r.score is None and not r.malware for r in listed)
    assert all(r.found and r.label for r in listed)


# --------------------------------------------------------------------------- #
# Fail-open                                                                    #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_network_error_fails_open(monkeypatch):
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _raise(method, url, kw):
        raise RuntimeError("connection reset")

    _install(monkeypatch, _raise)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["1.2.3.4"]))
    assert out == []


@pytest.mark.asyncio
async def test_oversized_body_dropped(monkeypatch):
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    big = b"x" * (reputation._MAX_RESPONSE_BYTES + 1)

    def _h(method, url, kw):
        return _Resp(body={"data": {"abuseConfidenceScore": 99}}, content=big)

    _install(monkeypatch, _h)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["1.2.3.4"]))
    assert out == []


@pytest.mark.asyncio
async def test_non_200_dropped(monkeypatch):
    monkeypatch.setattr(reputation.settings, "otx_api_key", None)
    monkeypatch.setattr(reputation.settings, "abuse_ch_api_key", None)

    def _h(method, url, kw):
        return _Resp(status_code=429, body={"data": {"abuseConfidenceScore": 99}})

    _install(monkeypatch, _h)
    out = await reputation.enrich_reputation(IocBundle(ipv4=["1.2.3.4"]))
    assert out == []


@pytest.mark.parametrize(
    "text",
    [
        "git clone https://deploy:Winter.Secret.Pw@git.example.com/r.git",
        "open https://x.example.com/r#token=Winter.Secret.Pw",
        "open https://x.example.com/r?next=Winter.Secret.Pw",
        "psql postgres://app:Winter.Secret.Pw@db.example.com/main",
    ],
)
def test_a_secret_shaped_like_a_domain_is_not_looked_up(text):
    bundle = _bundle_from_blob(text)
    sent = [c.sent for c in reputation._select_candidates(bundle)]
    assert not any("winter.secret.pw" in s.lower() for s in sent)


def test_a_domain_also_written_in_the_open_is_still_looked_up():
    bundle = _bundle_from_blob(
        "see files.example.com and https://a.example.com/r?next=files.example.com"
    )
    assert "files.example.com" in [c.sent for c in reputation._select_candidates(bundle)]
