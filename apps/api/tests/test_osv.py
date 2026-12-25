"""Tests for the OSV CVE-grounding enrichment (``enrichment/osv.py``).

This module is enrichment/'s FIRST outbound HTTP primitive, so the tests pin
both the parsing behaviour AND the two security/correctness invariants that
matter most:

1. **SSRF guard** — ``_allowed_osv_url`` accepts only https + ``api.osv.dev``
   and rejects file://, http://, userinfo-spoof, suffix-trick, and metadata IPs.
2. **"not found ≠ fake"** — a 404 from OSV yields ``found=False`` (unverified),
   never an exception and never a "fabricated" signal. The whole entrypoint is
   fail-open: network/timeout/oversized/bad-JSON all degrade to ``found=False``
   and never raise.

We mock ``httpx.AsyncClient`` (no respx in deps), mirroring test_clerk_auth.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from verdict_api.enrichment import osv
from verdict_api.schemas.analysis import LlmVerdict


@pytest.fixture(autouse=True)
def _no_nvd_backfill(monkeypatch):
    """Isolate these OSV tests from the NVD second pass AND the cross-scan cache.

    ``enrich_cves`` now (1) runs ``backfill_from_nvd`` over OSV-unverified ids,
    which builds a *real* httpx client against NVD, and (2) reads/writes the
    in-memory ``enrichment.cve_cache``. These tests only monkeypatch the OSV client, so
    stub both extra layers to no-ops: the NVD pass has its own suite in
    ``test_nvd.py`` and the cache its own in ``test_cve_cache.py``. Stubbing the
    cache to "always miss / never write" also keeps the OSV tests hermetic
    regardless of whether the test env has a DATABASE_URL pointing at a real DB.
    """

    async def _identity(findings):
        return findings

    async def _always_miss(cve_ids):
        return {}

    async def _noop_put(findings):
        return None

    monkeypatch.setattr(osv, "backfill_from_nvd", _identity)
    monkeypatch.setattr(osv, "get_cached_cves", _always_miss)
    monkeypatch.setattr(osv, "put_cached_cves", _noop_put)


# --------------------------------------------------------------------------- #
# extract_cve_ids                                                             #
# --------------------------------------------------------------------------- #
def test_extract_basic_and_uppercases():
    ids = osv.extract_cve_ids("exploits cve-2026-43284 and CVE-2021-44228")
    assert ids == ["CVE-2026-43284", "CVE-2021-44228"]


def test_extract_dedups_preserving_order():
    ids = osv.extract_cve_ids("CVE-2026-1 nope", "CVE-2026-0001 CVE-2026-0001")
    # 4-digit minimum sequence: "CVE-2026-1" does NOT match.
    assert ids == ["CVE-2026-0001"]


def test_extract_ignores_none_and_empty():
    assert osv.extract_cve_ids(None, "", "no cve here") == []


def test_extract_caps_at_max():
    blob = " ".join(f"CVE-2026-{1000 + i}" for i in range(50))
    ids = osv.extract_cve_ids(blob)
    assert len(ids) == osv._MAX_CVES


def test_extract_requires_four_digit_sequence():
    # 3-digit sequence is below CVE spec minimum; 7 is the upper bound we allow.
    assert osv.extract_cve_ids("CVE-2026-123") == []
    assert osv.extract_cve_ids("CVE-2026-1234567") == ["CVE-2026-1234567"]


# --------------------------------------------------------------------------- #
# _allowed_osv_url — SSRF guard                                               #
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    "url",
    [
        "https://api.osv.dev/v1/vulns/CVE-2026-43284",
        "https://api.osv.dev/v1/vulns/GHSA-xxxx",
    ],
)
def test_allowed_osv_url_accepts_canonical(url):
    assert osv._allowed_osv_url(url) is True


@pytest.mark.parametrize(
    "url",
    [
        "http://api.osv.dev/v1/vulns/x",            # non-https
        "file:///etc/passwd",
        "https://api.osv.dev.evil.test/x",          # suffix-trick host
        "https://api.osv.dev@evil.test/x",          # userinfo trick
        "https://evil.test/api.osv.dev",            # host is evil.test
        "https://169.254.169.254/latest/meta-data/",  # cloud metadata
        "https://localhost/x",
        "ftp://api.osv.dev/x",
        "",
    ],
)
def test_allowed_osv_url_rejects_everything_else(url):
    assert osv._allowed_osv_url(url) is False


# --------------------------------------------------------------------------- #
# Mock httpx.AsyncClient                                                       #
# --------------------------------------------------------------------------- #
class _Resp:
    def __init__(self, status_code: int, body: Any = None, content: bytes | None = None):
        self.status_code = status_code
        self._body = body
        self.content = content if content is not None else b"{}"

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=None, response=None)  # type: ignore[arg-type]

    def json(self) -> Any:
        return self._body


class _MockClient:
    """Drop-in for httpx.AsyncClient. ``handler(url) -> _Resp`` or raises."""

    def __init__(self, handler):
        self._handler = handler
        self.calls: list[str] = []

    def __call__(self, *a: Any, **k: Any) -> _MockClient:
        return self

    async def __aenter__(self) -> _MockClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def get(self, url: str) -> _Resp:
        self.calls.append(url)
        return self._handler(url)


def _install(monkeypatch, handler) -> _MockClient:
    mock = _MockClient(handler)
    monkeypatch.setattr(osv.httpx, "AsyncClient", mock)
    return mock


_OSV_RECORD = {
    "id": "CVE-2026-43284",
    "summary": "Dirty Frag — Linux kernel use-after-free LPE",
    "details": "long markdown body…",
    "published": "2026-05-08T00:00:00Z",
    "severity": [
        {"type": "CVSS_V2", "score": "AV:N/AC:L"},
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"},
    ],
    "aliases": ["GHSA-aaaa-bbbb-cccc", "CVE-2026-43284"],
    "references": [
        {"type": "WEB", "url": "https://example.com/advisory"},
        {"type": "REPORT", "url": "http://insecure.example/x"},  # dropped: not https
    ],
}


# --------------------------------------------------------------------------- #
# enrich_cves — happy path                                                     #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_enrich_found_maps_record(monkeypatch):
    _install(monkeypatch, lambda url: _Resp(200, _OSV_RECORD))
    verdict = LlmVerdict(
        label="likely_malicious",
        confidence=0.9,
        summary="Matches CVE-2026-43284 behaviour.",
    )
    findings = await osv.enrich_cves(verdict)
    assert len(findings) == 1
    f = findings[0]
    assert f.cve_id == "CVE-2026-43284"
    assert f.found is True
    assert f.source == "osv"
    assert "Dirty Frag" in f.summary
    assert f.severity.startswith("CVSS:3.1")          # prefers CVSS_V3 over V2
    assert f.published is not None
    assert f.aliases == ["GHSA-aaaa-bbbb-cccc"]        # self-id stripped
    assert f.references == ["https://example.com/advisory"]  # http one dropped
    assert f.osv_id == "CVE-2026-43284"


# --------------------------------------------------------------------------- #
# enrich_cves — "not found ≠ fake"                                             #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_enrich_404_is_unverified_not_fake(monkeypatch):
    _install(monkeypatch, lambda url: _Resp(404, None))
    verdict = LlmVerdict(label="suspicious", confidence=0.5, summary="See CVE-2099-99999.")
    findings = await osv.enrich_cves(verdict)
    assert len(findings) == 1
    assert findings[0].cve_id == "CVE-2099-99999"
    assert findings[0].found is False
    # No exception, no "fake" flag — just unverified.
    assert findings[0].summary is None


# --------------------------------------------------------------------------- #
# enrich_cves — fail-open on every error class                                 #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_enrich_network_error_fails_open(monkeypatch):
    def _boom(url):
        raise httpx.ConnectError("down")

    _install(monkeypatch, _boom)
    verdict = LlmVerdict(label="unknown", confidence=0.1, summary="CVE-2026-43284")
    findings = await osv.enrich_cves(verdict)
    assert len(findings) == 1 and findings[0].found is False


@pytest.mark.asyncio
async def test_enrich_oversized_body_skipped(monkeypatch):
    big = b"x" * (osv._MAX_RESPONSE_BYTES + 1)
    _install(monkeypatch, lambda url: _Resp(200, _OSV_RECORD, content=big))
    verdict = LlmVerdict(label="unknown", confidence=0.1, summary="CVE-2026-43284")
    findings = await osv.enrich_cves(verdict)
    assert findings[0].found is False


@pytest.mark.asyncio
async def test_enrich_bad_json_fails_open(monkeypatch):
    def _bad(url):
        r = _Resp(200, None)
        r.json = lambda: (_ for _ in ()).throw(ValueError("bad json"))  # type: ignore[assignment]
        return r

    _install(monkeypatch, _bad)
    verdict = LlmVerdict(label="unknown", confidence=0.1, summary="CVE-2026-43284")
    findings = await osv.enrich_cves(verdict)
    assert findings[0].found is False


@pytest.mark.asyncio
async def test_enrich_non_dict_json_fails_open(monkeypatch):
    _install(monkeypatch, lambda url: _Resp(200, ["unexpected", "list"]))
    verdict = LlmVerdict(label="unknown", confidence=0.1, summary="CVE-2026-43284")
    findings = await osv.enrich_cves(verdict)
    assert findings[0].found is False


# --------------------------------------------------------------------------- #
# enrich_cves — short-circuits                                                 #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_enrich_none_verdict_no_network(monkeypatch):
    mock = _install(monkeypatch, lambda url: _Resp(200, _OSV_RECORD))
    assert await osv.enrich_cves(None) == []
    assert mock.calls == []


@pytest.mark.asyncio
async def test_enrich_no_cve_no_network(monkeypatch):
    mock = _install(monkeypatch, lambda url: _Resp(200, _OSV_RECORD))
    verdict = LlmVerdict(label="clean", confidence=0.9, summary="nothing to see")
    assert await osv.enrich_cves(verdict) == []
    assert mock.calls == []


@pytest.mark.asyncio
async def test_enrich_reads_report_markdown_too(monkeypatch):
    mock = _install(monkeypatch, lambda url: _Resp(404, None))
    verdict = LlmVerdict(
        label="suspicious",
        confidence=0.5,
        summary="tl;dr",
        report_markdown="## Detail\nLinked to CVE-2026-43284 in the kernel.",
    )
    findings = await osv.enrich_cves(verdict)
    assert [f.cve_id for f in findings] == ["CVE-2026-43284"]
    assert mock.calls == ["https://api.osv.dev/v1/vulns/CVE-2026-43284"]
