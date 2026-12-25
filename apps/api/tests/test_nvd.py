"""Tests for the NVD CVE-grounding fallback (``enrichment/nvd.py``).

NVD is the second-pass authoritative source: ids OSV can't confirm (notably
proprietary-vendor CVEs OSV doesn't carry — e.g. CVE-2017-0144 EternalBlue) are
looked up here. The tests pin the behaviours that matter most:

1. **SSRF guard** — ``_allowed_nvd_url`` accepts only https + the NVD host.
2. **"not found ≠ fake"** — NVD's miss shape (200 + empty ``vulnerabilities``)
   yields ``None`` (leave the OSV found=False finding as-is), never an exception
   and never a "fabricated" signal. Fully fail-open.
3. **Rate-limit discipline** — a 403/429 aborts the whole fallback loop early;
   the fan-out is bounded and sequential.

We mock ``httpx.AsyncClient`` (no respx in deps), mirroring test_osv.
"""

from __future__ import annotations

from typing import Any

import httpx
import pytest

from verdict_api.config import settings
from verdict_api.enrichment import nvd, osv
from verdict_api.schemas.analysis import CveFinding, LlmVerdict


@pytest.fixture(autouse=True)
def _no_cve_cache(monkeypatch):
    """Keep the one ``enrich_cves`` test here hermetic from the cross-scan cache.

    ``osv.enrich_cves`` now reads/writes ``db.cve_cache``; stub both to
    "always miss / never write" so the test drives the real OSV→NVD path
    regardless of whether the env has a DATABASE_URL.
    """

    async def _always_miss(cve_ids):
        return {}

    async def _noop_put(findings):
        return None

    monkeypatch.setattr(osv, "get_cached_cves", _always_miss)
    monkeypatch.setattr(osv, "put_cached_cves", _noop_put)


# --------------------------------------------------------------------------- #
# _allowed_nvd_url — SSRF guard                                               #
# --------------------------------------------------------------------------- #
def test_allowed_nvd_url_accepts_canonical():
    assert nvd._allowed_nvd_url(nvd._NVD_BASE) is True


@pytest.mark.parametrize(
    "url",
    [
        "http://services.nvd.nist.gov/rest/json/cves/2.0",   # non-https
        "file:///etc/passwd",
        "https://services.nvd.nist.gov.evil.test/x",          # suffix-trick host
        "https://services.nvd.nist.gov@evil.test/x",          # userinfo trick
        "https://evil.test/services.nvd.nist.gov",            # host is evil.test
        "https://169.254.169.254/latest/meta-data/",          # cloud metadata
        "https://nvd.nist.gov/vuln/detail/CVE-2017-0144",     # wrong host (the UI one)
        "",
    ],
)
def test_allowed_nvd_url_rejects_everything_else(url):
    assert nvd._allowed_nvd_url(url) is False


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
    """Drop-in for httpx.AsyncClient. ``handler(url, params) -> _Resp`` or raises."""

    def __init__(self, handler):
        self._handler = handler
        self.calls: list[str] = []

    def __call__(self, *a: Any, **k: Any) -> _MockClient:
        return self

    async def __aenter__(self) -> _MockClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def get(self, url: str, params: dict | None = None) -> _Resp:
        self.calls.append((params or {}).get("cveId", ""))
        return self._handler(url, params or {})


def _install(monkeypatch, handler) -> _MockClient:
    mock = _MockClient(handler)
    monkeypatch.setattr(nvd.httpx, "AsyncClient", mock)
    return mock


# A trimmed NVD 2.0 record for EternalBlue (the canonical OSV-gap example).
_NVD_BODY = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2017-0144",
                "published": "2017-03-17T00:59:04.010",
                "descriptions": [
                    {"lang": "es", "value": "ignored non-english"},
                    {"lang": "en", "value": "The SMBv1 server in Microsoft Windows…"},
                ],
                "metrics": {
                    "cvssMetricV2": [{"cvssData": {"vectorString": "AV:N/AC:M/Au:N"}}],
                    "cvssMetricV31": [
                        {"cvssData": {"vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}}  # noqa: E501
                    ],
                },
                "references": [
                    {"url": "https://example.com/ms17-010"},
                    {"url": "http://insecure.example/x"},  # dropped: not https
                ],
            }
        }
    ]
}


def _unverified(cve_id: str) -> CveFinding:
    return CveFinding(cve_id=cve_id, found=False)


# --------------------------------------------------------------------------- #
# backfill_from_nvd — happy path                                              #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_backfill_confirms_via_nvd(monkeypatch):
    _install(monkeypatch, lambda url, params: _Resp(200, _NVD_BODY))
    out = await nvd.backfill_from_nvd([_unverified("CVE-2017-0144")])
    assert len(out) == 1
    f = out[0]
    assert f.cve_id == "CVE-2017-0144"
    assert f.found is True
    assert f.source == "nvd"
    assert f.severity.startswith("CVSS:3.1")          # prefers V31 over V2
    assert "SMBv1" in f.summary                         # english description only
    assert f.published is not None
    assert f.references == ["https://example.com/ms17-010"]  # http one dropped
    assert f.osv_id is None                             # NVD findings carry no osv_id


# --------------------------------------------------------------------------- #
# backfill_from_nvd — "not found ≠ fake"                                       #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_backfill_empty_vulns_leaves_unverified(monkeypatch):
    # NVD's "unknown id" shape: 200 with an empty vulnerabilities list.
    _install(monkeypatch, lambda url, params: _Resp(200, {"vulnerabilities": []}))
    out = await nvd.backfill_from_nvd([_unverified("CVE-2099-55555")])
    assert out[0].found is False
    assert out[0].source is None


@pytest.mark.asyncio
async def test_backfill_404_leaves_unverified(monkeypatch):
    _install(monkeypatch, lambda url, params: _Resp(404, None))
    out = await nvd.backfill_from_nvd([_unverified("CVE-2099-55555")])
    assert out[0].found is False


@pytest.mark.asyncio
async def test_backfill_id_mismatch_rejected(monkeypatch):
    # NVD returns a record whose id is NOT the one we asked for — must not be
    # attributed to our id.
    body = {"vulnerabilities": [{"cve": {"id": "CVE-2000-0001", "descriptions": []}}]}
    _install(monkeypatch, lambda url, params: _Resp(200, body))
    out = await nvd.backfill_from_nvd([_unverified("CVE-2017-0144")])
    assert out[0].found is False


# --------------------------------------------------------------------------- #
# backfill_from_nvd — fail-open on every error class                          #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_backfill_network_error_fails_open(monkeypatch):
    def _boom(url, params):
        raise httpx.ConnectError("down")

    _install(monkeypatch, _boom)
    out = await nvd.backfill_from_nvd([_unverified("CVE-2017-0144")])
    assert out[0].found is False


@pytest.mark.asyncio
async def test_backfill_oversized_body_skipped(monkeypatch):
    big = b"x" * (nvd._MAX_RESPONSE_BYTES + 1)
    _install(monkeypatch, lambda url, params: _Resp(200, _NVD_BODY, content=big))
    out = await nvd.backfill_from_nvd([_unverified("CVE-2017-0144")])
    assert out[0].found is False


@pytest.mark.asyncio
async def test_backfill_bad_json_fails_open(monkeypatch):
    def _bad(url, params):
        r = _Resp(200, None)
        r.json = lambda: (_ for _ in ()).throw(ValueError("bad json"))  # type: ignore[assignment]
        return r

    _install(monkeypatch, _bad)
    out = await nvd.backfill_from_nvd([_unverified("CVE-2017-0144")])
    assert out[0].found is False


@pytest.mark.asyncio
async def test_backfill_non_dict_json_fails_open(monkeypatch):
    _install(monkeypatch, lambda url, params: _Resp(200, ["unexpected"]))
    out = await nvd.backfill_from_nvd([_unverified("CVE-2017-0144")])
    assert out[0].found is False


# --------------------------------------------------------------------------- #
# backfill_from_nvd — rate-limit discipline                                   #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
@pytest.mark.parametrize("status", [403, 429])
async def test_backfill_rate_limit_aborts_loop(monkeypatch, status):
    mock = _install(monkeypatch, lambda url, params: _Resp(status, None))
    findings = [_unverified(f"CVE-2017-{1000 + i}") for i in range(4)]
    out = await nvd.backfill_from_nvd(findings)
    # First request gets rate-limited → loop stops; only ONE call made.
    assert mock.calls == ["CVE-2017-1000"]
    assert all(f.found is False for f in out)


# --------------------------------------------------------------------------- #
# backfill_from_nvd — bounds + only touches unverified                        #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_backfill_only_looks_up_unverified(monkeypatch):
    mock = _install(monkeypatch, lambda url, params: _Resp(200, {"vulnerabilities": []}))
    verified = CveFinding(cve_id="CVE-2021-44228", found=True, source="osv")
    out = await nvd.backfill_from_nvd([verified, _unverified("CVE-2099-0001")])
    # Only the unverified id is sent to NVD; the OSV-verified one is left alone.
    assert mock.calls == ["CVE-2099-0001"]
    assert out[0].found is True and out[0].source == "osv"


@pytest.mark.asyncio
async def test_backfill_caps_fan_out(monkeypatch):
    mock = _install(monkeypatch, lambda url, params: _Resp(200, {"vulnerabilities": []}))
    findings = [_unverified(f"CVE-2030-{1000 + i}") for i in range(10)]
    await nvd.backfill_from_nvd(findings)
    assert len(mock.calls) == nvd._MAX_NVD_LOOKUPS


@pytest.mark.asyncio
async def test_backfill_no_unverified_no_network(monkeypatch):
    mock = _install(monkeypatch, lambda url, params: _Resp(200, _NVD_BODY))
    verified = CveFinding(cve_id="CVE-2021-44228", found=True, source="osv")
    out = await nvd.backfill_from_nvd([verified])
    assert mock.calls == []
    assert out == [verified]


# --------------------------------------------------------------------------- #
# End-to-end — OSV miss flows into an NVD confirmation                         #
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_enrich_cves_osv_miss_then_nvd_hit(monkeypatch):
    # ``osv.httpx`` and ``nvd.httpx`` are the *same* module, so we can't swap
    # the two clients independently. Stub OSV's per-id lookup to a clean miss
    # (EternalBlue is a proprietary MS CVE OSV doesn't carry) and let the real
    # second pass drive the NVD mock.
    async def _osv_miss(client, cve_id):
        return CveFinding(cve_id=cve_id, found=False)

    monkeypatch.setattr(osv, "_lookup_one", _osv_miss)
    _install(monkeypatch, lambda url, params: _Resp(200, _NVD_BODY))
    verdict = LlmVerdict(
        label="likely_malicious",
        confidence=0.9,
        summary="SMBv1 EternalBlue (CVE-2017-0144) used for lateral movement.",
    )
    findings = await osv.enrich_cves(verdict)
    assert len(findings) == 1
    assert findings[0].cve_id == "CVE-2017-0144"
    assert findings[0].found is True
    assert findings[0].source == "nvd"


# --------------------------------------------------------------------------- #
# API-key header — sent only when configured                                  #
# --------------------------------------------------------------------------- #
class _HeaderCapturingClient(_MockClient):
    """Like _MockClient but records the ``headers`` passed to the constructor."""

    def __init__(self, handler):
        super().__init__(handler)
        self.ctor_headers: dict | None = None

    def __call__(self, *a: Any, **k: Any) -> _HeaderCapturingClient:
        self.ctor_headers = k.get("headers")
        return self


@pytest.mark.asyncio
async def test_nvd_sends_apikey_header_when_set(monkeypatch):
    mock = _HeaderCapturingClient(lambda url, params: _Resp(200, {"vulnerabilities": []}))
    monkeypatch.setattr(nvd.httpx, "AsyncClient", mock)
    monkeypatch.setattr(settings, "nvd_api_key", "secret-test-key")
    await nvd.backfill_from_nvd([_unverified("CVE-2099-0001")])
    assert mock.ctor_headers is not None
    assert mock.ctor_headers.get("apiKey") == "secret-test-key"
    assert "User-Agent" in mock.ctor_headers


@pytest.mark.asyncio
async def test_nvd_omits_apikey_header_when_unset(monkeypatch):
    mock = _HeaderCapturingClient(lambda url, params: _Resp(200, {"vulnerabilities": []}))
    monkeypatch.setattr(nvd.httpx, "AsyncClient", mock)
    monkeypatch.setattr(settings, "nvd_api_key", None)
    await nvd.backfill_from_nvd([_unverified("CVE-2099-0001")])
    assert mock.ctor_headers is not None
    assert "apiKey" not in mock.ctor_headers


@pytest.mark.asyncio
async def test_nvd_keyed_fan_out_cap_is_higher(monkeypatch):
    # With a key the rate budget is ~10x, so we look up more ids per scan.
    mock = _install(monkeypatch, lambda url, params: _Resp(200, {"vulnerabilities": []}))
    monkeypatch.setattr(settings, "nvd_api_key", "secret-test-key")
    findings = [_unverified(f"CVE-2030-{1000 + i}") for i in range(20)]
    await nvd.backfill_from_nvd(findings)
    assert len(mock.calls) == nvd._MAX_NVD_LOOKUPS_KEYED
