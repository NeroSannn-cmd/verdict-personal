"""NVD CVE grounding — authoritative fallback for CVEs OSV doesn't cover.

Why this exists
---------------
``enrichment.osv`` grounds cited CVE ids against api.osv.dev, but OSV is an
*open-source ecosystem* database: it carries CVEs that map to a tracked package
(Maven, npm, PyPI, Go, OpenSSL, distro kernels…) and 404s on proprietary-vendor
CVEs (Microsoft, Adobe, Cisco). A SOC triages a lot of those, so an OSV-only
grounding renders famous-but-proprietary ids — e.g. CVE-2017-0144 (EternalBlue,
a Windows SMB bug) — as "unverified", which reads like a tool failure rather
than the genuine coverage gap it is.

NVD (services.nvd.nist.gov) is NIST's authoritative, *complete* CVE database —
every published CVE regardless of ecosystem. We use it as a SECOND-PASS
fallback: only ids OSV could not confirm are looked up here. Same privacy posture
as OSV — we egress **only the public CVE id string** the model already emitted,
never any user sample, IOC, or file content.

The "not found ≠ fake" rule still holds
---------------------------------------
A miss in *both* OSV and NVD leaves the finding ``found=False`` ("unverified"),
never "fabricated". NVD too can lag a very fresh disclosure, and the whole point
of this grounding is to stop branding real-but-recent CVEs as fake.

Rate-limit discipline
---------------------
NVD's public (keyless) budget is ~5 requests / 30s; bursts get 403/429. So the
fallback is (1) bounded to :data:`_MAX_NVD_LOOKUPS` ids per scan, (2) issued
**sequentially** — never a concurrent burst — and (3) aborts the moment NVD
signals rate-limiting. Everything is fail-open: any miss/error leaves the OSV
``found=False`` finding untouched and never raises.

Security posture (mirrors ``enrichment.osv``)
---------------------------------------------
* **Host allowlist** — every request URL is re-validated (https + host ==
  ``services.nvd.nist.gov``) immediately before the call.
* **Strict id regex** — the id is full-matched against ``CVE-\\d{4}-\\d{4,7}``
  before it is placed in the ``cveId`` query param (which httpx also encodes),
  so it cannot smuggle a second host or extra params.
* **Bounded work** — at most :data:`_MAX_NVD_LOOKUPS` ids, a per-request
  timeout, and a response-body size cap.
* **Fail-open** — any error degrades to "no NVD record" (returns ``None``) and
  never raises; the entrypoint is fully wrapped so a fallback miss can't 500 a
  scan.
"""

from __future__ import annotations

import logging
import re
import urllib.parse
from datetime import datetime

import httpx

from verdict_api.config import settings
from verdict_api.schemas.analysis import CveFinding

logger = logging.getLogger("verdict_api.enrichment.nvd")

# --------------------------------------------------------------------------- #
# Constants — bounds and the host allowlist                                   #
# --------------------------------------------------------------------------- #
_NVD_HOST = "services.nvd.nist.gov"
_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Full-match (anchored) canonical CVE id. We only ever look up ids that already
# came back found=False from OSV, but re-validate before building the query.
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)

# Fallback fan-out cap. NVD keyless budget is ~5 req/30s; staying at/under it in
# a single scan keeps us a good citizen and avoids the 403/429 burst penalty.
# With an API key the budget is ~50 req/30s, so a keyed caller may look up more
# ids per scan (see _max_lookups()).
_MAX_NVD_LOOKUPS = 5
_MAX_NVD_LOOKUPS_KEYED = 15  # capped to _MAX_CVES upstream; key budget allows it


def _max_lookups() -> int:
    """Per-scan NVD fan-out cap: higher when an API key lifts the rate limit."""
    return _MAX_NVD_LOOKUPS_KEYED if settings.nvd_api_key else _MAX_NVD_LOOKUPS

# Per-id timeout. A touch longer than OSV's — NVD is slower and this is a
# best-effort second pass, not the hot path.
_NVD_TIMEOUT_SECS = 6.0

# NVD records carry many references; allow a larger body than OSV but still cap.
_MAX_RESPONSE_BYTES = 1024 * 1024

# Field caps so a huge NVD record can't bloat our envelope.
_MAX_SUMMARY_CHARS = 1000
_MAX_REFERENCES = 8

# Status codes that mean "you're being rate-limited" — abort the whole fallback.
_RATE_LIMIT_STATUS = frozenset({403, 429})

# NVD asks API consumers to send a descriptive User-Agent.
_USER_AGENT = "verdict-cve-grounding/1.0 (+http://localhost:3000)"


class _RateLimited(Exception):
    """Raised when NVD returns 403/429 — signals the loop to stop early."""


# --------------------------------------------------------------------------- #
# URL allowlist                                                               #
# --------------------------------------------------------------------------- #
def _allowed_nvd_url(url: str) -> bool:
    """https + host == services.nvd.nist.gov. Re-checked before every call.

    Resists ``@userinfo`` host-spoof and the ``…nist.gov.evil`` suffix trick:
    ``urlsplit().hostname`` returns the real host in both cases.
    """
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and parsed.hostname == _NVD_HOST


# --------------------------------------------------------------------------- #
# Response parsing                                                            #
# --------------------------------------------------------------------------- #
def _parse_published(raw: object) -> datetime | None:
    """Parse NVD's ISO ``published`` timestamp (naive, e.g. ``2017-03-17T00:59:04.010``)."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _parse_severity(cve: dict) -> str | None:
    """Best-effort CVSS vector string from an NVD record's ``metrics`` block.

    NVD nests vectors under ``metrics.cvssMetricV31|V30|V2[].cvssData.vectorString``.
    We surface the highest-versioned vector found. Returns None when no CVSS is
    published.
    """
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if not isinstance(entries, list) or not entries:
            continue
        first = entries[0]
        if not isinstance(first, dict):
            continue
        data = first.get("cvssData")
        if not isinstance(data, dict):
            continue
        vector = data.get("vectorString")
        if isinstance(vector, str) and vector:
            return vector.strip()[:120]
    return None


def _parse_references(cve: dict) -> list[str]:
    """Pull up to ``_MAX_REFERENCES`` https reference URLs from an NVD record."""
    refs = cve.get("references")
    if not isinstance(refs, list):
        return []
    out: list[str] = []
    for entry in refs:
        if not isinstance(entry, dict):
            continue
        url = entry.get("url")
        if isinstance(url, str) and url.startswith("https://"):
            out.append(url[:300])
            if len(out) >= _MAX_REFERENCES:
                break
    return out


def _parse_summary(cve: dict) -> str | None:
    """English description from NVD's ``descriptions`` array, truncated."""
    descriptions = cve.get("descriptions")
    if not isinstance(descriptions, list):
        return None
    for entry in descriptions:
        if not isinstance(entry, dict):
            continue
        if entry.get("lang") == "en":
            value = entry.get("value")
            if isinstance(value, str) and value.strip():
                return value.strip()[:_MAX_SUMMARY_CHARS]
    return None


def _record_to_finding(cve_id: str, cve: dict) -> CveFinding:
    """Map a parsed NVD ``cve`` object to a :class:`CveFinding` (``found=True``)."""
    return CveFinding(
        cve_id=cve_id,
        found=True,
        source="nvd",
        summary=_parse_summary(cve),
        severity=_parse_severity(cve),
        published=_parse_published(cve.get("published")),
        aliases=[],  # NVD has no alias concept like OSV's GHSA cross-refs
        references=_parse_references(cve),
        osv_id=None,  # not an OSV record; UI links to nvd.nist.gov via source
    )


# --------------------------------------------------------------------------- #
# Network                                                                     #
# --------------------------------------------------------------------------- #
async def _lookup_one(client: httpx.AsyncClient, cve_id: str) -> CveFinding | None:
    """Look up a single CVE id against NVD. Returns the finding, or None on miss.

    * 200 with a matching record → ``CveFinding(found=True, source="nvd")``.
    * 200 with empty ``vulnerabilities`` (NVD's "unknown id" shape) → ``None``.
    * 403/429 → raises :class:`_RateLimited` so the caller stops the fallback.
    * any other error (network, timeout, oversized, bad JSON, 404, id mismatch)
      → ``None``. Never returns ``found=False`` — that stays OSV's verdict.
    """
    if not _CVE_RE.match(cve_id):  # pragma: no cover - callers pass canonical ids
        return None
    # Defence in depth: re-validate the base URL before the call.
    if not _allowed_nvd_url(_NVD_BASE):  # pragma: no cover - constant is allowlisted
        logger.error("nvd: refusing non-allowlisted base URL")
        return None
    try:
        resp = await client.get(_NVD_BASE, params={"cveId": cve_id})
        if resp.status_code in _RATE_LIMIT_STATUS:
            raise _RateLimited(str(resp.status_code))
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        if len(resp.content) > _MAX_RESPONSE_BYTES:
            logger.warning("nvd: oversized response for %s, skipping", cve_id)
            return None
        data = resp.json()
        if not isinstance(data, dict):
            return None
        vulns = data.get("vulnerabilities")
        # NVD's "no such id" shape is 200 + empty list — treat as a clean miss.
        if not isinstance(vulns, list) or not vulns:
            return None
        first = vulns[0]
        cve = first.get("cve") if isinstance(first, dict) else None
        if not isinstance(cve, dict):
            return None
        # NVD echoes the id; require it to match what we asked for so a wrong
        # record can never be attributed to this id.
        returned_id = cve.get("id")
        if not isinstance(returned_id, str) or returned_id.upper() != cve_id.upper():
            return None
        return _record_to_finding(cve_id, cve)
    except _RateLimited:
        raise
    except Exception as e:  # noqa: BLE001 — fail-open, must never 500 a scan
        logger.debug("nvd: lookup failed for %s: %s", cve_id, e.__class__.__name__)
        return None


async def backfill_from_nvd(findings: list[CveFinding]) -> list[CveFinding]:
    """Second-pass grounding: confirm OSV-unverified ids against NVD.

    Takes the list ``enrichment.osv`` produced and, for each ``found=False``
    finding (bounded by :data:`_MAX_NVD_LOOKUPS`), looks the id up in NVD. A hit
    replaces the unverified finding in place with an authoritative
    ``source="nvd"`` one; a miss leaves it untouched. Sequential by design to
    respect NVD's rate limit, and stops early on a 403/429. Never raises.
    """
    unverified = [i for i, f in enumerate(findings) if not f.found][:_max_lookups()]
    if not unverified:
        return findings
    # NVD authenticates via the `apiKey` request header. Sent only when set —
    # keyless callers fall back to the (heavily throttled) anonymous budget.
    headers = {"User-Agent": _USER_AGENT}
    if settings.nvd_api_key:
        headers["apiKey"] = settings.nvd_api_key
    try:
        async with httpx.AsyncClient(
            timeout=_NVD_TIMEOUT_SECS, headers=headers
        ) as client:
            for idx in unverified:
                try:
                    hit = await _lookup_one(client, findings[idx].cve_id)
                except _RateLimited:
                    logger.info("nvd: rate-limited, stopping fallback early")
                    break
                if hit is not None:
                    findings[idx] = hit
    except Exception as e:  # noqa: BLE001 — client construction must not 500 a scan
        logger.warning("nvd: client error: %s", e.__class__.__name__)
    return findings


__all__ = ["backfill_from_nvd"]
