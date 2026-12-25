"""OSV CVE grounding — authoritative enrichment for CVEs the LLM cites.

Why this exists
---------------
The analysis narrative (``LlmVerdict.summary`` + ``report_markdown``) routinely
names CVE ids ("…consistent with CVE-2026-43284 (Dirty Frag)…"). Two failure
modes motivated this module:

1. **Real-but-doubted CVEs.** Sonnet's training cutoff predates recent CVEs, so
   it has been observed hedging or calling a *genuine* recent CVE
   "future-dated / possibly fabricated" (the 2026-05-08 Dirty Frag kernel LPE
   incident). Grounding the id against an authoritative source restores the
   analyst's confidence.
2. **Hallucinated CVEs.** Conversely the model can invent a plausible-looking
   id. We want to flag "this id has no authoritative record" — *carefully*.

The source is OSV (https://api.osv.dev), a free, no-key vulnerability database
that ingests the public CVE List via record aliases. ``GET /v1/vulns/{id}``
resolves a CVE/GHSA id directly. Crucially we egress **only the CVE id string**
— a public identifier the model already emitted — never any user sample, IOC,
or file content. That keeps this PDPA-clean: nothing user-private leaves.

The "not found ≠ fake" rule
---------------------------
A 404 from OSV is recorded as ``found=False`` ("no authoritative OSV record
yet"), **never** as "fabricated". OSV ingestion lags real disclosure by days,
and the root-cause incident above was a *real* CVE OSV had not yet ingested.
Branding an unknown id as fake would re-create exactly the false-negative that
motivated the feature. The UI must render ``found=False`` as "unverified", not
"invalid".

Security posture (this is enrichment/'s FIRST outbound HTTP primitive)
----------------------------------------------------------------------
* **Host allowlist** — every request URL is re-validated (https + host ==
  ``api.osv.dev``) immediately before the call, even though the URL is built
  from a hardcoded base + a strictly-regexed id. Defence in depth against a
  future refactor that lets the base drift.
* **Strict id regex** — only ``CVE-\\d{4}-\\d{4,7}`` reaches the path, so the
  id cannot smuggle a path-traversal or a second host.
* **Bounded work** — at most :data:`_MAX_CVES` ids per scan, a per-request
  timeout, and a response-body size cap. No unbounded user-controlled fan-out.
* **Fail-open** — any error (network, timeout, oversized body, malformed JSON)
  degrades that id to ``found=False`` and never raises. The whole entrypoint is
  wrapped so a grounding miss can never 500 a scan. This mirrors the
  presentational-only contract of ``ioc_describe``.
"""

from __future__ import annotations

import asyncio
import logging
import re
import urllib.parse
from datetime import datetime

import httpx

from verdict_api.enrichment.cve_cache import get_cached_cves, put_cached_cves
from verdict_api.enrichment.nvd import backfill_from_nvd
from verdict_api.schemas.analysis import CveFinding, LlmVerdict

logger = logging.getLogger("verdict_api.enrichment.osv")

# --------------------------------------------------------------------------- #
# Constants — bounds and the host allowlist                                   #
# --------------------------------------------------------------------------- #
_OSV_HOST = "api.osv.dev"
_OSV_BASE = "https://api.osv.dev/v1/vulns/"

# Canonical CVE id. 4-digit year, 4–7 digit sequence (CVE spec allows ≥4).
# Case-insensitive at the boundary; we uppercase on emit so ids dedup stably.
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

# Bound the fan-out: a report citing >15 distinct CVEs is already pathological,
# and each id is one network round-trip. Cap protects latency + egress volume.
_MAX_CVES = 15

# Per-id HTTP timeout. OSV is fast; this whole step is best-effort grounding,
# so we keep it tight to avoid stretching the scan's tail latency.
_OSV_TIMEOUT_SECS = 4.0

# Hard cap on a single OSV response body. Real vuln records are a few KB; a
# multi-MB body is a bug or an attack and we refuse to parse it.
_MAX_RESPONSE_BYTES = 512 * 1024

# Field caps so a hostile/huge OSV record can't bloat our envelope.
_MAX_SUMMARY_CHARS = 1000
_MAX_REFERENCES = 8
_MAX_ALIASES = 12


# --------------------------------------------------------------------------- #
# Extraction                                                                  #
# --------------------------------------------------------------------------- #
def extract_cve_ids(*texts: str | None) -> list[str]:
    """Pull distinct, canonical CVE ids from one or more text blobs.

    Uppercased and de-duplicated preserving first-seen order, then capped at
    :data:`_MAX_CVES`. Empty/None inputs are skipped. Pure + side-effect-free.
    """
    seen: dict[str, None] = {}
    for text in texts:
        if not text:
            continue
        for m in _CVE_RE.finditer(text):
            cid = m.group(0).upper()
            if cid not in seen:
                seen[cid] = None
                if len(seen) >= _MAX_CVES:
                    return list(seen)
    return list(seen)


def _allowed_osv_url(url: str) -> bool:
    """https + host == api.osv.dev. Re-checked immediately before every call.

    Resists ``@userinfo`` host-spoof (``https://api.osv.dev@evil/``) and the
    ``api.osv.dev.evil`` suffix trick: ``urlsplit().hostname`` returns the real
    host in both cases. Empty / non-https / wrong-host all return False.
    """
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and parsed.hostname == _OSV_HOST


# --------------------------------------------------------------------------- #
# Response parsing                                                             #
# --------------------------------------------------------------------------- #
def _parse_published(raw: object) -> datetime | None:
    """Parse OSV's RFC-3339 ``published`` timestamp, tolerating the ``Z`` suffix."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _parse_severity(record: dict) -> str | None:
    """Best-effort human severity from an OSV record's ``severity`` array.

    OSV severity entries look like ``{"type": "CVSS_V3", "score": "<vector>"}``.
    We surface the highest-versioned CVSS vector string we find. Returns None
    when no severity is published (common for freshly-ingested ids).
    """
    sev = record.get("severity")
    if not isinstance(sev, list):
        return None
    best: str | None = None
    best_rank = -1
    rank = {"CVSS_V4": 4, "CVSS_V3": 3, "CVSS_V2": 2}
    for entry in sev:
        if not isinstance(entry, dict):
            continue
        score = entry.get("score")
        if not isinstance(score, str) or not score:
            continue
        r = rank.get(str(entry.get("type", "")), 0)
        if r > best_rank:
            best_rank = r
            best = score.strip()[:120]
    return best


def _parse_references(record: dict) -> list[str]:
    """Pull up to ``_MAX_REFERENCES`` https reference URLs from an OSV record."""
    refs = record.get("references")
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


def _record_to_finding(cve_id: str, record: dict) -> CveFinding:
    """Map a parsed OSV vuln record to a :class:`CveFinding` (``found=True``)."""
    # OSV uses ``summary`` (one line) and ``details`` (long markdown). Prefer the
    # concise summary; fall back to a truncated details blob.
    summary = record.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        details = record.get("details")
        summary = details if isinstance(details, str) else None
    if isinstance(summary, str):
        summary = summary.strip()[:_MAX_SUMMARY_CHARS] or None

    aliases = record.get("aliases")
    alias_list = (
        [a[:64] for a in aliases if isinstance(a, str) and a != cve_id][:_MAX_ALIASES]
        if isinstance(aliases, list)
        else []
    )

    osv_id = record.get("id")
    return CveFinding(
        cve_id=cve_id,
        found=True,
        source="osv",
        summary=summary,
        severity=_parse_severity(record),
        published=_parse_published(record.get("published")),
        aliases=alias_list,
        references=_parse_references(record),
        osv_id=osv_id if isinstance(osv_id, str) else None,
    )


# --------------------------------------------------------------------------- #
# Network                                                                      #
# --------------------------------------------------------------------------- #
async def _lookup_one(client: httpx.AsyncClient, cve_id: str) -> CveFinding:
    """Look up a single CVE id against OSV. Never raises — degrades to found=False.

    * 200 → parse and return ``found=True``.
    * 404 → ``found=False`` ("no OSV record yet" — NOT "fake").
    * any error (network, timeout, oversized body, bad JSON, non-2xx/404) →
      ``found=False`` with a debug log. We never block or fail the scan.
    """
    url = f"{_OSV_BASE}{cve_id}"
    # Defence in depth: re-validate the fully-built URL before the call.
    if not _allowed_osv_url(url):  # pragma: no cover - id regex makes this unreachable
        logger.error("osv: refusing non-allowlisted URL for %s", cve_id)
        return CveFinding(cve_id=cve_id, found=False)
    try:
        resp = await client.get(url)
        if resp.status_code == 404:
            return CveFinding(cve_id=cve_id, found=False)
        resp.raise_for_status()
        if len(resp.content) > _MAX_RESPONSE_BYTES:
            logger.warning("osv: oversized response for %s, skipping", cve_id)
            return CveFinding(cve_id=cve_id, found=False)
        record = resp.json()
        if not isinstance(record, dict):
            return CveFinding(cve_id=cve_id, found=False)
        return _record_to_finding(cve_id, record)
    except Exception as e:  # noqa: BLE001 — fail-open, must never 500 a scan
        logger.debug("osv: lookup failed for %s: %s", cve_id, e.__class__.__name__)
        return CveFinding(cve_id=cve_id, found=False)


async def _ground_over_network(cve_ids: list[str]) -> list[CveFinding]:
    """OSV (concurrent) → NVD (second pass) grounding for the given ids.

    The original two-stage network path, factored out so :func:`enrich_cves`
    can wrap it with the cross-scan cache. Never raises — fully fail-open.
    """
    try:
        async with httpx.AsyncClient(timeout=_OSV_TIMEOUT_SECS) as client:
            # Concurrent lookups: total added latency stays ~one timeout window
            # regardless of how many ids are cited, instead of N × timeout if a
            # sequential loop hit a slow/down OSV. ``_lookup_one`` never raises,
            # so plain gather (no return_exceptions) is safe and order-stable.
            findings = list(
                await asyncio.gather(*(_lookup_one(client, cid) for cid in cve_ids))
            )
    except Exception as e:  # noqa: BLE001 — client construction must not 500 a scan
        logger.warning("osv: client error: %s", e.__class__.__name__)
        # Fall back to unverified findings rather than dropping the ids entirely.
        return [CveFinding(cve_id=cid, found=False) for cid in cve_ids]
    # Second pass: ground OSV-unverified ids against NVD. Fully fail-open — a
    # miss or error leaves the OSV found=False finding exactly as-is.
    return await backfill_from_nvd(findings)


async def enrich_cves(verdict: LlmVerdict | None) -> list[CveFinding]:
    """Ground every CVE the verdict narrative cites, cache-first.

    Extracts ids from ``verdict.summary`` + ``verdict.report_markdown``. Each id
    is served from the in-memory cache (:mod:`enrichment.cve_cache`) when a
    fresh entry exists; only cache-misses are grounded over the network (OSV,
    then NVD for OSV-unverified ids), and those fresh results are written back
    to the cache so the next scan that cites them is instant. Returns one
    :class:`CveFinding` per distinct id (order = first appearance in the
    narrative). Returns ``[]`` when there's no verdict or no CVE is cited. Never
    raises — every layer (cache + network) is fail-open.
    """
    if verdict is None:
        return []
    cve_ids = extract_cve_ids(verdict.summary, verdict.report_markdown)
    if not cve_ids:
        return []

    # Cache-first: pull fresh findings for the ids we've grounded before. The
    # found-dependent TTL inside get_cached_cves keeps "unverified" ids short so
    # a real-but-recent CVE re-grounds quickly. Fail-open → {} on any DB error.
    cached = await get_cached_cves(cve_ids)
    misses = [cid for cid in cve_ids if cid not in cached]

    fresh: list[CveFinding] = []
    if misses:
        fresh = await _ground_over_network(misses)
        # Persist fresh results (both found and unverified) for future scans.
        await put_cached_cves(fresh)

    # Merge, preserving first-appearance order of the narrative.
    by_id = {**cached, **{f.cve_id.upper(): f for f in fresh}}
    return [by_id[cid] for cid in cve_ids if cid in by_id]


__all__ = ["extract_cve_ids", "enrich_cves"]
