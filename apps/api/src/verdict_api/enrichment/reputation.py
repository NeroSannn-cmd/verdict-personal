"""Third-party IOC reputation enrichment.

Extracted IOCs (IPs, domains, URLs, file hashes) are looked up against free-tier
community reputation feeds and the verdicts are folded into the report. This is
the second outbound-HTTP primitive in ``enrichment/`` after :mod:`osv` — and the
first that egresses **sample-derived** values (an IP/domain/URL/hash pulled from
the user's upload) rather than only a public CVE id. It is off by default; turning
on ``ANALYZE_REPUTATION_ENABLED`` is the consent to that egress.

Sources (all free, all key-gated; a source with no key skips silently):

* **AbuseIPDB** — IPv4/IPv6 only. Returns a crowd-sourced abuse-confidence score
  (0-100) + report count. We emit a verdict for *every* valid IP it answers for,
  so a score-0 IP reads "checked, no abuse reports" — a useful clean signal.
* **AlienVault OTX** — IP/domain/url/hash. Returns "pulse" count (community
  threat reports) + associated malware families. We emit only when pulses exist,
  but pulses alone are community noise: ``malicious=True`` requires a NAMED
  malware family; pulses with no named family record ``malicious=None`` (present,
  no verdict) and emit NO score — a bare pulse count is not proof of badness.
* **abuse.ch ThreatFox** — any IOC. Maps an indicator to a malware family +
  confidence. We emit only on a match.
* **abuse.ch URLhaus** — url/domain/ip (as host). Flags known-malicious URLs /
  hosts + their threat tags. We emit only on a match.

Security posture (mirrors :mod:`osv`)
-------------------------------------
* **What leaves** — only what :mod:`outbound` allows: no private or internal
  hosts, and no userinfo, query or fragment of a URL.
* **Per-source host allowlist** re-checked immediately before every call, so a
  future refactor that lets a base URL drift can't egress to an attacker host.
* **Bounded fan-out** — at most :data:`_MAX_IOCS` indicators per scan across all
  types, each hitting a fixed small set of sources; a per-call timeout and a
  response body cap. No unbounded user-controlled work.
* **Fail-open** — any error (network, timeout, oversized body, bad JSON, missing
  key) drops that lookup silently and never raises. The whole entrypoint is
  wrapped so an enrichment miss can never 500 a scan. Advisory/presentational
  only: it never changes a verdict and never gates anything.
* **Key never logged** — keys travel in headers only; we never log a request URL
  with embedded credentials (none have any) nor the key value.
"""

from __future__ import annotations

import asyncio
import logging
import urllib.parse
from typing import NamedTuple

import httpx

from verdict_api.config import settings
from verdict_api.enrichment.outbound import outbound_value, url_secrets
from verdict_api.schemas.analysis import IocBundle, IocReputation

logger = logging.getLogger("verdict_api.enrichment.reputation")

# --------------------------------------------------------------------------- #
# Bounds                                                                       #
# --------------------------------------------------------------------------- #
# Total distinct IOCs enriched per scan, across all types. Each hits up to 3
# sources, so this caps the outbound round-trip count (and the daily AbuseIPDB
# quota burn) hard. A scan with more IOCs than this enriches the first N in a
# deterministic priority order (hashes, IPs, domains, urls) — the highest-signal
# indicator types first.
_MAX_IOCS = 12

# Per-source caps so one noisy type can't crowd out the others.
_MAX_PER_TYPE = 6

# Tight per-call timeout — this is best-effort enrichment, not a blocker. The
# whole step runs concurrently so total added latency stays ~one window.
_TIMEOUT_SECS = 5.0

# Hard cap on any single response body. Real reputation records are a few KB.
_MAX_RESPONSE_BYTES = 512 * 1024

# Field caps so a hostile/huge record can't bloat our envelope.
_MAX_MALWARE = 8
_MAX_CATEGORIES = 12
_MAX_REFERENCES = 6

# AbuseIPDB: confidence at/above this is "malicious". Below ⇒ checked-but-clean.
_ABUSEIPDB_MALICIOUS_AT = 25

# --------------------------------------------------------------------------- #
# Host allowlist                                                               #
# --------------------------------------------------------------------------- #
_ABUSEIPDB_HOST = "api.abuseipdb.com"
_OTX_HOST = "otx.alienvault.com"
_THREATFOX_HOST = "threatfox-api.abuse.ch"
_URLHAUS_HOST = "urlhaus-api.abuse.ch"

_ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
_OTX_BASE = "https://otx.alienvault.com/api/v1/indicators"
_THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
_URLHAUS_URL_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"
_URLHAUS_HOST_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/host/"


def _allowed(url: str, host: str) -> bool:
    """https + exact-host check, re-run immediately before every call.

    ``urlsplit().hostname`` returns the real host so ``host@evil`` userinfo and
    ``host.evil`` suffix tricks both fail. Empty / non-https / wrong-host → False.
    """
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and parsed.hostname == host


def _clip(items: object, n: int) -> list[str]:
    """Coerce an arbitrary JSON value to a bounded list[str] of trimmed strings."""
    if not isinstance(items, list):
        return []
    out: list[str] = []
    for it in items:
        if isinstance(it, str) and it.strip():
            out.append(it.strip()[:120])
            if len(out) >= n:
                break
    return out


# --------------------------------------------------------------------------- #
# Per-source lookups — each returns IocReputation | None, never raises          #
# --------------------------------------------------------------------------- #
async def _abuseipdb(client: httpx.AsyncClient, ioc_type: str, value: str) -> IocReputation | None:
    """AbuseIPDB IP reputation. Emits for every valid IP it answers for."""
    key = settings.abuseipdb_api_key
    if not key or ioc_type not in ("ipv4", "ipv6"):
        return None
    if not _allowed(_ABUSEIPDB_URL, _ABUSEIPDB_HOST):  # pragma: no cover - constant
        return None
    try:
        resp = await client.get(
            _ABUSEIPDB_URL,
            params={"ipAddress": value, "maxAgeInDays": 90},
            headers={"Key": key, "Accept": "application/json"},
        )
        if resp.status_code != 200 or len(resp.content) > _MAX_RESPONSE_BYTES:
            return None
        data = resp.json().get("data")
        if not isinstance(data, dict):
            return None
        score = data.get("abuseConfidenceScore")
        score = int(score) if isinstance(score, int) else 0
        reports = data.get("totalReports")
        reports = int(reports) if isinstance(reports, int) else 0
        cats: list[str] = []
        usage = data.get("usageType")
        if isinstance(usage, str) and usage.strip():
            cats.append(usage.strip()[:60])
        country = data.get("countryCode")
        if isinstance(country, str) and country.strip():
            cats.append(country.strip()[:8])
        malicious = score >= _ABUSEIPDB_MALICIOUS_AT
        label = (
            f"AbuseIPDB confidence {score}/100 across {reports} report"
            f"{'s' if reports != 1 else ''}"
        )
        return IocReputation(
            value=value,
            ioc_type=ioc_type,
            source="abuseipdb",
            found=True,
            source_trust="community",
            malicious=malicious,
            score=max(0, min(100, score)),
            label=label,
            categories=cats[:_MAX_CATEGORIES],
            references=[f"https://www.abuseipdb.com/check/{urllib.parse.quote(value)}"],
        )
    except Exception as e:  # noqa: BLE001 — fail-open, never 500 a scan
        logger.debug("abuseipdb lookup failed: %s", e.__class__.__name__)
        return None


# A listing of one of these says something is hosted there, not that it is bad.
_HOST_TYPES = ("domain", "ipv4", "ipv6")

# OTX path section keyed by our ioc_type. URLs need URL-encoding into the path.
_OTX_SECTION = {"ipv4": "IPv4", "ipv6": "IPv6", "domain": "domain", "hash": "file"}


async def _otx(client: httpx.AsyncClient, ioc_type: str, value: str) -> IocReputation | None:
    """AlienVault OTX pulses. Emits only when the indicator appears in pulses.

    ``malicious`` contract:
    * ``True``  — at least one pulse names a concrete malware family. Emits a
      count-derived score alongside the family attribution.
    * ``None``  — pulses exist but NONE name a malware family. Record present,
      no definitive verdict; ``score`` is ``None`` (no fabricated severity).
    * (never ``False`` here — absence of pulses returns ``None`` for the whole
      lookup, i.e. no ``IocReputation`` at all.)
    """
    key = settings.otx_api_key
    if not key:
        return None
    if ioc_type == "url":
        section, indicator = "url", urllib.parse.quote(value, safe="")
    else:
        section = _OTX_SECTION.get(ioc_type)
        indicator = value
    if section is None:
        return None
    url = f"{_OTX_BASE}/{section}/{indicator}/general"
    if not _allowed(url, _OTX_HOST):
        return None
    try:
        resp = await client.get(url, headers={"X-OTX-API-KEY": key})
        if resp.status_code != 200 or len(resp.content) > _MAX_RESPONSE_BYTES:
            return None
        body = resp.json()
        if not isinstance(body, dict):
            return None
        pulse_info = body.get("pulse_info")
        if not isinstance(pulse_info, dict):
            return None
        count = pulse_info.get("count")
        count = int(count) if isinstance(count, int) else 0
        if count <= 0:
            return None  # OTX has the indicator but no threat pulses — no signal
        pulses = pulse_info.get("pulses")
        names: list[str] = []
        malware: list[str] = []
        if isinstance(pulses, list):
            for p in pulses[:10]:
                if not isinstance(p, dict):
                    continue
                nm = p.get("name")
                if isinstance(nm, str) and nm.strip():
                    names.append(nm.strip()[:80])
                for fam in p.get("malware_families") or []:
                    if isinstance(fam, dict):
                        fam = fam.get("display_name") or fam.get("id")
                    if isinstance(fam, str) and fam.strip():
                        malware.append(fam.strip()[:60])
        fams = list(dict.fromkeys(malware))[:_MAX_MALWARE]
        ref = (
            "https://otx.alienvault.com/indicator/"
            f"{section}/{urllib.parse.quote(value, safe='')}"
        )
        # OTX "pulses" are community-submitted and noisy — a bare pulse count is
        # NOT proof of maliciousness. A pulse on a legit signed installer's hash
        # (the SteamSetup.exe false-positive root cause) is community noise, not a
        # verdict. We only assert malicious=True when at least one pulse names a
        # concrete malware family; otherwise we record the indicator with a
        # *no-definitive-verdict* signal (malicious=None) and emit NO numeric
        # score — the old count*10 heuristic manufactured a fake severity that
        # downstream read as ground truth.
        if ioc_type in _HOST_TYPES:
            return _listing(
                value, ioc_type, "otx",
                f"Seen in {count} OTX community report{'s' if count != 1 else ''} "
                "(unconfirmed)", ref,
            )
        if not fams:
            return IocReputation(
                value=value,
                ioc_type=ioc_type,
                source="otx",
                found=True,
                source_trust="community",
                malicious=None,  # record present, no definitive verdict
                score=None,      # no fabricated count-derived severity
                label=(
                    f"OTX: {count} community pulse{'s' if count != 1 else ''}, "
                    "no named family (advisory)"
                ),
                categories=names[:_MAX_CATEGORIES],
                references=[ref],
            )
        # A named malware family is a real signal. Score: scale pulse count into
        # 0-100 (10+ pulses ⇒ 100). Heuristic, but only emitted alongside a
        # concrete family attribution.
        score = min(100, count * 10)
        return IocReputation(
            value=value,
            ioc_type=ioc_type,
            source="otx",
            found=True,
            source_trust="community",
            malicious=True,
            score=score,
            label=(
                f"OTX: {count} community pulse{'s' if count != 1 else ''}, "
                f"named family {fams[0]}"
            ),
            malware=fams,
            categories=names[:_MAX_CATEGORIES],
            references=[ref],
        )
    except Exception as e:  # noqa: BLE001 — fail-open
        logger.debug("otx lookup failed: %s", e.__class__.__name__)
        return None


async def _threatfox(client: httpx.AsyncClient, ioc_type: str, value: str) -> IocReputation | None:
    """abuse.ch ThreatFox IOC→malware mapping. Emits only on a match."""
    key = settings.abuse_ch_api_key
    if not key:
        return None
    if not _allowed(_THREATFOX_URL, _THREATFOX_HOST):  # pragma: no cover - constant
        return None
    try:
        resp = await client.post(
            _THREATFOX_URL,
            json={"query": "search_ioc", "search_term": value},
            headers={"Auth-Key": key},
        )
        if resp.status_code != 200 or len(resp.content) > _MAX_RESPONSE_BYTES:
            return None
        body = resp.json()
        if not isinstance(body, dict) or body.get("query_status") != "ok":
            return None
        rows = body.get("data")
        if not isinstance(rows, list) or not rows:
            return None
        malware: list[str] = []
        tags: list[str] = []
        threat_types: list[str] = []
        best_conf = 0
        for r in rows[:10]:
            if not isinstance(r, dict):
                continue
            fam = r.get("malware_printable") or r.get("malware")
            if isinstance(fam, str) and fam.strip():
                malware.append(fam.strip()[:60])
            tt = r.get("threat_type")
            if isinstance(tt, str) and tt.strip():
                threat_types.append(tt.strip()[:40])
            conf = r.get("confidence_level")
            if isinstance(conf, int):
                best_conf = max(best_conf, conf)
            tags.extend(_clip(r.get("tags"), 6))
        cats = list(dict.fromkeys(threat_types + tags))
        fam_disp = list(dict.fromkeys(malware))
        label = "ThreatFox: known IOC"
        if fam_disp:
            label = f"ThreatFox: linked to {fam_disp[0]}"
        return IocReputation(
            value=value,
            ioc_type=ioc_type,
            source="threatfox",
            found=True,
            source_trust="community",
            malicious=True,
            score=max(0, min(100, best_conf)) or None,
            label=label,
            malware=fam_disp[:_MAX_MALWARE],
            categories=cats[:_MAX_CATEGORIES],
            references=["https://threatfox.abuse.ch/browse/"],
        )
    except Exception as e:  # noqa: BLE001 — fail-open
        logger.debug("threatfox lookup failed: %s", e.__class__.__name__)
        return None


async def _urlhaus(client: httpx.AsyncClient, ioc_type: str, value: str) -> IocReputation | None:
    """abuse.ch URLhaus malicious-URL/host check. Emits only on a match."""
    key = settings.abuse_ch_api_key
    if not key:
        return None
    if ioc_type == "url":
        endpoint, host, field = _URLHAUS_URL_ENDPOINT, _URLHAUS_HOST, "url"
    elif ioc_type in ("domain", "ipv4", "ipv6"):
        endpoint, host, field = _URLHAUS_HOST_ENDPOINT, _URLHAUS_HOST, "host"
    else:
        return None
    if not _allowed(endpoint, host):  # pragma: no cover - constant
        return None
    try:
        resp = await client.post(endpoint, data={field: value}, headers={"Auth-Key": key})
        if resp.status_code != 200 or len(resp.content) > _MAX_RESPONSE_BYTES:
            return None
        body = resp.json()
        if not isinstance(body, dict) or body.get("query_status") != "ok":
            return None
        threat = body.get("threat")
        tags = _clip(body.get("tags"), _MAX_CATEGORIES)
        url_status = body.get("url_status")
        cats: list[str] = []
        if isinstance(threat, str) and threat.strip():
            cats.append(threat.strip()[:60])
        if isinstance(url_status, str) and url_status.strip():
            cats.append(f"status:{url_status.strip()[:20]}")
        cats.extend(tags)
        ref = body.get("urlhaus_reference")
        refs = [ref[:300]] if isinstance(ref, str) and ref.startswith("https://") else [
            "https://urlhaus.abuse.ch/browse/"
        ]
        if ioc_type in _HOST_TYPES:
            return _listing(
                value, ioc_type, "urlhaus",
                "URLhaus lists malware links on this host (not this file's link)", refs[0],
            )
        return IocReputation(
            value=value,
            ioc_type=ioc_type,
            source="urlhaus",
            found=True,
            source_trust="community",
            malicious=True,
            score=None,
            label="URLhaus: known malware distribution"
            + (f" ({threat})" if isinstance(threat, str) and threat.strip() else ""),
            categories=list(dict.fromkeys(cats))[:_MAX_CATEGORIES],
            references=refs[:_MAX_REFERENCES],
        )
    except Exception as e:  # noqa: BLE001 — fail-open
        logger.debug("urlhaus lookup failed: %s", e.__class__.__name__)
        return None


def _listing(value: str, ioc_type: str, source: str, label: str, ref: str) -> IocReputation:
    """A domain or address that a community feed lists. Anyone can submit to these
    feeds, and large shared sites collect listings, so this is shown to the reader
    and the model but never counts as malicious by itself."""
    return IocReputation(
        value=value, ioc_type=ioc_type, source=source, found=True,
        source_trust="community", malicious=None, score=None, label=label,
        references=[ref],
    )


# Which sources apply to each IOC type. Hashes go to OTX(file) + ThreatFox only.
_SOURCES_BY_TYPE = {
    "ipv4": (_abuseipdb, _otx, _threatfox, _urlhaus),
    "ipv6": (_abuseipdb, _otx, _threatfox, _urlhaus),
    "domain": (_otx, _threatfox, _urlhaus),
    "url": (_otx, _threatfox, _urlhaus),
    "hash": (_otx, _threatfox),
}


class _Candidate(NamedTuple):
    ioc_type: str
    value: str  # as extracted, which is what the report shows
    sent: str  # what the services are given


def _select_candidates(
    bundle: IocBundle, own_hashes: tuple[str, ...] = ()
) -> list[_Candidate]:
    """Pick up to ``_MAX_IOCS`` indicators that may be sent, in priority order.

    Priority: the file's own digests (``own_hashes``, always taken, in the order
    given) → other hashes → IPs → domains → urls. Each type capped at
    ``_MAX_PER_TYPE`` so one noisy category can't consume the whole budget.
    Within a type the values are taken in sorted order, so the same file always
    gives the same selection.
    Emails are not reputation-enriched. Indicators that must not be sent use up
    none of the budget, and two that would be sent the same way are asked once.
    """
    out: list[_Candidate] = []
    secrets = url_secrets(bundle.urls)
    seen: set[tuple[str, str]] = set()

    for digest in own_hashes:
        sent = outbound_value("hash", digest)
        if sent is not None and ("hash", sent) not in seen:
            seen.add(("hash", sent))
            out.append(_Candidate("hash", digest, sent))

    def _take(ioc_type: str, values: list[str]) -> None:
        taken = sum(1 for c in out if c.ioc_type == ioc_type)
        for value in sorted(values):
            if taken >= _MAX_PER_TYPE or len(out) >= _MAX_IOCS:
                return
            # A password or token can look like a domain or a hash. One found
            # only in the part of a link that gets stripped is never sent.
            if value.lower() in bundle.credential_only:
                continue
            if ioc_type == "hash" and (
                value.lower() in secrets or value.lower() in bundle.held_hashes
            ):
                continue
            sent = outbound_value(ioc_type, value)
            if sent is None or (ioc_type, sent) in seen:
                continue
            seen.add((ioc_type, sent))
            out.append(_Candidate(ioc_type, value, sent))
            taken += 1

    _take("hash", bundle.hashes)
    _take("ipv4", bundle.ipv4)
    _take("ipv6", bundle.ipv6)
    _take("domain", bundle.domains)
    _take("url", bundle.urls)
    return out


def _any_key_configured() -> bool:
    return bool(
        settings.abuseipdb_api_key or settings.otx_api_key or settings.abuse_ch_api_key
    )


def reputation_candidate_values(
    bundle: IocBundle | None, own_hashes: tuple[str, ...] = ()
) -> list[str]:
    """The IOC values :func:`enrich_reputation` would actually query right now.

    Mirrors the exact gating + budget logic of the real run (feature flag, key
    presence, :func:`_select_candidates`) without doing any network I/O. Returns
    ``[]`` when the feature is off or no key is set.

    The frontend uses this to tell three states apart for each IOC: a feed
    *returned a record* (it has an ``IocReputation`` entry), the IOC was
    *queried but no feed had a record* (value is in this list with no entry), or
    it was *never queried* (over the per-scan budget, or a type no feed covers,
    e.g. email). Without it, "no badge" is ambiguous between "checked, clean"
    and "not checked" — and we must never render the latter as the former.
    """
    if not settings.analyze_reputation_enabled or bundle is None:
        return []
    if not _any_key_configured():
        return []
    return [c.value for c in _select_candidates(bundle, own_hashes)]


async def enrich_reputation(
    bundle: IocBundle | None, own_hashes: tuple[str, ...] = ()
) -> list[IocReputation]:
    """Look up extracted IOCs against the reputation feeds. Never raises.

    Returns ``[]`` when the feature flag is off, no key is configured, the
    bundle is empty, or nothing drew a hit. Otherwise one
    :class:`IocReputation` per (IOC, source) that returned data — multiple
    entries per IOC value are expected (one per source).

    Fully fail-open: a network/timeout/parse error on any single lookup drops
    that lookup and the rest proceed. Concurrency keeps total added latency to
    roughly one timeout window regardless of fan-out.
    """
    if not settings.analyze_reputation_enabled or bundle is None:
        return []
    if not _any_key_configured():
        return []

    candidates = _select_candidates(bundle, own_hashes)
    if not candidates:
        return []

    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT_SECS) as client:
            lookups = [
                (c, src)
                for c in candidates
                for src in _SOURCES_BY_TYPE.get(c.ioc_type, ())
            ]
            # Each lookup never raises (all wrapped), so plain gather is safe.
            results = await asyncio.gather(
                *(src(client, c.ioc_type, c.sent) for c, src in lookups)
            )
    except Exception as e:  # noqa: BLE001 — client construction must not 500 a scan
        logger.warning("reputation: client error: %s", e.__class__.__name__)
        return []

    # Report each finding against the indicator as extracted. Its links were
    # built from what was sent.
    findings = [
        r.model_copy(update={"value": c.value})
        for (c, _src), r in zip(lookups, results, strict=True)
        if r is not None
    ]
    if findings:
        mal = sum(1 for r in findings if r.malicious)
        logger.info(
            "reputation: %d candidates -> %d feed hits (%d flagged malicious)",
            len(candidates),
            len(findings),
            mal,
        )
    return findings


__all__ = ["enrich_reputation", "reputation_candidate_values"]
