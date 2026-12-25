"""Static-analysis endpoint — the live M2 pipeline.

End-to-end flow (commit 8/8 of #18):

  upload → auth → rate-limit → stream-read (sha256 + size cap)
        → cache lookup ↘ hit → bump_hit + return cached AnalysisResult
        → cache miss   ↘ detect → per-type extractors (PE/Office/PDF)
                       → strings → IOC extract → YARA scan
                       → CTI feed lookup (CTI mirror)
                       → assemble AnalysisResult
                       → put_cached (best-effort)
                       → return

Auth: shared ``X-Verdict-Token`` (same secret as /v1/alerts/ingest, /v1/reports).
Required precondition for #19's LLM chain. Token-unset is testbed-only.

Rate limit: per-IP sliding window, 30 req/min/IP (commit 7's primitive).
A 429 here is the last cheap brake before #19's LLM chain runs up the
Anthropic bill on a runaway caller.

Cache: sha256-keyed JSONB on Neon (commit 6). TTL + schema_version filtered
at read time. A hit short-circuits all extractors, returning the previously-
computed AnalysisResult and bumping hit_count for telemetry. Cache failures
degrade gracefully — the route always tries the full extraction path if the
cache is unreachable.

Errors: per-extractor failures land in ``AnalysisResult.errors[]`` and the
route returns 200. A blanket 500 here means one bad sample kills the
analyse path for everyone — too aggressive. Hard 400/413/401/429 only on
upload-shape, auth, and rate-limit violations.

L1 finding (2026-05-10 sanity audit) — the client-supplied content_type is
validated against an RFC-6838 regex at the schema layer (AnalysisResult
field validator). A malformed value (or any embedded HTML/<script>) is
dropped to None here BEFORE landing in the response, so a future
HTML-rendering dashboard never trusts a tainted MIME header.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile

from verdict_api.analyzers import detect as detect_mod
from verdict_api.analyzers import office as office_mod
from verdict_api.analyzers import pdf as pdf_mod
from verdict_api.analyzers import pe as pe_mod
from verdict_api.analyzers import strings as strings_mod
from verdict_api.analyzers import yara_scan
from verdict_api.auth import Principal, verify_user_or_token
from verdict_api.config import settings
from verdict_api.db.cache import bump_hit, get_cached, put_cached
from verdict_api.db.users import bump_quota, upsert_user
from verdict_api.enrichment import known_good
from verdict_api.enrichment.cti import lookup_iocs
from verdict_api.enrichment.ioc_describe import describe_iocs
from verdict_api.enrichment.ioc_extract import (
    bundle_to_legacy_dict,
    classify_ioc_contexts,
    extract_from_analysis,
)
from verdict_api.enrichment.lolbas import detect_lolbas
from verdict_api.enrichment.osv import enrich_cves
from verdict_api.enrichment.related import build_related_indicators
from verdict_api.enrichment.reputation import (
    enrich_reputation,
    reputation_candidate_values,
)
from verdict_api.llm.analyze_chain import run_analyze_chain
from verdict_api.ratelimit import (
    _ip_for_log,
    bump_service_daily_ip,
    client_ip_for,
    enforce_analyze_rate_limit,
)
from verdict_api.schemas.analysis import (
    AnalysisResult,
    CtiHit,
    FileType,
    IocBundle,
    is_valid_content_type,
)

logger = logging.getLogger("verdict.routes.analyze")

router = APIRouter(prefix="/v1", tags=["analyze"])

# Free-tier ceiling for a single upload. Re-checked against the streaming
# byte count below — the middleware Content-Length pre-check catches the
# common case but a chunked client could still try to slip past.
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB

# Filename cap mirrors the AnalysisResult.filename Field(max_length=255).
# Trim defensively here so a tampered multipart header can't crash schema
# construction with a ValidationError mid-flight.
_FILENAME_CAP = 255


# --------------------------------------------------------------------------- #
# Helpers                                                                     #
# --------------------------------------------------------------------------- #


def _safe_content_type(raw: str | None) -> str | None:
    """Strip the client-supplied content_type to None if it doesn't pass the
    AnalysisResult schema regex.

    Delegates to ``schemas.analysis.is_valid_content_type`` so the regex stays
    single-sourced with the field validator. Cheaper than building a throwaway
    ``AnalysisResult`` per upload just to re-run the same check.
    """
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    if not is_valid_content_type(raw):
        logger.info("analyze: dropped malformed content_type (sanitised to None)")
        return None
    return raw


def _safe_filename(raw: str | None) -> str | None:
    """Sanitise the client-supplied multipart filename before it is stored in
    the AnalysisResult and later echoed to the dashboard.

    The filename is fully attacker-controlled (multipart ``Content-Disposition``
    header) and flows untrusted into the JSON response, the analyses table, and
    eventually an HTML-rendering UI. We:

    * strip C0/C1 control characters (incl. NUL, CR/LF — header/log injection)
      and the Unicode line/paragraph separators;
    * strip the HTML-significant ``<`` ``>`` so a name like
      ``<img src=x onerror=…>.docx`` can't seed stored XSS in a future
      dashboard that forgets to escape (defence-in-depth — the UI must still
      escape, but the value is clean at rest);
    * collapse to None if nothing printable survives;
    * cap to ``_FILENAME_CAP`` (mirrors AnalysisResult.filename max_length=255)
      so a tampered header can't crash schema construction.

    Sanity audit F4 (2026-06-04).
    """
    if not raw:
        return None
    # Drop control chars (C0 0x00-0x1F, DEL 0x7F, C1 0x80-0x9F) + Unicode
    # LINE/PARAGRAPH SEPARATOR, and the HTML metacharacters < >.
    cleaned = "".join(
        ch
        for ch in raw
        if ch not in "<>"
        and not (ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F)
        and ch not in ("\u2028", "\u2029")
    )
    trimmed = cleaned.strip()
    if not trimmed:
        return None
    return trimmed[:_FILENAME_CAP]


def _file_hash_flagged_malicious(
    file_hashes: set[str], cti_hits: list[CtiHit]
) -> bool:
    """True if any of the uploaded file's OWN hashes appears in the CTI feed.

    Defensive guard on the known-good trust grant: "CTI is ground truth" must
    win over the allowlist. As of 2026-06-18 the pipeline DOES look up the
    file's own md5/sha1/sha256 against the feed (see the self-hash lookup in
    the route), so an entry that is simultaneously allowlisted AND known-bad
    must NOT be trusted — this guard is now load-bearing, not just belt-and-
    braces. ``file_hashes`` is the lowercased set of the file's own digests;
    compared case-insensitively against the hash-typed CTI hits only.
    """
    return any(
        h.ioc_type in ("md5", "sha1", "sha256") and h.value.lower() in file_hashes
        for h in cti_hits
    )


async def _stream_and_hash(file: UploadFile) -> tuple[bytes, str, int]:
    """Stream the upload, computing sha256 and enforcing the size cap.

    Returns (data, sha256_hex, size). Buffers fully into memory — bounded
    by ``MAX_UPLOAD_BYTES`` (25 MiB) so the worst case is a 25 MB allocation
    per concurrent request. The extractors all need bytes-in-hand (pefile,
    oletools, pypdf operate on full buffers) so streaming-to-disk would
    just delay the same memory pressure.
    """
    digest = hashlib.sha256()
    chunks: list[bytes] = []
    total = 0
    while chunk := await file.read(1024 * 1024):
        total += len(chunk)
        if total > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"file exceeds {MAX_UPLOAD_BYTES} bytes",
            )
        digest.update(chunk)
        chunks.append(chunk)

    if total == 0:
        raise HTTPException(status_code=400, detail="empty upload")

    return b"".join(chunks), digest.hexdigest(), total


def _run_extractors(
    data: bytes,
    file_type: FileType,
) -> tuple[
    object | None,  # PeInfo | None
    object | None,  # OleInfo | None
    object | None,  # PdfInfo | None
    list,  # StringHit list
    IocBundle,
    list,  # YaraHit list
    list[str],  # errors
]:
    """Run the per-type + cross-cutting extractors. Errors collected, never raised.

    Branching by ``file_type.detected``:
      - pe                → pe.analyze
      - ole / ooxml       → office.analyze (handles both)
      - pdf               → pdf.analyze
      - macho/elf/zip/script/text/unknown → no per-type extractor

    Strings + YARA + IOC always run. CTI lookup happens after this returns
    because it's async.
    """
    errors: list[str] = []
    pe_info = None
    ole_info = None
    pdf_info = None

    detected = file_type.detected

    if detected == "pe":
        try:
            pe_info, ext_errs = pe_mod.analyze(data)
            errors.extend(ext_errs)
        except Exception as e:  # noqa: BLE001
            errors.append(f"pe: {e.__class__.__name__}")
    elif detected in ("ole", "ooxml"):
        try:
            ole_info, ext_errs = office_mod.analyze(data)
            errors.extend(ext_errs)
        except Exception as e:  # noqa: BLE001
            errors.append(f"office: {e.__class__.__name__}")
    elif detected == "pdf":
        try:
            pdf_info, ext_errs = pdf_mod.analyze(data)
            errors.extend(ext_errs)
        except Exception as e:  # noqa: BLE001
            errors.append(f"pdf: {e.__class__.__name__}")

    # Strings — always.
    try:
        string_hits, str_errs = strings_mod.extract(data)
        errors.extend(str_errs)
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: strings.extract raised: %s", e.__class__.__name__)
        string_hits = []
        errors.append(f"strings: {e.__class__.__name__}")

    # IOC extraction from the analyser outputs.
    try:
        iocs = extract_from_analysis(
            raw_strings=string_hits,
            pe=pe_info,
            ole=ole_info,
            pdf=pdf_info,
        )
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: ioc_extract raised: %s", e.__class__.__name__)
        iocs = IocBundle()
        errors.append(f"ioc_extract: {e.__class__.__name__}")

    # YARA — always (the scanner self-skips when yara-python is missing).
    try:
        yara_hits, yara_errs = yara_scan.scan(data)
        errors.extend(yara_errs)
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: yara_scan raised: %s", e.__class__.__name__)
        yara_hits = []
        errors.append(f"yara: {e.__class__.__name__}")

    return pe_info, ole_info, pdf_info, string_hits, iocs, yara_hits, errors


async def _cti_lookup(iocs: IocBundle) -> tuple[list[CtiHit], list[str]]:
    """CTI feed lookup against the CTI mirror.

    Returns (hits, errors). The cti module is best-effort and never raises,
    so the error list is empty in practice — kept as a return slot to match
    the extractor contract and surface future-mode failures cleanly.
    """
    legacy = bundle_to_legacy_dict(iocs)
    try:
        matches = await lookup_iocs(legacy)
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: cti.lookup_iocs raised: %s", e.__class__.__name__)
        return [], [f"cti: {e.__class__.__name__}"]

    hits = [
        CtiHit(
            ioc_type=m.ioc_type,
            value=m.value,
            confidence=m.confidence,
            malware_family=m.malware_family,
            attack_type=m.attack_type,
            tags=list(m.tags),
            last_seen=m.last_seen,
            source=m.source,
        )
        for m in matches
    ]
    return hits, []


# --------------------------------------------------------------------------- #
# Route                                                                       #
# --------------------------------------------------------------------------- #


@router.post(
    "/analyze",
    response_model=AnalysisResult,
    dependencies=[Depends(enforce_analyze_rate_limit)],
)
async def analyze(
    request: Request,
    file: Annotated[UploadFile, File(description="File to analyze")],
    principal: Annotated[Principal, Depends(verify_user_or_token)] = None,  # type: ignore[assignment]
) -> AnalysisResult:
    started = time.monotonic()
    received_at = datetime.now(UTC)

    data, sha, size = await _stream_and_hash(file)

    safe_name = _safe_filename(file.filename)
    safe_ctype = _safe_content_type(file.content_type)

    # M2-UI: user-principal bookkeeping + cache lookup, overlapped.
    #
    # upsert_user (refresh last_seen / backfill email) and get_cached read &
    # write DISJOINT tables (`users` vs `analyses` / `user_analyses`) and have
    # no data dependency on each other, so we run them concurrently with
    # asyncio.gather to shave one Neon round-trip off the INTERACTIVE critical
    # path — a paying user is watching the progress bar. The serial wall time
    # (upsert + lookup) collapses to max(upsert, lookup).
    #
    # Safe wrt the quota gate's hard precondition: `_sync_bump_quota` RAISES if
    # the user row is absent ("call upsert_user before bump_quota"). gather
    # awaits BOTH coroutines to completion, so by the time we reach bump_quota
    # on a cache miss below, the upsert has finished — ordering is preserved,
    # not weakened. upsert_user swallows its own DB errors (last_seen isn't
    # load-bearing) so it cannot make gather raise; get_cached can raise
    # exactly as it does when awaited directly today (unchanged 500 path).
    #
    # Cache is ownership-aware: user principals see only their own rows;
    # service principals see everything — and skip both upsert and quota
    # (testbed + Wazuh integrator path).
    if principal is not None and principal.kind == "user":
        _, cached = await asyncio.gather(
            upsert_user(clerk_user_id=principal.user_id, email=principal.email),
            get_cached(sha, principal=principal),
        )
    else:
        # 1. Cache lookup. Hit short-circuits the entire extraction path.
        cached = await get_cached(sha, principal=principal)
    if cached is not None:
        # Best-effort hit-counter bump. Don't block the response on it.
        try:
            await bump_hit(sha, principal=principal)
        except Exception as e:  # noqa: BLE001
            logger.debug("analyze: bump_hit failed: %s", e.__class__.__name__)
        # The cached envelope preserves its original received_at + latency.
        # We mark cached=True and overwrite latency_ms to reflect THIS
        # request's lookup time, not the original extraction time, so the
        # dashboard's "latency" surface is honest.
        # NOTE: cache hits do NOT count against quota — the locked plan
        # explicitly says only fresh analyses bump the counter.
        latency_ms = int((time.monotonic() - started) * 1000)
        return cached.model_copy(update={"cached": True, "latency_ms": latency_ms})

    # 1b. Quota gate — only for user principals, and only AFTER a confirmed
    # cache miss (hits are free). bump_quota is atomic check-and-bump under
    # pg_advisory_xact_lock; returns (False, state) when the user is at
    # their daily limit. The {"error": "quota_exceeded", "quota": state}
    # detail shape is part of the contract — the web layer pattern-matches
    # on it.
    # Tier drives chain DEPTH below (community = triage-only). It stays None
    # for service principals (testbed / Wazuh integrator), who skip the quota
    # lookup and get the full chain.
    chain_tier: str | None = None
    if principal is not None and principal.kind == "user":
        allowed, quota_state = await bump_quota(principal.user_id)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail={"error": "quota_exceeded", "quota": quota_state},
            )
        chain_tier = quota_state.get("tier")
    else:
        # Service-token / unauthenticated path (Wazuh integrator, testbed):
        # no per-user row to key a quota on, so SKIP per-user quota by design.
        # Apply instead the per-source-IP DAILY fresh-analysis ceiling
        # (pentest F2) — a coarse defence-in-depth backstop UNDER the Anthropic
        # workspace spend cap so a leaked service token can't farm unbounded
        # LLM spend. Counts only this confirmed cache MISS. bump_service_daily_ip
        # fails OPEN on a DB blip (the per-minute limiter + workspace cap still
        # brake), so a transient Neon issue never locks out a legit integrator.
        trust_proxy = settings.environment == "production"
        client_ip = client_ip_for(request, trust_proxy_headers=trust_proxy)
        svc_allowed, svc_used = await bump_service_daily_ip(client_ip)
        if not svc_allowed:
            logger.warning(
                "analyze: service daily IP cap exceeded client=%s used=%d cap=%d",
                _ip_for_log(client_ip),
                svc_used,
                settings.analyze_service_daily_ip_cap,
            )
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "service_daily_cap_exceeded",
                    "cap": settings.analyze_service_daily_ip_cap,
                    "used": svc_used,
                },
                headers={"Retry-After": "3600"},
            )

    # 2. Detect file type.
    try:
        file_type = detect_mod.detect(data)
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: detect raised: %s", e.__class__.__name__)
        file_type = FileType(
            detected="unknown",
            magic_hex=data[:16].hex() if data else "",
            confidence="fallback",
        )

    # 3. Per-type + cross-cutting extractors.
    pe_info, ole_info, pdf_info, string_hits, iocs, yara_hits, errors = _run_extractors(
        data,
        file_type,
    )

    # 4. CTI lookup. As of 2026-06-18 we also look up the file's OWN digests
    # (sha256 already in hand; md5/sha1 are cheap over the already-buffered
    # bytes) — a sample whose own hash is known-bad is the strongest possible
    # signal, the mirror image of the known-good short-circuit. The file hashes
    # are merged into the bundle passed to the intel lookups ONLY; the displayed
    # ``iocs`` stay unchanged so the report's IOC table keeps listing only
    # *extracted* indicators, not the file's own digest.
    file_md5 = hashlib.md5(data).hexdigest()  # noqa: S324 — identity digest only
    file_sha1 = hashlib.sha1(data).hexdigest()  # noqa: S324 — identity digest only
    file_hashes = {sha.lower(), file_md5, file_sha1}
    intel_iocs = iocs.model_copy(
        update={"hashes": list({*(h.lower() for h in iocs.hashes), *file_hashes})}
    )
    cti_hits, cti_errs = await _cti_lookup(intel_iocs)
    errors.extend(cti_errs)

    # 4b. Per-IOC descriptors ("what it is / what it's used for"). Deterministic,
    # near-zero cost — built from OS-artifact + CTI + self-evaluated-context +
    # type signals. ``classify_ioc_contexts`` is the same per-IOC judgment the
    # triage prompt uses (malware/contact/neutral); we reconcile it into the
    # descriptor so the analyst sees why an indicator was weighted. Both calls
    # never raise, but the whole step is wrapped so a presentational miss can
    # never 500 a scan.
    try:
        ioc_contexts = classify_ioc_contexts(iocs, string_hits)
        ioc_descriptors = describe_iocs(iocs, cti_hits, ioc_contexts)
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: describe_iocs raised: %s", e.__class__.__name__)
        ioc_descriptors = {}

    # 4b-rep. External IOC reputation enrichment (AbuseIPDB / OTX / abuse.ch).
    # Flag-gated (ANALYZE_REPUTATION_ENABLED, default off) and skips silently
    # when no key is configured. Egresses extracted IOC values to third-party
    # feeds — disclosed in the privacy policy / ToS. Fail-open: any error
    # degrades to an empty list, never 500s a scan. Advisory only — the
    # verdict is never driven solely by a reputation hit; it feeds the LLM
    # triage context alongside CTI.
    try:
        ioc_reputation = await enrich_reputation(intel_iocs)
        # The exact IOC values that were queried (gated + budget-capped). Lets
        # the report distinguish "queried, no records" from "not checked".
        reputation_checked = reputation_candidate_values(intel_iocs)
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: enrich_reputation raised: %s", e.__class__.__name__)
        ioc_reputation = []
        reputation_checked = []

    # 4c. Known-good OS-binary trust anchor. An exact sha256 match against the
    # curated allowlist (enrichment.known_good) is the ONE signal that grants a
    # clean verdict without the LLM — it's unforgeable (the upload is byte-for-
    # byte a file we verified, e.g. the real cmd.exe). Guarded by a defensive
    # CTI override: if the file's OWN hash somehow appears in the malicious
    # mirror, we refuse the trust grant and let the normal chain run. (Seed
    # entries are CTI-cleared at seed time, and the file hash isn't currently
    # CTI-looked-up, so this is belt-and-braces — but "CTI is ground truth"
    # must hold even if a future change starts looking up the file hash.)
    trusted_os_binary = False
    trust_reason: str | None = None
    kg = known_good.lookup(sha)
    if kg is not None and not _file_hash_flagged_malicious(file_hashes, cti_hits):
        trusted_os_binary = True
        signer_note = f", signed “{kg.signer}”" if kg.signer else ""
        trust_reason = (
            f"Known-good operating-system binary: sha256 matches {kg.name} "
            f"from {kg.os_build}{signer_note}. Verified clean by exact content "
            f"hash."
        )

    # 4d. LOLBAS / living-off-the-land detection mapped to MITRE ATT&CK.
    # Deterministic substring scan over the sample's strings / imports /
    # filename. Advisory — a corroborating signal for triage, never a verdict
    # alone. Never raises (the detector is internally guarded), but wrapped here
    # too so a presentational miss can never 500 a scan. Built BEFORE envelope
    # assembly so the triage chain (5b) sees it.
    try:
        lolbas_hits = detect_lolbas(
            filename=safe_name, pe=pe_info, strings=string_hits
        )
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: detect_lolbas raised: %s", e.__class__.__name__)
        lolbas_hits = []

    # 4e. Related threat-intel indicators. Reconciles enrichment-derived
    # indicators (curated CTI + community reputation pivots) that are NOT in the
    # sample's own extracted ``iocs`` into one structured list, so every
    # "related hash / C2" the verdict narrative cites has a home and the report's
    # IOC section can't disagree with its prose (QA inconsistency, 2026-06-26).
    # Excludes the file's OWN sha256 (that's the sample, not a related indicator
    # — the SteamSetup false-positive case). Pure + deterministic; wrapped so a
    # presentational miss can never 500 a scan.
    try:
        related_indicators = build_related_indicators(
            cti_hits=cti_hits,
            ioc_reputation=ioc_reputation,
            extracted=iocs,
            self_sha256=sha,
        )
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning(
            "analyze: build_related_indicators raised: %s", e.__class__.__name__
        )
        related_indicators = []

    # 5. Assemble envelope.
    result = AnalysisResult(
        sha256=sha,
        size_bytes=size,
        file_md5=file_md5,
        file_sha1=file_sha1,
        filename=safe_name,
        content_type=safe_ctype,
        received_at=received_at,
        file_type=file_type,
        pe=pe_info,
        ole=ole_info,
        pdf=pdf_info,
        strings=string_hits,
        iocs=iocs,
        yara_hits=yara_hits,
        cti_hits=cti_hits,
        ioc_descriptors=ioc_descriptors,
        ioc_reputation=ioc_reputation,
        reputation_checked=reputation_checked,
        related_indicators=related_indicators,
        lolbas_hits=lolbas_hits,
        trusted_os_binary=trusted_os_binary,
        trust_reason=trust_reason,
        verdict=None,  # filled by #19 chain below (skipped if trusted_os_binary)
        cached=False,
        latency_ms=int((time.monotonic() - started) * 1000),
        errors=errors,
    )

    # 5b. #19 LLM verdict chain. Best-effort — failures never bubble to the
    # user. ``run_analyze_chain`` returns None when the chain is skipped
    # (no API key / no SDK / no extractable signals); on partial failure it
    # returns ``LlmVerdict(label="unknown", ...)`` with whichever cost +
    # latency was already spent. The route-level try/except is belt and
    # braces in case the chain itself raises despite its own guards.
    try:
        verdict = await run_analyze_chain(
            result, tier=chain_tier, sample_bytes=data,
        )
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "analyze: run_analyze_chain raised: %s",
            e.__class__.__name__,
        )
        verdict = None
    # 5c. OSV CVE grounding. The verdict narrative may cite CVE ids; we ground
    # each against OSV (api.osv.dev) so a real-but-recent CVE the model doubted
    # is confirmed, and a hallucinated one is flagged "unverified" (NOT "fake").
    # Egresses only the public CVE id string — no user sample/IOC. Best-effort:
    # fail-open so a grounding miss can never 500 a scan.
    try:
        cve_findings = await enrich_cves(verdict)
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: enrich_cves raised: %s", e.__class__.__name__)
        cve_findings = []

    # Recompute envelope latency AFTER the chain so the surface number
    # reflects the full end-to-end wall time. Per-step LLM latency stays
    # inside LlmVerdict.latency_ms for the dashboard's decomposition.
    result = result.model_copy(
        update={
            "verdict": verdict,
            "cve_findings": cve_findings,
            "latency_ms": int((time.monotonic() - started) * 1000),
        }
    )

    # 6. UPSERT cache. Best-effort — never blocks the response on a DB failure.
    # Ownership stamping: user-token writes carry clerk_user_id=user_id;
    # service-token writes carry clerk_user_id=NULL.
    try:
        await put_cached(result, filename_hint=safe_name, principal=principal)
    except Exception as e:  # noqa: BLE001
        logger.debug("analyze: put_cached failed: %s", e.__class__.__name__)

    return result
