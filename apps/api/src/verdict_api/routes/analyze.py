"""Static-analysis endpoints.

``POST /v1/analyze``: upload, size cap, detect, per-type extractors, strings,
IOCs, YARA, optional reputation lookups, deterministic checks, optional model
verdict. The report is stored under a new ``analysis_id`` and returned.

``GET /v1/reports``: list the stored reports, newest first.
``GET /v1/reports/{analysis_id}``: fetch a stored report.

Per-extractor failures land in ``AnalysisResult.errors[]`` and the route still
returns 200, so one bad sample cannot break the analyse path. The client's
filename and content type are sanitised before they are stored or echoed.
"""

from __future__ import annotations

import hashlib
import logging
import re
import time
import unicodedata
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool

from verdict_api import isolation
from verdict_api.analyzers import coverage as coverage_mod
from verdict_api.analyzers import detect as detect_mod
from verdict_api.analyzers import office as office_mod
from verdict_api.analyzers import pdf as pdf_mod
from verdict_api.analyzers import pe as pe_mod
from verdict_api.analyzers import strings as strings_mod
from verdict_api.analyzers import yara_scan
from verdict_api.detections.build import behavior_markers
from verdict_api.detections.rule_match import match_rules
from verdict_api.enrichment import known_good
from verdict_api.enrichment.ioc_describe import describe_iocs
from verdict_api.enrichment.ioc_extract import (
    classify_ioc_contexts,
    extract_from_analysis,
)
from verdict_api.enrichment.lolbas import detect_lolbas
from verdict_api.enrichment.osv import enrich_cves
from verdict_api.enrichment.redact import has_two_readings
from verdict_api.enrichment.related import build_related_indicators
from verdict_api.enrichment.reputation import (
    enrich_reputation,
    reputation_candidate_values,
)
from verdict_api.llm.analyze_chain import run_analyze_chain
from verdict_api.ratelimit import enforce_analyze_rate_limit
from verdict_api.routes._ids import AnalysisId, load_report
from verdict_api.schemas.analysis import (
    AnalysisResult,
    Coverage,
    FileType,
    IocBundle,
    ReportSummary,
    is_valid_content_type,
)
from verdict_api.store import reports

logger = logging.getLogger("verdict.routes.analyze")

router = APIRouter(prefix="/v1", tags=["analyze"])

# Ceiling for a single upload. Re-checked against the streaming byte count
# below, because a chunked client sends no Content-Length for the middleware.
MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MiB

# Filename cap mirrors the AnalysisResult.filename Field(max_length=255).
# Trim defensively here so a tampered multipart header can't crash schema
# construction with a ValidationError mid-flight.
_FILENAME_CAP = 255
_CONTENT_TYPE_CAP = 255  # AnalysisResult.content_type max_length

# Compressed formats that are never unpacked: gzip, 7-Zip, RAR, CAB, xz, bzip2,
# zstd, lz4 and ar (.deb).
_ARCHIVE_MAGICS = (
    b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"MSCF\0\0\0\0",
    b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"!<arch>\n",
)
# bzip2: the header, then a block or an end-of-stream marker. "BZh" alone can
# start an ordinary text.
_BZIP2_RE = re.compile(rb"BZh[1-9](?:1AY&SY|\x17rE8P\x90)")
# tar and ISO images are marked further in, and their start can look like text.
_TAR_MAGICS = (b"ustar\x0000", b"ustar  \0")
_ISO_MAGIC = b"\x01CD001"
# XML forms of a Word document: the flat package and Word 2003. Either can name
# a remote template or hold macros, and neither is parsed.
_OFFICE_XML_MARKS = (
    "schemas.microsoft.com/office/2006/xmlPackage",
    "schemas.microsoft.com/office/word/2003/wordml",
)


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
    # The shape check allows more than the schema's 255 characters.
    if len(raw) > _CONTENT_TYPE_CAP or not is_valid_content_type(raw):
        logger.info("analyze: dropped malformed content_type (sanitised to None)")
        return None
    return raw


def _safe_filename(raw: str | None) -> str | None:
    """Clean the client-supplied filename before it is stored, shown and quoted
    in detection rules.

    Removes control characters, invisible format characters (bidi overrides such
    as U+202E can show ``fdp.exe`` as ``exe.pdf``), line separators and ``<>``.
    Path separators become ``_``. A long name keeps its extension.
    """
    if not raw:
        return None
    cleaned = "".join(
        "_" if ch in "/\\" else ch
        for ch in raw
        if ch not in "<>" and unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp")
    )
    trimmed = cleaned.strip()
    if not trimmed:
        return None
    if len(trimmed) <= _FILENAME_CAP:
        return trimmed
    stem, dot, ext = trimmed.rpartition(".")
    if not dot or len(ext) > 16:
        return trimmed[:_FILENAME_CAP]
    return f"{stem[: _FILENAME_CAP - len(ext) - 1]}.{ext}"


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
    text: str,
    extra_text: list[str] | None = None,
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
      - macho/elf/script/text/unknown → no per-type extractor
      - zip and other archives → never unpacked, which ``errors`` says

    Strings + YARA + IOC always run.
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
            inside: list[str] = []
            pdf_info, ext_errs = pdf_mod.analyze(data, inside)
            errors.extend(ext_errs)
            # What compressed objects hold is scanned like the rest of the text.
            if inside:
                text = "\n".join([text, *inside])
                if extra_text is not None:
                    extra_text.extend(inside)
        except Exception as e:  # noqa: BLE001
            errors.append(f"pdf: {e.__class__.__name__}")
    elif detected == "zip":
        errors.append("zip: the files inside this archive were not unpacked or analysed")

    # Whatever the type was taken to be: a long header can look like text.
    if data.startswith(_ARCHIVE_MAGICS) or _BZIP2_RE.match(data):
        errors.append("archive: this compressed file was not unpacked or analysed")
    if data[257:265] in _TAR_MAGICS or data[0x8000:0x8006] == _ISO_MAGIC:
        errors.append("archive: this tar or ISO image was not unpacked or analysed")
    if (
        detected in ("text", "script", "unknown")
        and text.lstrip("\ufeff \t\r\n").startswith("<")
        and any(mark in text for mark in _OFFICE_XML_MARKS)
    ):
        errors.append("office: an Office document in XML form; Office analysis was not run")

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
            text=text,
            warnings=errors,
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


def _static_analysis(data: bytes, sha: str, safe_name: str | None) -> dict:
    """Every step that parses the file. Runs in a process of its own."""
    # 2. Detect file type.
    detect_notes: list[str] = []
    try:
        file_type = detect_mod.detect(data, detect_notes)
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: detect raised: %s", e.__class__.__name__)
        detect_notes.append(f"detect: {e.__class__.__name__}")
        file_type = FileType(
            detected="unknown",
            magic_hex=data[:16].hex() if data else "",
            confidence="fallback",
        )

    # 3. Per-type + cross-cutting extractors.
    text = strings_mod.full_text(data)
    inside: list[str] = []
    pe_info, ole_info, pdf_info, string_hits, iocs, yara_hits, errors = _run_extractors(
        data,
        file_type,
        text,
        inside,
    )
    if inside:
        text = "\n".join([text, *inside])
    errors[:0] = detect_notes

    # 4. The file's OWN digests. Reputation lookups are given them apart from
    # ``iocs``, which keeps listing extracted indicators only.
    # No threat-intel feed is consulted (``threat_feed_checked`` is False).
    file_md5 = hashlib.md5(data).hexdigest()  # noqa: S324 - identity digest only
    file_sha1 = hashlib.sha1(data).hexdigest()  # noqa: S324 - identity digest only

    # 4b. Per-IOC descriptors ("what it is / what it's used for"). Deterministic,
    # near-zero cost — built from OS-artifact + CTI + self-evaluated-context +
    # type signals. ``classify_ioc_contexts`` is the same per-IOC judgment the
    # triage prompt uses (malware/contact/neutral); we reconcile it into the
    # descriptor so the analyst sees why an indicator was weighted. Both calls
    # never raise, but the whole step is wrapped so a presentational miss can
    # never 500 a scan.
    try:
        ioc_contexts = classify_ioc_contexts(iocs, string_hits)
        ioc_descriptors = describe_iocs(iocs, [], ioc_contexts)
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: describe_iocs raised: %s", e.__class__.__name__)
        ioc_descriptors = {}

    # 4c. Known-good OS-binary trust anchor. An exact sha256 match against the
    # curated allowlist (enrichment.known_good) is the ONE signal that grants a
    # clean verdict without the model: the upload is byte-for-byte a known file.
    trusted_os_binary = False
    trust_reason: str | None = None
    kg = known_good.lookup(sha)
    if kg is not None:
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
            filename=safe_name, pe=pe_info, strings=string_hits, text=text
        )
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: detect_lolbas raised: %s", e.__class__.__name__)
        lolbas_hits = []

    coverage = coverage_mod.assess(
        data, file_type, safe_name, pe_info, ole_info, pdf_info, errors,
        two_hosts=has_two_readings(text),
    )
    if trusted_os_binary:
        coverage = Coverage(
            complete=True,
            checked=["exact match with a known operating-system file"],
        )

    try:
        matched_rules = match_rules(text, safe_name)
    except Exception as e:  # noqa: BLE001 - advisory, must never 500 a scan
        logger.warning("analyze: match_rules raised: %s", e.__class__.__name__)
        matched_rules = None

    return {
        "coverage": coverage,
        "file_type": file_type,
        "pe": pe_info,
        "ole": ole_info,
        "pdf": pdf_info,
        "strings": string_hits,
        "iocs": iocs,
        "yara_hits": yara_hits,
        "errors": errors,
        "file_md5": file_md5,
        "file_sha1": file_sha1,
        "ioc_descriptors": ioc_descriptors,
        "trusted_os_binary": trusted_os_binary,
        "trust_reason": trust_reason,
        "lolbas_hits": lolbas_hits,
        "behavior_markers": behavior_markers(text),
        "matched_rules": matched_rules,
    }


def _unfinished_analysis(data: bytes, reason: str) -> dict:
    """What is known when parsing did not finish: the digests, and that."""
    note = f"analysis: did not finish, {reason}"
    return {
        "file_type": FileType(
            detected="unknown", magic_hex=data[:16].hex(), confidence="fallback"
        ),
        "coverage": Coverage(not_checked=[note]),
        "pe": None, "ole": None, "pdf": None,
        "strings": [], "iocs": IocBundle(), "yara_hits": [], "errors": [note],
        "file_md5": hashlib.md5(data).hexdigest(),  # noqa: S324 - identity digest only
        "file_sha1": hashlib.sha1(data).hexdigest(),  # noqa: S324 - identity digest only
        "ioc_descriptors": {}, "trusted_os_binary": False, "trust_reason": None,
        "lolbas_hits": [], "behavior_markers": [], "matched_rules": None,
    }


def _analyse_apart(data: bytes, sha: str, safe_name: str | None) -> dict:
    try:
        return isolation.run(_static_analysis, data, sha, safe_name)
    except isolation.DidNotFinish as e:
        logger.warning("analyze: static analysis did not finish: %s", e)
        return _unfinished_analysis(data, str(e))


# --------------------------------------------------------------------------- #
# Route                                                                       #
# --------------------------------------------------------------------------- #


@router.post(
    "/analyze",
    response_model=AnalysisResult,
    dependencies=[Depends(enforce_analyze_rate_limit)],
)
async def analyze(
    file: Annotated[UploadFile, File(description="File to analyze")],
) -> AnalysisResult:
    started = time.monotonic()
    received_at = datetime.now(UTC)

    data, sha, size = await _stream_and_hash(file)

    safe_name = _safe_filename(file.filename)
    safe_ctype = _safe_content_type(file.content_type)

    # 2-4. Parsing runs in a child process with a deadline and a memory cap, and
    # the wait for it off the event loop.
    static = await run_in_threadpool(_analyse_apart, data, sha, safe_name)

    # 4b-rep. External IOC reputation enrichment (AbuseIPDB / OTX / abuse.ch).
    # Flag-gated (ANALYZE_REPUTATION_ENABLED, default off) and skips silently
    # when no key is configured. When on, it sends extracted IOC values to
    # third-party services. Fail-open: any error
    # degrades to an empty list, never 500s a scan. Advisory only — the
    # verdict is never driven solely by a reputation hit; it feeds the LLM
    # triage context.
    own_hashes = (sha, static["file_sha1"], static["file_md5"])
    try:
        ioc_reputation = await enrich_reputation(static["iocs"], own_hashes)
        # The exact IOC values that were queried (gated + budget-capped). Lets
        # the report distinguish "queried, no records" from "not checked".
        reputation_checked = reputation_candidate_values(static["iocs"], own_hashes)
    except Exception as e:  # noqa: BLE001 — presentational, must never 500 a scan
        logger.warning("analyze: enrich_reputation raised: %s", e.__class__.__name__)
        ioc_reputation = []
        reputation_checked = []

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
            cti_hits=[],
            ioc_reputation=ioc_reputation,
            extracted=static["iocs"],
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
        file_md5=static["file_md5"],
        file_sha1=static["file_sha1"],
        filename=safe_name,
        content_type=safe_ctype,
        received_at=received_at,
        file_type=static["file_type"],
        pe=static["pe"],
        ole=static["ole"],
        pdf=static["pdf"],
        strings=static["strings"],
        iocs=static["iocs"],
        credential_only=sorted(static["iocs"].credential_only),
        yara_hits=static["yara_hits"],
        coverage=static["coverage"],
        ioc_descriptors=static["ioc_descriptors"],
        ioc_reputation=ioc_reputation,
        reputation_checked=reputation_checked,
        related_indicators=related_indicators,
        lolbas_hits=static["lolbas_hits"],
        behavior_markers=static["behavior_markers"],
        matched_rules=static["matched_rules"],
        trusted_os_binary=static["trusted_os_binary"],
        trust_reason=static["trust_reason"],
        verdict=None,  # filled by #19 chain below (skipped if trusted_os_binary)
        latency_ms=int((time.monotonic() - started) * 1000),
        errors=static["errors"],
    )

    # 5b. #19 LLM verdict chain. Best-effort — failures never bubble to the
    # user. ``run_analyze_chain`` returns None when the chain is skipped
    # (no API key / no SDK / no extractable signals); on partial failure it
    # returns ``LlmVerdict(label="unknown", ...)`` with whichever cost +
    # latency was already spent. The route-level try/except is belt and
    # braces in case the chain itself raises despite its own guards.
    try:
        verdict = await run_analyze_chain(
            result, sample_bytes=data,
        )
    except Exception as e:  # noqa: BLE001
        logger.warning(
            "analyze: run_analyze_chain raised: %s",
            e.__class__.__name__,
        )
        verdict = None
        # Without this the report would look like one made without a key.
        result = result.model_copy(
            update={"errors": [*result.errors, f"verdict: {e.__class__.__name__}"]}
        )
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

    # 6. Store it under its own id. A full disk or a locked file must not
    # throw away a finished analysis, so a failure is reported in ``errors``.
    try:
        return await run_in_threadpool(reports.add, result)
    except Exception as e:  # noqa: BLE001
        logger.warning("analyze: store raised: %s", e.__class__.__name__)
        return result.model_copy(
            update={"errors": [*result.errors, f"store: {e.__class__.__name__}"]}
        )


@router.get("/reports", response_model=list[ReportSummary])
async def list_reports() -> list[ReportSummary]:
    return await run_in_threadpool(reports.recent)


@router.get("/reports/{analysis_id}", response_model=AnalysisResult)
async def get_report(analysis_id: AnalysisId) -> AnalysisResult:
    return await load_report(analysis_id)
