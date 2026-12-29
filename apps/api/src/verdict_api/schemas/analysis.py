"""Response envelope for ``POST /v1/analyze`` — the M2 static-analysis MVP.

Shape lives here (separate from ``routes/analyze.py``) so the same model can be
serialised by:

- ``POST /v1/analyze`` — the live analyze path
- ``GET  /v1/reports/{analysis_id}`` — fetch from the SQLite report store

Design choices worth surfacing:

1. **Everything is optional except identity fields.** Each extractor (PE/OLE/PDF
   /strings/YARA/CTI/LLM) lights up a different sub-block. A txt file gets
   identity + ``strings`` + ``iocs`` + maybe ``cti_hits``; a PE gets identity +
   ``pe`` + ``strings`` + ``iocs`` + ``yara_hits`` + ``cti_hits``. The dashboard
   renders whatever's populated. This lets us add extractors without bumping a
   schema version every time.

2. **Verdict is enum-shaped but optional.** ``verdict`` is None in #18 (no LLM
   yet); #19's LLM chain fills it in. The route returns 200 either way — caller
   shouldn't have to special-case "did the LLM run".

3. **errors[] is an audit list, not an exception channel.** Per-extractor
   failures (pefile choked on a malformed PE, oletools couldn't open a damaged
   doc) drop a string into ``errors`` and the route returns 200 with whatever
   the other extractors found. A blanket 500 here would mean a single bad
   sample takes down the whole analyze path — too aggressive.

4. **One IOC bundle shape** (``IocBundle``) is used by extraction, the report
   and the detection pack.

5. **No raw bytes anywhere.** ``strings.value`` is decoded text; binary blobs
   stay on the server side. The response is JSON-safe by construction.

Security: ``content_type`` is the client-supplied MIME header, which the L1
finding from the 2026-05-10 sanity audit said we echoed unsanitised. Validated
here via the Pydantic field regex below — anything off-shape is rejected at
serialisation time, before it lands in a dashboard render path.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, PrivateAttr, field_validator

# The longest indicator a reputation entry holds. Extraction cuts values at 2048
# characters; the form sent to a service can be a little longer (an encoded host).
_MAX_INDICATOR_LEN = 4096

# --------------------------------------------------------------------------- #
# Primitive blocks
# --------------------------------------------------------------------------- #


# Detector enums kept tight on purpose — every value here implies an extractor
# branch downstream. Adding a value without wiring an extractor leaves an
# observable "always returns no info for type X" gap.
DetectedType = Literal[
    "pe",
    "ole",          # legacy Office (doc/xls/ppt) — oletools handles
    "ooxml",        # modern Office (docx/xlsx/pptx) — zip-of-xml, oletools also handles
    "pdf",
    "macho",
    "elf",
    "zip",          # generic zip (not OOXML)
    "script",       # ps1 / sh / py / js — heuristic, strings + IOCs only
    "text",
    "unknown",
]

VerdictLabel = Literal[
    "likely_malicious",
    "suspicious",
    "clean",
    "unknown",
]


class FileType(BaseModel):
    """Output of the magic-byte sniffer in ``analyzers/detect.py``."""

    detected: DetectedType
    # First 16 bytes of the file, hex. Surfaces the actual signature the
    # detector matched — useful when "detected=unknown" so the operator can
    # eyeball "ah, that's an HFS+ image" without re-uploading.
    magic_hex: str = Field(..., max_length=32)
    # certain  — strict magic match (MZ, %PDF, ELF, OLECF, PK\x03\x04 + ooxml content-type)
    # likely   — softer heuristic (text-with-shebang → script)
    # fallback — couldn't pin it down, treating as 'unknown' or 'text'
    confidence: Literal["certain", "likely", "fallback"]


class StringHit(BaseModel):
    """One printable-ASCII / UTF-16 string pulled from the binary."""

    value: str = Field(..., max_length=512)
    offset: int = Field(..., ge=0)
    encoding: Literal["ascii", "utf-16le"] = "ascii"


class PeInfo(BaseModel):
    """``pefile``-derived facts about a PE binary."""

    machine: str | None = None       # i386 / amd64 / arm64 / unknown
    is_dll: bool = False
    is_exe: bool = False
    is_driver: bool = False
    timestamp: datetime | None = None  # IMAGE_FILE_HEADER.TimeDateStamp
    entry_point: str | None = None     # hex string
    image_base: str | None = None      # hex string

    # Section names + their entropy. High-entropy (>7.0) sections are a classic
    # packer signal worth surfacing to the LLM chain in #19.
    # entropy is None where it was not measured.
    sections: list[dict[str, str | int | float | None]] = Field(default_factory=list)

    imports: list[str] = Field(default_factory=list)  # DLL names
    # function-level: VirtualAlloc, CreateRemoteThread, ...
    suspicious_imports: list[str] = Field(default_factory=list)
    exports: list[str] = Field(default_factory=list)

    # Authenticode signature. ``signed`` is signature PRESENCE only (an embedded
    # WIN_CERTIFICATE blob exists) — NOT validity, and NOT catalog signatures
    # (many legit System32 binaries are catalog-signed with no embedded blob, so
    # signed=False does not mean untrusted). ``signer`` is the leaf cert's
    # CLAIMED common-name, extracted by ``analyzers.authenticode`` but NEVER
    # cryptographically verified — anyone can embed Microsoft's public cert, so
    # this is display/context only and never grants trust. Trust comes solely
    # from an exact known-good hash match (``enrichment.known_good``).
    signed: bool = False
    signer: str | None = None

    # Authenticode CRYPTOGRAPHIC verification (P1, 2026-06-26). Distinct from
    # ``signed`` / ``signer`` above, which are PRESENCE + CLAIMED-name only and
    # grant no trust. ``signature_verified=True`` means ``analyzers.authenticode``
    # actually validated the embedded PKCS#7 chain (message digest matches the
    # file, the chain builds to a trusted root). Fail-closed: any missing blob,
    # parse error, digest mismatch, or untrusted chain leaves it ``False``.
    # ``signature_status`` is a short machine/human reason ("verified",
    # "unsigned", "chain-untrusted", "digest-mismatch", "parse-error", ...).
    # ``publisher_trusted`` / ``publisher_name`` are set ONLY when the signature
    # verified AND the leaf cert thumbprint is on the curated trusted-publisher
    # allowlist — never derived from the forgeable ``signer`` claim. Together
    # they add a second, cert-based exoneration path (alongside the known-good
    # hash anchor) that an attacker cannot fake by embedding a public cert,
    # because the chain must cryptographically validate.
    signature_verified: bool = False
    signature_status: str | None = Field(None, max_length=120)
    publisher_trusted: bool = False
    publisher_name: str | None = Field(None, max_length=256)

    # GENERAL chain-to-trusted-root trust tier (P1 follow-up, 2026-06-27). Set
    # from the Authenticode verification + chain walk. One of:
    #   "none"              — unsigned / unverified / chain doesn't reach a
    #                         vendored public root (self-signed / attacker-rooted).
    #   "reputably_signed"  — Tier-1: signature verified AND the leaf chains to a
    #                         vendored public code-signing root CA. GENERAL — any
    #                         vendor, no allowlist.
    #   "trusted_publisher" — Tier-2: signature verified AND the leaf thumbprint
    #                         is on the curated trusted-publisher allowlist.
    #                         Narrow, hand-vouched; empty today.
    # Either tier can set a verdict to clean, but only with no contrary static
    # evidence; otherwise it at most caps likely_malicious at suspicious.
    # Display/audit + consumed deterministically by ``llm.analyze_chain``.
    signature_trust_tier: str = Field("none", max_length=32)


class OleInfo(BaseModel):
    """``oletools``-derived facts about legacy/OOXML Office files."""

    has_macros: bool = False
    macro_count: int = 0
    # AutoOpen, Document_Open, Workbook_Open, ...
    autoexec_triggers: list[str] = Field(default_factory=list)
    # Shell, CreateObject, WScript, base64 chunks
    suspicious_patterns: list[str] = Field(default_factory=list)
    # remote template injection URLs
    external_relationships: list[str] = Field(default_factory=list)
    # Those of them that can load or run content: every type but a hyperlink.
    external_loading: list[str] = Field(default_factory=list)
    # Password-protected: the contents, macros included, were not checked.
    encrypted: bool = False
    # Excel 4.0 macro sheets. Their formulas are not analysed.
    has_xlm: bool = False


class PdfInfo(BaseModel):
    """``pypdf``-derived facts about PDF files."""

    page_count: int | None = None
    has_javascript: bool = False
    has_embedded_files: bool = False
    has_launch_actions: bool = False
    has_open_action: bool = False
    # An action that may run without a click (/OpenAction or /AA).
    has_auto_action: bool = False
    has_xfa: bool = False
    # True when every object was read; the flags then come from them. None on a
    # stored report that did not record it.
    walked: bool | None = None
    # What the parsed objects show the file doing by itself: "launch",
    # "auto-script", "outward".
    parsed_actions: list[str] = Field(default_factory=list)
    # Actions, annotations and references that are not known to be harmless.
    not_inert: list[str] = Field(default_factory=list)
    # Long names in the raw bytes that no listed object holds.
    unconfirmed_keywords: list[str] = Field(default_factory=list)
    # /JS, /OpenAction, /Launch, /URI, ...
    suspicious_keywords: list[str] = Field(default_factory=list)
    embedded_filenames: list[str] = Field(default_factory=list)


class IocBundle(BaseModel):
    """Extracted indicators, by type."""

    ipv4: list[str] = Field(default_factory=list)
    ipv6: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    hashes: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)

    # Hashes that sit in a part of an address that may hold a credential. They
    # are reported like the others and never sent. Not stored or returned.
    _held_hashes: frozenset[str] = PrivateAttr(default=frozenset())

    # Domains and hashes found only in a part of an address that stripping
    # removes. The report carries them as ``credential_only``.
    _credential_only: frozenset[str] = PrivateAttr(default=frozenset())

    @property
    def credential_only(self) -> frozenset[str]:
        return self._credential_only

    def keep_local(self, values: frozenset[str]) -> None:
        self._credential_only = values

    @property
    def held_hashes(self) -> frozenset[str]:
        return self._held_hashes

    def hold_back(self, hashes: frozenset[str]) -> None:
        self._held_hashes = hashes


class YaraHit(BaseModel):
    """One matching YARA rule. ``meta`` carries the rule's ``meta:`` block as-is."""

    rule: str
    namespace: str = "default"
    tags: list[str] = Field(default_factory=list)
    meta: dict[str, str] = Field(default_factory=dict)
    # We don't ship the match strings/offsets in the API response — they bloat
    # the envelope and an attacker who can probe with crafted samples could use
    # them to bisect proprietary rule logic. Available server-side only.


class CtiHit(BaseModel):
    """One curated threat-intel match. Unused while no feed is checked."""

    ioc_type: str
    value: str
    confidence: str
    malware_family: str | None = None
    attack_type: str | None = None
    tags: list[str] = Field(default_factory=list)
    last_seen: datetime | None = None
    source: str | None = None


class Coverage(BaseModel):
    """What was checked. ``complete`` is False unless ``analyzers.coverage``
    set it, so that a new path or an old stored report is never clean."""

    complete: bool = False
    checked: list[str] = Field(default_factory=list)
    # The reasons it is not complete come first.
    not_checked: list[str] = Field(default_factory=list)


class LlmVerdict(BaseModel):
    """Output of the #19 LLM chain — Flash triage + Haiku enrichment + Sonnet
    report. None in #18 (this commit batch). Schema lives here now so commit 6
    (the cache round-trip) doesn't need a migration when #19 lands."""

    label: VerdictLabel
    confidence: float = Field(..., ge=0.0, le=1.0)
    summary: str = Field(..., max_length=4000)            # one-paragraph TL;DR
    report_markdown: str | None = None                     # Sonnet long-form
    # The model's own summary, when the code set a different label: the summary
    # above is then the code's.
    model_commentary: str | None = Field(None, max_length=4000)
    # Whether the code found anything in or about the file that speaks against
    # it. None where no chain ran, as on an older stored report.
    evidence_found: bool | None = None
    model: str | None = None                               # Sonnet model id
    latency_ms: int | None = None
    cost_usd: float | None = None

    # The concrete signals that drove this verdict, in the model's own words
    # (P2, 2026-06-26) — e.g. "verified Valve Corp Authenticode signature",
    # "OTX community pulses (advisory only, not ground truth)", "VirtualAlloc +
    # CreateRemoteThread import pair". Feeds the verdict signal-attribution log
    # so a wrong call can be traced to the inputs that produced it. Presentational
    # / audit only — never gates anything.
    decisive_signals: list[str] = Field(default_factory=list)


class CveFinding(BaseModel):
    """One CVE the LLM narrative cited, grounded against an authoritative source.

    Back-stop for CVE ids the analysis names. ``found`` is the load-bearing
    field: ``True`` = an authoritative record was returned (the other fields
    carry its data); ``False`` = **no record yet** in any source we checked,
    which the UI must render as "unverified", NOT "fabricated". Public vuln
    databases lag real disclosure, and a real-but-recent CVE the model wrongly
    doubted is exactly what motivated this grounding — so an unknown id is never
    branded fake.

    Two sources, tried in order (see ``enrichment.osv`` / ``enrichment.nvd``):
    OSV (open-source ecosystems) first, then NVD (NIST's complete CVE list) as a
    fallback for ids OSV doesn't cover — e.g. proprietary-vendor CVEs like
    Microsoft/Adobe that OSV 404s. ``source`` records which one confirmed it.

    Built by ``enrichment.osv.enrich_cves``; presentational/advisory only — it
    never changes a verdict and never gates anything.
    """

    cve_id: str = Field(..., max_length=24)        # canonical CVE-YYYY-NNNN…
    found: bool                                    # True = authoritative record
    # Which source confirmed the id: "osv" | "nvd". None when found=False.
    source: Literal["osv", "nvd"] | None = None
    summary: str | None = Field(None, max_length=1000)
    severity: str | None = Field(None, max_length=120)  # CVSS vector string
    published: datetime | None = None
    aliases: list[str] = Field(default_factory=list)     # GHSA / other ids
    references: list[str] = Field(default_factory=list)  # advisory URLs
    osv_id: str | None = Field(None, max_length=64)      # the OSV record id (OSV only)


class IocReputation(BaseModel):
    """One third-party reputation verdict for a single extracted IOC.

    Built by ``enrichment.reputation`` from a free-tier feed (AbuseIPDB / OTX /
    abuse.ch ThreatFox / abuse.ch URLhaus). Advisory / presentational only — it
    never changes the LLM verdict and never gates anything.

    ``found`` is the load-bearing field, same contract as :class:`CveFinding`:
    ``True`` = the feed returned a record for this IOC (and ``malicious`` carries
    its bad/clean call); ``False`` = the feed had nothing, or the source was
    skipped (no key, timeout, error). The UI renders ``found=False`` as "no
    reputation data on file", NEVER as "clean" — absence of evidence is not
    evidence of safety.
    """

    value: str = Field(..., max_length=_MAX_INDICATOR_LEN)  # the IOC value looked up
    ioc_type: str = Field(..., max_length=16)         # ipv4|ipv6|domain|url|hash
    source: Literal["abuseipdb", "otx", "threatfox", "urlhaus"]
    found: bool                                       # True = feed had a record
    # Provenance trust tier (P0, 2026-06-26). All current reputation feeds are
    # OSINT / community-curated, so this defaults to ``"community"``; first-party
    # curated CTI rides :class:`CtiHit` instead. The triage chain's
    # ``_file_hash_known_bad`` ground-truth check must trust ONLY ``"curated"``
    # sources — a community reputation hit on the sample's OWN hash can never by
    # itself force a "known bad" escalation. That conflation was the
    # SteamSetup.exe false-positive root cause (an OTX pulse on Steam's legit
    # installer hash drove a 95% "Likely Malicious").
    source_trust: Literal["curated", "community"] = "community"
    # The feed's bad/clean call when it returned data; None when the feed has a
    # record but no definitive verdict (e.g. OTX pulses with 0 malware tags).
    malicious: bool | None = None
    # 0-100 normalised severity/confidence (AbuseIPDB confidence score, OTX
    # pulse-derived, ThreatFox confidence). None when the source has no scalar.
    score: int | None = Field(None, ge=0, le=100)
    # Short analyst-facing summary, e.g. "abuse score 100/100 across 42 reports".
    label: str | None = Field(None, max_length=200)
    malware: list[str] = Field(default_factory=list)      # associated families
    categories: list[str] = Field(default_factory=list)   # abuse categories / tags
    references: list[str] = Field(default_factory=list)    # advisory URLs


class LolbasHit(BaseModel):
    """One living-off-the-land (LOLBAS) binary reference, mapped to MITRE ATT&CK.

    Built by ``enrichment.lolbas.detect_lolbas`` from a deterministic substring
    scan of the sample's extracted strings / imports / filename. Advisory only —
    a reference to ``rundll32.exe`` is a *corroborating* signal for the triage
    chain, never a verdict on its own (benign installers shell out to LOLBAS
    binaries too). Presentational + prompt-context use; never gates a verdict.
    """

    binary: str = Field(..., max_length=64)          # e.g. "rundll32.exe"
    technique_id: str = Field(..., max_length=16)     # MITRE id, e.g. "T1218.011"
    technique_name: str = Field(..., max_length=160)  # human-readable technique
    # Where the reference was found: "import" | "string" | "filename".
    evidence: Literal["import", "string", "filename"]


class RelatedIndicator(BaseModel):
    """One threat-intel indicator surfaced by ENRICHMENT but NOT extracted from
    the sample's own bytes (P1, 2026-06-26).

    Closes the report/IOC-section inconsistency QA caught 2026-06-26: the LLM
    narrative could cite "related hashes / C2 domains" pulled from reputation +
    CTI pivots, while the structured "Indicators of compromise" section only
    listed file-extracted IOCs (:class:`IocBundle`). Two pipelines that never
    reconciled — a reader saw indicators in prose with no structured home, and
    the IOC section appeared to disagree with the report. Every enrichment-derived
    indicator now lands here with its provenance, so the web/report layer can
    render a dedicated "Related threat-intel indicators" section that is
    guaranteed to cover anything the narrative names. Advisory / presentational
    only — never changes a verdict and never gates anything.
    """

    value: str = Field(..., max_length=_MAX_INDICATOR_LEN)
    indicator_type: str = Field(..., max_length=16)   # ipv4|ipv6|domain|url|hash
    # Where it came from: a curated CTI feed match or a community reputation hit.
    origin: Literal["cti", "reputation"]
    source_trust: Literal["curated", "community"]
    # Short human-readable provenance, e.g. "ThreatFox: Emotet C2 (curated)" or
    # "OTX: 3 community pulses (advisory)".
    label: str | None = Field(None, max_length=200)
    malware_family: str | None = Field(None, max_length=120)


# --------------------------------------------------------------------------- #
# Top-level envelope
# --------------------------------------------------------------------------- #


# RFC-6838 MIME shape: type/subtype with optional params. Bounded character
# class — no CRLF, no quotes, no <>. The audit L1 finding was that
# ``content_type`` was echoed straight from the client into the response;
# a future dashboard rendering this into HTML would have an XSS surface. Strict
# regex at the schema layer kills it at the boundary.
_CONTENT_TYPE_RE = re.compile(
    r"^[A-Za-z0-9!#$&^_.+-]{1,64}/[A-Za-z0-9!#$&^_.+-]{1,64}"
    r"(?:\s*;\s*[A-Za-z0-9!#$&^_.+-]{1,32}=[A-Za-z0-9!#$&^_.+-]{1,64}){0,4}$"
)


def is_valid_content_type(raw: str | None) -> bool:
    """Cheap shape check usable on the per-upload hot path.

    Same regex the schema field validator uses, but exposed without a
    Pydantic model construction. ``routes/analyze.py`` calls this on every
    upload to pre-sanitise the client MIME header before assembling the
    envelope — building a throwaway ``AnalysisResult`` per request just to
    re-run this regex was unnecessary overhead. The field validator below
    remains the authoritative gate at serialisation time.
    """
    if raw is None:
        return False
    return _CONTENT_TYPE_RE.match(raw) is not None


class AnalysisResult(BaseModel):
    """Top-level envelope returned by ``POST /v1/analyze``.

    Field nullability rules:
    - ``sha256``, ``size_bytes``, ``received_at``, ``file_type``, ``latency_ms``
      are always set — they're the identity + timing block, required even for
      a fully-empty file that no extractor could read.
    - ``pe`` / ``ole`` / ``pdf`` light up only when their detector matched.
    - ``verdict`` is None in #18; #19's LLM chain fills it in.
    """

    # Identity
    sha256: str = Field(..., min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")
    # Set by the report store: a random uuid4 naming this one analysis. None if
    # the report could not be stored (see ``errors``).
    analysis_id: str | None = None
    size_bytes: int = Field(..., ge=0)
    # The file's other digests, so a feed hit keyed on either is recognised.
    file_md5: str | None = Field(None, pattern=r"^[a-f0-9]{32}$")
    file_sha1: str | None = Field(None, pattern=r"^[a-f0-9]{40}$")
    filename: str | None = Field(None, max_length=255)
    content_type: str | None = Field(None, max_length=255)
    received_at: datetime

    # Detection + per-type blocks
    file_type: FileType
    pe: PeInfo | None = None
    ole: OleInfo | None = None
    pdf: PdfInfo | None = None

    # Cross-cutting extraction
    strings: list[StringHit] = Field(default_factory=list)
    iocs: IocBundle = Field(default_factory=IocBundle)
    # Listed indicators that are written only inside a credential, query or
    # fragment: left out of prompts and rules. None if not recorded.
    credential_only: list[str] | None = None
    yara_hits: list[YaraHit] = Field(default_factory=list)
    coverage: Coverage = Field(default_factory=Coverage)
    # No feed is consulted in this build, so ``cti_hits`` stays empty and
    # ``threat_feed_checked`` False. An empty list is NOT "no hits": the UI and
    # the prompts must say no feed was checked.
    cti_hits: list[CtiHit] = Field(default_factory=list)
    threat_feed_checked: bool = False
    # Behaviour-catalogue literals found anywhere in the file (never the file's
    # own bytes); the detection pack reads them.
    behavior_markers: list[str] = Field(default_factory=list)
    # Ids of the published Sigma rules that something in the file would trigger.
    # They pick rules for the detection pack and never affect the verdict. None
    # if the rules were not tried, as in a report stored before this existed.
    matched_rules: list[str] | None = None
    # Per-IOC "what it is / what it's used for" descriptors, keyed by the
    # lowercased IOC value. Deterministic, advisory/presentational only — built
    # by ``enrichment.ioc_describe.describe_iocs`` from OS-artifact + CTI + type
    # signals. Every IOC value in ``iocs`` has exactly one entry here.
    ioc_descriptors: dict[str, str] = Field(default_factory=dict)

    # Known-good OS-binary trust anchor. ``trusted_os_binary=True`` means the
    # file's sha256 exactly matched the curated known-good allowlist
    # (``enrichment.known_good``) — an unforgeable, content-intrinsic signal that
    # this IS a verified-clean operating-system binary (e.g. the real cmd.exe).
    # When set, the verdict is a deterministic ``clean`` and the LLM chain is
    # skipped (no point asking a model about a byte-for-byte known file).
    # ``trust_reason`` carries the human-readable provenance for the UI/report.
    # A forgery wearing a system-binary name has a different hash, so it never
    # lights this up — it falls through to normal triage.
    trusted_os_binary: bool = False
    trust_reason: str | None = Field(None, max_length=300)

    # LLM verdict (None until #19 lands)
    verdict: LlmVerdict | None = None

    # CVEs cited in the verdict narrative, grounded against OSV. Advisory /
    # presentational only — built by ``enrichment.osv.enrich_cves`` after the
    # verdict is computed. Empty when no CVE is cited or grounding is skipped.
    cve_findings: list[CveFinding] = Field(default_factory=list)

    # Third-party reputation verdicts for extracted IOCs, from free-tier feeds
    # (AbuseIPDB / OTX / abuse.ch). Advisory / presentational only — built by
    # ``enrichment.reputation.enrich_reputation``. Empty when the feature flag
    # is off, no keys are set, or no IOC drew a hit. May carry multiple entries
    # per IOC value (one per source that had data).
    ioc_reputation: list[IocReputation] = Field(default_factory=list)

    # IOC values that reputation enrichment actually queried this scan (the
    # gated + budget-capped candidate set). Lets the report tell "queried, no
    # feed had a record" apart from "never queried" (over budget, or a type no
    # feed covers like email) — so a missing badge is never mis-rendered as
    # "clean". Empty when the feature flag is off or no key is configured.
    reputation_checked: list[str] = Field(default_factory=list)

    # Enrichment-derived indicators that are NOT in ``iocs`` (which only holds
    # IOCs extracted from the sample's own bytes). Built after the verdict by
    # reconciling ``cti_hits`` + ``ioc_reputation`` so every "related indicator"
    # the narrative cites has a structured home — the report's IOC section can
    # no longer disagree with its own prose (the inconsistency QA caught
    # 2026-06-26). Advisory / presentational only.
    related_indicators: list[RelatedIndicator] = Field(default_factory=list)

    # Living-off-the-land (LOLBAS) binary references mapped to MITRE ATT&CK,
    # detected deterministically over the sample's strings / imports / filename
    # by ``enrichment.lolbas.detect_lolbas``. Advisory / presentational only —
    # a corroborating signal for the triage chain, never a verdict on its own.
    # Empty when no LOLBAS binary is referenced.
    lolbas_hits: list[LolbasHit] = Field(default_factory=list)

    # Operational
    latency_ms: int = Field(..., ge=0)
    # Per-extractor failures get logged here as ``"<extractor>: <reason>"``
    # strings. Empty list = clean run. The route always returns 200; this
    # is the channel for "we tried but couldn't read X".
    errors: list[str] = Field(default_factory=list)

    @field_validator("content_type")
    @classmethod
    def _content_type_shape(cls, v: str | None) -> str | None:
        """Reject anything that isn't a syntactically valid MIME header.

        Sanitises the L1 finding from the 2026-05-10 sanity audit: an attacker
        could previously POST with ``Content-Type: <script>...`` (multipart
        forms don't validate the inner part's content-type) and have the raw
        string echoed back in the analyze response. A future HTML-rendering
        dashboard would have an XSS surface. Blocking at the schema layer
        means *no* code path downstream can be tricked into trusting it.
        """
        if v is None:
            return None
        v = v.strip()
        if not v:
            return None
        if not _CONTENT_TYPE_RE.match(v):
            # Don't echo the offending value back — that itself is a sink.
            # Surface the rejection as a generic shape error.
            raise ValueError("content_type is not a valid RFC-6838 media type")
        return v

    @field_validator("reputation_checked")
    @classmethod
    def _cap_reputation_checked(cls, v: list[str]) -> list[str]:
        """Belt-and-braces bound on the queried-IOC list.

        Values are already capped upstream (the candidate selector returns at
        most ``_MAX_IOCS`` entries, each an IOC value the extraction regexes
        already length-bound). This makes the field self-defending anyway —
        same posture as ``IocReputation.value``'s cap — so no future caller
        that populates it from a different source can smuggle an oversized or
        unbounded list into a serialised envelope.
        """
        return [s[:_MAX_INDICATOR_LEN] for s in v[:64]]


class ReportSummary(BaseModel):
    """One line of the stored-report list: enough to recognise a file."""

    analysis_id: str = Field(..., max_length=36)
    filename: str | None = Field(None, max_length=255)
    sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    size_bytes: int = Field(..., ge=0)
    received_at: datetime
    file_type: DetectedType
    label: VerdictLabel | None = None  # None: no model judged the file
