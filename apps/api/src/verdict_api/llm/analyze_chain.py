"""LLM verdict chain for ``POST /v1/analyze`` — TODO #19.

Three-step chain that fills ``AnalysisResult.verdict`` after the static-
analysis extractors have run:

  1. Triage  — Haiku 4.5 classifies the sample (likely_malicious / suspicious
               / clean / unknown). Cheap, always-on (unless extractors found
               nothing at all).
  2. Enrich  — Haiku 4.5 narrates the IOC / CTI-hit context, but only if
               triage said the sample looks malicious/suspicious AND there
               are signals worth enriching.
  3. Report  — Sonnet writes the long-form markdown report, but only if the
               sample is likely_malicious. Suspicious doesn't justify a
               Sonnet call yet — Pro-tier unit economics depend on the
               long-form call firing for a minority of samples.

Why Haiku for triage (not Flash, as the business plan calls for): the Gemini
SDK isn't in the codebase today and Haiku triage is already cheap enough
(~$0.0003/call) that the Pro-tier $49/mo budget holds. Flash slot reopens
when Pro volume justifies a second vendor relationship. See the 2026-05-17
handoff doc under ``docs/handoff/`` for the full rationale.

Security: every attacker-shaped field (filename, content_type, PE imports,
strings, IOC values, CTI tags, YARA rule meta) is wrapped in
``<untrusted>...</untrusted>`` via ``_prompt_safety.wrap_untrusted``. The
system prompts include ``UNTRUSTED_TAG_CONTRACT`` so the model is told to
treat anything inside those tags as evidence, not instructions. Mirrors the
shape used by ``correlation/pipeline.py`` and ``routes/alerts.py``.

Failure model: ``run_analyze_chain`` NEVER raises. Per-step failures land as
``LlmVerdict(label="unknown", summary="...")`` so the route's response
contract stays intact. The route-level try/except is a belt + braces.
"""

from __future__ import annotations

import json
import logging
import time
from datetime import UTC, datetime
from typing import Any

from verdict_api import telemetry
from verdict_api.config import settings
from verdict_api.enrichment import known_good
from verdict_api.enrichment.ioc_extract import classify_ioc_contexts
from verdict_api.llm._prompt_safety import (
    UNTRUSTED_TAG_CONTRACT,
    wrap_untrusted,
)
from verdict_api.llm.investigate import (
    ToolContext,
    build_investigation_prompt,
    run_investigation,
)
from verdict_api.schemas.analysis import (
    AnalysisResult,
    LlmVerdict,
    VerdictLabel,
)

logger = logging.getLogger("verdict.llm.analyze_chain")

# --------------------------------------------------------------------------- #
# Model + token + timeout configuration
# --------------------------------------------------------------------------- #

_HAIKU_MODEL = "claude-haiku-4-5-20251001"
_HAIKU_TRIAGE_MAX_TOKENS = 256
_HAIKU_ENRICH_MAX_TOKENS = 512
# 2026-06-12 (truncation fix): raised 800 → 1400. The 800 cap was set assuming
# a <=450-word report fits in ~600 tokens, but markdown structure (headers,
# bullets, bold, code spans) inflates token count well past that, and the model
# routinely overran the word budget. A real report (sha 2020b3a1…) was clipped
# mid-sentence at "Check if" — exactly at the 800-token wall (~3000 chars). The
# cap MUST exceed the worst-case length the prompt permits, or a compliant
# report still truncates. The prompt now budgets <=500 words and mandates
# structural completeness (no section left mid-sentence); 1400 tokens gives that
# a comfortable margin (~500 structured-markdown words ≈ 950-1100 tokens) so the
# hard stop is never the thing that ends the report. Output cost scales with
# *actual* tokens emitted, not the cap — a tight report still costs little; the
# cap only prevents a runaway. Watch for abrupt endings; if seen, the prompt
# (not the cap) is overrunning and should be tightened.
_SONNET_MAX_TOKENS = 1400

# Triage must come back fast or skip. Sonnet correlation uses 40s; Haiku
# triage is a 256-token classify, so 8s is plenty and bounds the worst-case
# block on the 60s analyze rate-limit window.
_HAIKU_TIMEOUT_SECS = 8.0
_SONNET_TIMEOUT_SECS = 40.0

# Module-level Anthropic client. Lazy-initialised on first call. Three separate
# clients across alerts.py / correlation/pipeline.py / analyze_chain.py is
# wasteful (three HTTPX pools) but cheap in absolute terms; consolidation is a
# follow-up not on the critical path for #19.
_anthropic_client: Any = None

# --------------------------------------------------------------------------- #
# System prompts
# --------------------------------------------------------------------------- #

# 2026-05-21 (layer-2 hardening — analyst-perspective triage rules):
#
# The original triage prompt (pre-2026-05-21) just dumped the extraction
# summary and asked for a label. That produced the verdict-technical-deck.pdf
# false-positive — a benign internal pitch deck got flagged 72% suspicious
# because the model saw PDF dictionary names (/AA), HeadlessChrome metadata
# (every Slides-export PDF has this), and the uploader's own contact details
# extracted as IOCs, and treated each as additive evidence of malice.
#
# A human security analyst doesn't reason that way. They establish:
#   1. What is this file's natural file type and does it have any
#      execution-capable structure (macros, embedded JS, /Launch actions)?
#   2. Are any of the extracted IOCs in the threat-intel feed? Zero hits
#      on a large feed is strong evidence of innocuousness, not nothing.
#   3. Does the surrounding text context suggest the IOCs are contact
#      information (their normal home in a business doc) or operational
#      malware indicators (C2, beacon, exfil shape)?
#   4. Is there ANY YARA hit? Without YARA + without CTI + without
#      execution-capable structure, "suspicious" is overcalling.
#
# This rewrite encodes those rules explicitly + provides base rates for
# the common false-positive features so the model knows to discount them.
# Few-shot examples below pin the decision boundary.

_TRIAGE_FEW_SHOT_EXAMPLES = (
    "FEW-SHOT EXAMPLES (study these — they define the decision boundary):\n\n"
    "EXAMPLE A — PITCH DECK / BUSINESS DOC (verdict: clean)\n"
    "  Input shape: PDF, /AA + /OpenAction in keywords (PDFs with form fields "
    "have these), no /JS, no /Launch, no /EmbeddedFile, ~10-30 pages. IOCs: "
    "2-4 contact-context emails/domains (e.g. team email, company website). "
    "No CTI hits, no YARA hits.\n"
    "  Correct verdict: {\"label\":\"clean\",\"confidence\":0.85,"
    "\"summary\":\"PDF with form-action keywords typical of business documents; "
    "extracted IOCs match contact-information context with zero threat-intel "
    "hits.\"}\n\n"
    "EXAMPLE B — WEAPONISED PDF (verdict: likely_malicious)\n"
    "  Input shape: PDF, /JS + /OpenAction + /Launch + /JBIG2Decode in keywords, "
    "embedded JS object detected, multiple obfuscated strings, suspicious-pattern "
    "strings like 'eval(unescape(' or 'app.alert' chains.\n"
    "  Correct verdict: {\"label\":\"likely_malicious\",\"confidence\":0.92,"
    "\"summary\":\"PDF with auto-execute JavaScript via /OpenAction, /Launch action, "
    "and JBIG2 decoder surface; classic exploit-PDF shape.\"}\n\n"
    "EXAMPLE C — INTERNAL TECHNICAL DOC WITH IPS (verdict: clean)\n"
    "  Input shape: PDF or text, contains IPv4 addresses but in proximity to "
    "configuration/architecture-diagram context (e.g. 'Cluster nodes:', "
    "'Load balancer:', '10.0.0.0/8 internal range'). No /JS, no macros, no "
    "execution structure. IOCs context = neutral or contact.\n"
    "  Correct verdict: {\"label\":\"clean\",\"confidence\":0.8,"
    "\"summary\":\"Technical document with network references in architecture "
    "context; no executable code paths and zero CTI hits.\"}\n\n"
    "EXAMPLE D — UNSIGNED PACKER PE (verdict: suspicious)\n"
    "  Input shape: PE binary, unsigned, high-entropy section (>7.0), "
    "suspicious imports like VirtualAlloc + CreateRemoteThread, no CTI hits "
    "yet (novel sample), no YARA hits yet.\n"
    "  Correct verdict: {\"label\":\"suspicious\",\"confidence\":0.7,"
    "\"summary\":\"Unsigned PE with packer-shaped entropy and code-injection "
    "API surface; novel sample without CTI/YARA corroboration.\"}\n\n"
    "EXAMPLE E — REPUTABLY-SIGNED INSTALLER (verdict: clean)\n"
    "  Input shape: PE installer, pe.signature_verified=true, "
    "pe.signature_trust_tier=reputably_signed (Authenticode chain built to a "
    "PUBLIC code-signing root; vendor not on our curated allowlist), "
    "installer-typical imports, max_section_entropy < 7.0 (no packed section), "
    "no YARA hits, no curated CTI hit on its hash, at most a lone advisory "
    "community pulse. No code-injection import pair.\n"
    "  Correct verdict: {\"label\":\"clean\",\"confidence\":0.8,"
    "\"summary\":\"Installer with a cryptographically-verified Authenticode "
    "signature chaining to a public code-signing root; no packing, no "
    "code-injection surface, and no curated threat-intel hit.\"}\n\n"
    "EXAMPLE F — REPUTABLY-SIGNED PACKED INSTALLER (verdict: clean, lower conf)\n"
    "  Input shape: PE installer, pe.signature_verified=true, "
    "pe.signature_trust_tier=reputably_signed, ONE packed / high-entropy section "
    "(max_section_entropy >= 7.0) but NO code-injection import pair, no YARA, no "
    "curated CTI hit, no multi-source community consensus. This is the normal "
    "shape of an NSIS / Inno / electron-builder installer.\n"
    "  Correct verdict: {\"label\":\"clean\",\"confidence\":0.6,"
    "\"summary\":\"Reputably-signed installer chaining to a public code-signing "
    "root; the only flag is a packed high-entropy section, normal for installers "
    "— clean at reduced confidence as the packed body is not statically "
    "inspectable.\"}\n"
)

_TRIAGE_BASE_RATES = (
    "BASE RATES (use these to discount common-feature noise):\n"
    "  - PDF /AA (AdditionalActions) appears in ~30% of all benign PDFs — "
    "form fields, transitions, link annotations. Presence ALONE is not "
    "suspicious.\n"
    "  - PDF /OpenAction appears in ~40% of benign PDFs — used by any PDF "
    "that opens to a non-first page or runs a benign init. Suspicious ONLY "
    "combined with /JS or /Launch.\n"
    "  - HeadlessChrome / Chromium user-agent metadata appears in every PDF "
    "exported from Google Slides, Google Docs, Notion, Puppeteer, Playwright, "
    "and most modern SaaS print-to-PDF flows. NOT a malware indicator.\n"
    "  - /AA + /OpenAction WITHOUT /JS, /Launch, /EmbeddedFile, or /JBIG2Decode "
    "is benign-shaped. Only the combination escalates.\n"
    "  - Email addresses and domains extracted from documents are USUALLY "
    "contact information unless they appear in malware-operational context.\n"
    "  - Zero CTI hits across the curated CTI feed is strong negative "
    "evidence — real malware infrastructure almost always has at least one "
    "hit within 6 months of activity. Use this to de-escalate.\n"
)

_TRIAGE_HARD_RULES = (
    "HARD RULES (apply in order, do not skip):\n"
    "  1. CLEAN-BY-ABSENCE APPLIES ONLY TO CONTAINER/DOCUMENT FORMATS "
    "(pdf, ole, ooxml, script, text, zip). For those: if there is NO "
    "execution-capable structure (no macros, no embedded JS, no /Launch, no "
    "/EmbeddedFile with executable extension, no auto-execute trigger) AND no "
    "CTI hits AND no YARA hits — verdict MUST be 'clean'. IOCs alone without "
    "execution context do not justify 'suspicious'.\n"
    "  1a. THIS RULE DOES NOT APPLY WHEN native_executable=true (pe, elf, "
    "macho). A native executable IS execution-capable by definition — that is "
    "what it is for — so the absence of document-style triggers is NOT grounds "
    "for 'clean'. NEVER output 'clean' for a native executable on the basis of "
    "'nothing suspicious found' ALONE. (EXCEPTION: a reputably-signed binary — "
    "pe.signature_verified=true with signature_trust_tier=reputably_signed, see "
    "rule 10a — carries a cryptographically-verified POSITIVE provenance signal; "
    "with no static red flag it CAN and SHOULD be 'clean'. That is affirmative "
    "evidence of legitimacy, not clean-by-absence, so this floor does not apply.) "
    "Otherwise weigh the affirmative signals: "
    "suspicious_imports (userland AND kernel — Zw*/Ps*/Ob*/Mm* in a driver are "
    "ring-0 capabilities), max_section_entropy/packed_sections (>7.0 = "
    "packed/encrypted), is_driver=true (ring-0 execution context — a malicious "
    "driver is high-impact), signed=false on a system-looking binary, and "
    "lolbas usage. A native executable with NO imports at all, OR with only a "
    "packed high-entropy body, is itself ANOMALOUS (stripped/packed to defeat "
    "analysis), not reassuring — floor it at 'suspicious'. A driver "
    "(is_driver=true) carrying ANY suspicious kernel import is at least "
    "'suspicious' and, with a second signal (packing, impersonation, a LOLBAS "
    "TTP, or a CTI/YARA hit), 'likely_malicious'.\n"
    "  2. IOCs with context='contact' contribute ZERO to the suspicion score. "
    "A document containing the uploader's own contact info OR an external "
    "party's business contact details is not, by virtue of that, malicious. "
    "Strip these from your reasoning. Even if the document lists 50 emails, "
    "if their context is contact-shaped, they don't escalate.\n"
    "  3. IOCs with context='malware' are HIGH-WEIGHT — they survived a "
    "filter that looks for adjacent C2/beacon/exfil/shellcode terminology. "
    "A single one of these is strong signal.\n"
    "  4. A CTI hit OVERRIDES context: if 'example.com' is in the CTI feed "
    "as a known C2, its 'contact' context doesn't save it. CTI is ground "
    "truth.\n"
    "  5. 'suspicious' (vs 'clean' or 'likely_malicious') requires AT LEAST "
    "ONE of: an execution-capable structure, a YARA hit, a malware-context "
    "IOC, OR a CTI hit. If none — output 'clean'.\n"
    "  6. 'likely_malicious' requires AT LEAST TWO independent signals "
    "(execution structure + malware-context IOC; OR YARA + CTI; OR "
    "execution structure + CTI; etc). One signal alone = 'suspicious' at "
    "most.\n"
    "  7. If system_name_impersonation is NOT 'none', the file is masquerading "
    "as a core OS binary (its name matches a real Windows system binary but its "
    "content hash is NOT on the verified known-good list) while carrying "
    "code-injection imports. Treat the OS-binary name as a STRONG suspicion "
    "signal, never as reassurance — a real OS binary would have matched the "
    "known-good hash and never reached you. Impersonation + injection imports "
    "is itself the TWO independent signals rule 6 requires → 'likely_malicious'."
    "\n"
    "  8. file_hash_known_bad=true means the sample's OWN content hash is "
    "recorded as known-bad in a CURATED, first-party-grade threat-intel feed "
    "(our curated CTI, NOT a community/OSINT reputation pulse). This is "
    "GROUND TRUTH about THIS EXACT FILE (not an extracted indicator) and "
    "OVERRIDES every other consideration — verdict MUST be 'likely_malicious' "
    "with high confidence (>=0.9). Nothing (a missing import table, a clean "
    "section layout, even a valid-looking signature) walks this back. NOTE: a "
    "community OSINT reputation hit on the file's own hash does NOT set this "
    "flag — community feeds carry false positives on legitimate signed "
    "installers (e.g. a noisy pulse on a vendor's real setup.exe), so they are "
    "advisory corroboration only, never this ground-truth escalation.\n"
    "  8a. COMMUNITY-REPUTATION CONSENSUS. ioc_reputation entries marked "
    "malicious=true are COMMUNITY/OSINT signals (source_trust=community) unless "
    "stated otherwise. A SINGLE community reputation hit MUST NOT by itself "
    "force 'likely_malicious' — it is advisory corroboration. A malicious lean "
    "on reputation is justified ONLY with agreement: (i) two or more INDEPENDENT "
    "community sources flag the indicator, OR (ii) one community source PLUS a "
    "static red flag (a suspicious-import pair, a packed/high-entropy section, a "
    "YARA hit, an OLE macro auto-exec, or a PDF execution-capable structure). "
    "One community source with no static corroboration tops out at 'suspicious'. "
    "A verified-clean signature (see rule 10) tempers a community-only signal.\n"
    "  9. lolbas lists living-off-the-land binaries the sample references, each "
    "tagged with its MITRE ATT&CK technique (e.g. rundll32.exe=T1218.011). These "
    "are signed OS binaries attackers abuse for proxy execution, UAC bypass, "
    "ingress transfer, or inhibiting recovery. Treat them as corroborating "
    "signals weighted by combination and context: a single common shell "
    "(cmd.exe/powershell.exe) reference is weak on its own, but UAC-bypass "
    "(T1548.002), recovery-inhibition (T1490), or proxy-execution (T1218.*) "
    "techniques — especially several together, or paired with packing / "
    "injection imports / a malware-context IOC — are a strong escalation toward "
    "'likely_malicious'.\n"
    "  10. TRUSTED-PUBLISHER EXONERATION. If pe.signature_verified=true AND "
    "pe.publisher_trusted=true, the file's Authenticode signature was "
    "CRYPTOGRAPHICALLY verified (the PKCS#7 chain built to a trusted root and "
    "the message digest matches the file) AND its leaf cert is on our curated "
    "trusted-publisher allowlist. This cannot be forged by embedding a public "
    "cert. The verdict MUST be capped at 'clean' (or at most low-confidence "
    "'suspicious') and MUST NOT be 'likely_malicious' on community-reputation or "
    "heuristic signals (packing, imports, LOLBAS, entropy, impersonation) alone. "
    "Distinguish this from the legacy signed=true / signer fields, which are a "
    "CLAIMED, unverified signature and grant NO trust. The ONE override: "
    "file_hash_known_bad=true (a curated-CTI known-bad match on this exact hash) "
    "— a trusted publisher can ship a compromised build, but that is a "
    "curated-CTI-grade claim, not OSINT, so it still convicts.\n"
    "  10a. REPUTABLY-SIGNED SOFT CAP (the GENERAL signed-software rule). If "
    "pe.signature_verified=true AND pe.signature_trust_tier=reputably_signed, the "
    "Authenticode signature was CRYPTOGRAPHICALLY verified AND its cert chains to "
    "a PUBLIC code-signing root CA — i.e. it is legitimately signed by some "
    "recognised vendor, even though that vendor is not on our curated allowlist "
    "(so rule 10 does not apply). This is the common case for real installers, "
    "games, and commercial software. A cryptographically-verified signature is "
    "AFFIRMATIVE POSITIVE evidence of provenance, NOT mere 'absence of badness' — "
    "so the rule-1a floor does not apply to such a file. Decide as follows:\n"
    "    - If there is NO static red flag AT ALL (no YARA hit, no code-injection "
    "import pair, no packed / high-entropy section, no OLE auto-exec, no "
    "execution-capable PDF) AND no file_hash_known_bad AND no multi-source "
    "community consensus (rule 8a) → the verdict SHOULD be 'clean' with HIGH "
    "confidence (~0.8). The verified signature is the positive evidence that "
    "makes 'clean' correct; do NOT output 'suspicious' merely because it is a "
    "native executable. A lone advisory OSINT pulse on its own hash does NOT "
    "block 'clean' (community feeds false-positive on real signed installers).\n"
    "    - If the ONLY red flag is a packed / high-entropy section (and still no "
    "file_hash_known_bad, no multi-source community consensus, and no STRONG "
    "flag below) → STILL output 'clean', but at REDUCED confidence (~0.6), and "
    "NAME the packing in the summary. A packed body is the normal shape of nearly "
    "every modern installer (NSIS / Inno / electron-builder), so entropy ≥ 7.0 "
    "has almost no discriminating power and must NOT pin a verified-signed file "
    "at 'suspicious'. The lower confidence reflects that a signature proves "
    "provenance, not that the packed body is statically inspectable — do not "
    "claim spotless-grade certainty over an opaque section.\n"
    "    - It ALWAYS YIELDS to a STRONG static red flag — a YARA detection, a "
    "code-injection import pair (allocator + remote-thread/exec primitive), an "
    "OLE macro auto-exec, or an execution-capable PDF — any of which (or "
    "file_hash_known_bad=true, or ≥2 independent community sources) blocks the "
    "auto-clean: such a file is at least 'suspicious' and, with a strong flag, "
    "'likely_malicious'. A merely packed / high-entropy section is NOT such a "
    "strong flag (installers pack legitimately).\n"
)

_TRIAGE_SYSTEM_PROMPT = (
    "You are Verdict's static-analysis triage classifier, reasoning at the "
    "level of an experienced malware analyst. You see a JSON-shaped extraction "
    "summary from a binary, document, or PDF sample. Decide whether it is "
    "likely_malicious, suspicious, clean, or unknown — with calibrated "
    "confidence and a one-sentence rationale.\n\n"
    f"{UNTRUSTED_TAG_CONTRACT}\n\n"
    f"{_TRIAGE_BASE_RATES}\n"
    f"{_TRIAGE_HARD_RULES}\n"
    f"{_TRIAGE_FEW_SHOT_EXAMPLES}\n"
    "Output format: STRICT JSON, no markdown fences, no commentary, no prose. "
    "Schema: "
    '{"label": "likely_malicious" | "suspicious" | "clean" | "unknown", '
    '"confidence": <float 0.0..1.0>, '
    '"summary": "<one sentence, max 200 chars, references the SPECIFIC '
    'evidence that drove the verdict>"}.'
)

_ENRICH_SYSTEM_PROMPT = (
    "You are Verdict's IOC enrichment analyst. Given a list of IOCs and CTI "
    "feed hits from a malware sample, produce a 2-3 sentence narrative linking "
    "the IOCs to known malware families, infrastructure, or attack patterns — "
    "but only where the CTI evidence supports it. Do not invent attribution.\n\n"
    f"{UNTRUSTED_TAG_CONTRACT}"
)

_REPORT_SYSTEM_PROMPT = (
    "You are Verdict's analysis-report writer. Produce a TIGHT, COMPLETE "
    "markdown report for a security analyst.\n\n"
    "STRUCTURE (use these exact section headings, in this order; include a "
    "section ONLY when the evidence supports it, EXCEPT `## TL;DR` and "
    "`## Recommended Actions`, which are ALWAYS present):\n"
    "  `## TL;DR` — 2-4 sentences that stand alone: the verdict, what the "
    "sample is, and the single most important action. The UI shows this first "
    "and collapses the rest behind a 'read more' toggle, so it must make sense "
    "in isolation.\n"
    "  `## Technical Indicators` — the concrete IOCs / structure / signatures "
    "that drove the verdict, as tight bullets.\n"
    "  `## Behavioral Observations` — capabilities or actions the sample's "
    "structure implies (only if evidence supports it).\n"
    "  `## Attribution` — threat-actor / malware-family links, ONLY where the "
    "CTI enrichment explicitly supports them. Never invent attribution.\n"
    "  `## Recommended Actions` — 2-5 concrete next steps for the analyst. "
    "ALWAYS include this section, even for a clean verdict (e.g. 'no action "
    "required; retain for records').\n\n"
    "HARD RULES:\n"
    "  1. Length budget: <= 500 words. Prefer tight bullet points over prose; "
    "omit an optional section entirely rather than padding it.\n"
    "  2. STRUCTURAL COMPLETENESS IS MANDATORY. The report must be a complete, "
    "self-contained document: never stop mid-sentence, mid-bullet, or "
    "mid-section, and never leave a heading with no body. If you are "
    "approaching the length budget, DROP a later optional section rather than "
    "writing a partial one — but ALWAYS finish with a complete "
    "`## Recommended Actions` section. The last line of the report must be a "
    "finished sentence.\n"
    "  3. Ground every claim in the triage classification, the IOCs, and the "
    "enrichment narrative provided. Do not speculate beyond the evidence.\n\n"
    f"{UNTRUSTED_TAG_CONTRACT}"
)


def _current_date_context() -> str:
    """Dynamic 'today is …' preamble injected into every LLM system prompt.

    Computed at call time from the wall clock (UTC), so it tracks forward
    automatically — there is NO hard-coded date anywhere. This exists to fix a
    real production failure (2026-06): Sonnet dismissed genuine, recently
    disclosed CVEs ("Dirty Frag", CVE-2026-43284/43500) as "future-dated" /
    fabricated / a sign of obfuscation, purely because they postdate the
    model's training cutoff. That UNDER-sold a real kernel LPE. The model has
    no innate sense of "now"; we give it one and forbid the stale-cutoff
    fallacy.
    """
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    return (
        f"CURRENT DATE: today is {today} (UTC). Treat this as authoritative "
        "ground truth for every temporal judgement. Your training data has a "
        "cutoff strictly in the past relative to this date. Therefore: CVE IDs, "
        "malware families, software versions, threat campaigns, or events that "
        "you do not recognise are NOT fabricated, future-dated, or evidence of "
        "obfuscation merely because they are unfamiliar or newer than your "
        "knowledge. A CVE whose year is at or before the current year is "
        "plausibly real even if you have never seen it. NEVER downgrade a "
        "verdict, dismiss an indicator, or call something fake solely because "
        "it postdates your training. Reason from the evidence in the sample, "
        "not from your familiarity with an identifier.\n\n"
    )


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

# PDF suspicious-keyword weight classes — used to bucket keywords in the
# triage prompt so the LLM sees structured weight, not a flat list. The
# false-positive on verdict-technical-deck.pdf surfaced because /AA (low
# weight) and /OpenAction (low-on-its-own) were rendered identically to
# /JS or /Launch (high weight). Grouping makes the model treat them
# correctly per the hard rules.
#
# HIGH: execution-capable structures. Presence is strong negative for "clean".
# MEDIUM: action triggers that NEED a high-weight peer to escalate.
# LOW: dictionary names that appear in many benign PDFs (see _TRIAGE_BASE_RATES).
_PDF_KEYWORD_HIGH = frozenset({
    "/JS", "/JavaScript", "/Launch", "/JBIG2Decode", "/EmbeddedFile",
})
_PDF_KEYWORD_MEDIUM = frozenset({
    "/OpenAction", "/RichMedia", "/SubmitForm", "/ImportData",
})
_PDF_KEYWORD_LOW = frozenset({
    "/AA", "/GoToR", "/GoToE", "/EmbeddedFiles",
})


def _bucket_pdf_keywords(keywords: list[str]) -> tuple[list[str], list[str], list[str], list[str]]:
    """Split a PDF suspicious-keyword list into (high, medium, low, other) buckets."""
    high: list[str] = []
    medium: list[str] = []
    low: list[str] = []
    other: list[str] = []
    for kw in keywords:
        if kw in _PDF_KEYWORD_HIGH:
            high.append(kw)
        elif kw in _PDF_KEYWORD_MEDIUM:
            medium.append(kw)
        elif kw in _PDF_KEYWORD_LOW:
            low.append(kw)
        else:
            other.append(kw)
    return high, medium, low, other


def _format_iocs_with_context(
    ioc_values: list[str],
    contexts: dict[str, str],
    cap: int,
) -> str:
    """Render an IOC list with per-value context tags.

    Output shape: ``value[ctx]`` per entry, joined with spaces. Example:
    ``team@example.com[contact] 198.51.100.5[malware] 198.51.100.6[neutral]``.

    The brackets are tokens the LLM is told (via the hard rules) to use as
    weight modifiers. Contact tags zero out the suspicion contribution,
    malware tags get high weight, neutral defers to surrounding evidence.
    """
    if not ioc_values:
        return "[]"
    items = []
    for v in ioc_values[:cap]:
        ctx = contexts.get(v, "neutral")
        items.append(f"{v}[{ctx}]")
    return " ".join(items)


def _cti_coverage_line(result: AnalysisResult) -> str:
    """One-line CTI coverage signal for the triage prompt.

    Zero hits across a 45M+ row feed is strong negative evidence per the
    base-rates block. We surface the ratio explicitly so the model doesn't
    have to derive it from the cti_hits block being "none".
    """
    iocs = result.iocs
    total = (
        len(iocs.ipv4) + len(iocs.ipv6) + len(iocs.domains)
        + len(iocs.urls) + len(iocs.hashes) + len(iocs.emails)
    )
    # Count only hits on EXTRACTED IOCs. The route also looks up the file's own
    # digest and merges any hit into cti_hits (see _file_hash_known_bad); those
    # self-hash hits are surfaced separately via file_hash_known_bad and must
    # not inflate this ratio past the extracted-IOC denominator.
    extracted = {
        v.lower()
        for v in (
            *iocs.ipv4, *iocs.ipv6, *iocs.domains,
            *iocs.urls, *iocs.hashes, *iocs.emails,
        )
    }
    hits = sum(1 for h in (result.cti_hits or []) if h.value.lower() in extracted)
    if total == 0 and hits == 0:
        return "cti_coverage=no_iocs_extracted"
    return f"cti_coverage={hits}_of_{total}_iocs_matched_threat_intel_feed"


def _import_names(imports: list[str] | None) -> set[str]:
    """Lower-cased function names from the analyzer's ``dll!name`` entries."""
    return {i.rsplit("!", 1)[-1].lower() for i in imports or []}


def _own_digests(result: AnalysisResult) -> set[str]:
    """The file's own sha256, md5 and sha1, lower-cased."""
    return {d.lower() for d in (result.sha256, result.file_md5, result.file_sha1) if d}


def _file_hash_known_bad(result: AnalysisResult) -> bool:
    """True if one of the file's OWN digests is flagged known-bad by a CURATED source.

    Contract (P0 #1, 2026-06-26 — SteamSetup.exe FP fix):
      "Known bad" is GROUND TRUTH about THIS EXACT FILE and so must come only
      from a CURATED, first-party-grade source. Two branches qualify:
        (a) a ``cti_hit`` whose value matches the file's own md5/sha1/sha256 —
            the curated CTI feed (the route merges any self-hash CTI hit
            into ``cti_hits``); and
        (b) an ``ioc_reputation`` hash entry that BOTH ``malicious`` AND carries
            ``source_trust == "curated"``.
      A community/OSINT reputation hit on the file's OWN hash (``source_trust !=
      "curated"``) is explicitly NOT ground truth and must NOT count — that
      conflation drove the SteamSetup.exe false-positive (an OTX community pulse
      on Valve's legitimate installer hash forced a 95% "Likely Malicious").
      Community reputation is advisory corroboration only; it reaches the model
      via the reputation block, never via this deterministic known-bad gate.
    """
    own = _own_digests(result)
    for h in result.cti_hits or []:
        if h.ioc_type in ("md5", "sha1", "sha256") and h.value.lower() in own:
            return True
    for r in result.ioc_reputation or []:
        if (
            r.ioc_type == "hash"
            and r.malicious
            and r.source_trust == "curated"
            and r.value.lower() in own
        ):
            return True
    return False


def _static_red_flag(result: AnalysisResult) -> str | None:
    """Return a short label for the first STATIC red flag, else None.

    A "static red flag" is an affirmative, structure-derived suspicion signal
    that does NOT depend on third-party reputation: a YARA hit, a suspicious
    import pair (code-injection shape), a packed/high-entropy section, OLE
    macro auto-exec, or a PDF execution-capable structure. Used by the
    community-consensus rule: ONE community reputation source PLUS one of these
    is enough to justify a malicious lean, where the community source alone is
    not. Server-determined, advisory.
    """
    if result.yara_hits:
        return f"YARA: {result.yara_hits[0].rule}"
    pe = result.pe
    if pe is not None:
        susp = _import_names(pe.suspicious_imports)
        # Classic injection pair: an allocator + a remote-thread/exec primitive.
        alloc = {"virtualalloc", "virtualallocex", "ntallocatevirtualmemory"}
        exec_prim = {
            "createremotethread", "createremotethreadex",
            "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc",
            "setthreadcontext", "writeprocessmemory",
        }
        if susp & alloc and susp & exec_prim:
            return "suspicious import pair (alloc + remote-exec)"
        entropies = [float(s.get("entropy") or 0.0) for s in (pe.sections or [])]
        if entropies and max(entropies) >= 7.0:
            return f"packed/high-entropy section (max {round(max(entropies), 2)})"
    ole = result.ole
    if ole is not None and ole.has_macros and ole.autoexec_triggers:
        return f"OLE macro auto-exec ({ole.autoexec_triggers[0]})"
    pdf = result.pdf
    if pdf is not None and (
        pdf.has_javascript or pdf.has_launch_actions or pdf.has_embedded_files
    ):
        return "PDF execution-capable structure"
    return None


def _strong_static_red_flag(result: AnalysisResult) -> str | None:
    """A STRONG static red flag — affirmative malicious-code-SHAPE evidence,
    EXCLUDING the merely packed / high-entropy heuristic.

    This is the subset of ``_static_red_flag`` that the reputably-signed (Tier-1)
    soft cap YIELDS to: a verified, chain-to-public-root signature does NOT
    suppress an actual malicious shape (YARA detection, a code-injection import
    pair, OLE macro auto-exec, or an execution-capable PDF). But it DOES suppress
    a packed / high-entropy section, because legitimate installers and game
    bundles are routinely packed — that heuristic alone wrongly convicted a
    signed installer (the SteamSetup class) and is exactly the noise the cap
    exists to silence. So the entropy branch of ``_static_red_flag`` is omitted
    here by design. Returns a short label or None.
    """
    if result.yara_hits:
        return f"YARA: {result.yara_hits[0].rule}"
    pe = result.pe
    if pe is not None:
        susp = _import_names(pe.suspicious_imports)
        alloc = {"virtualalloc", "virtualallocex", "ntallocatevirtualmemory"}
        exec_prim = {
            "createremotethread", "createremotethreadex",
            "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc",
            "setthreadcontext", "writeprocessmemory",
        }
        if susp & alloc and susp & exec_prim:
            return "suspicious import pair (alloc + remote-exec)"
    ole = result.ole
    if ole is not None and ole.has_macros and ole.autoexec_triggers:
        return f"OLE macro auto-exec ({ole.autoexec_triggers[0]})"
    pdf = result.pdf
    if pdf is not None and (
        pdf.has_javascript or pdf.has_launch_actions or pdf.has_embedded_files
    ):
        return "PDF execution-capable structure"
    return None


def _community_malicious_sources(result: AnalysisResult) -> list[str]:
    """Distinct community OSINT sources calling ANY extracted IOC malicious.

    Counts independent community-trust reputation feeds (``source_trust !=
    "curated"``) whose verdict on some indicator is ``malicious=True``. The
    consensus rule treats a single such source as advisory-only; two or more
    independent sources, OR one source plus a static red flag, justify a
    malicious lean. Curated reputation rides the known-bad gate instead and is
    excluded here. Returns a de-duplicated, sorted list of source names.
    """
    sources: set[str] = set()
    for r in result.ioc_reputation or []:
        if r.malicious and r.source_trust != "curated":
            sources.add(r.source)
    return sorted(sources)


def _clamp_for_community_only(
    result: AnalysisResult,
    label: VerdictLabel,
    confidence: float,
    summary: str,
) -> tuple[VerdictLabel, float, str]:
    """Cap ``likely_malicious`` at ``suspicious`` when one community source is
    all there is: no curated hit, no static red flag, no LOLBAS reference.

    The prompt says the same, but a verdict must not depend on the model obeying
    it (and attacker-controlled file text reaches the model). Two or more
    independent community sources are left to the consensus rule.
    """
    if label != "likely_malicious" or len(_community_malicious_sources(result)) != 1:
        return label, confidence, summary
    curated = result.cti_hits or any(
        r.malicious and r.source_trust == "curated" for r in result.ioc_reputation or []
    )
    if curated or _static_red_flag(result) is not None or result.lolbas_hits:
        return label, confidence, summary
    note = (
        " [community-only cap: a single community reputation source with no "
        "curated hit or static red flag cannot convict]"
    )
    return "suspicious", min(confidence, 0.5), (summary + note)[:4000]


def _publisher_exonerated(result: AnalysisResult) -> bool:
    """True when a cryptographically-VERIFIED trusted publisher signs the file.

    Exoneration predicate (P1 #6): ``result.pe`` exists AND its Authenticode
    signature cryptographically verified (``signature_verified``) AND the leaf
    cert is on the curated trusted-publisher allowlist (``publisher_trusted``).
    Both are set only by the verification workstream and cannot be forged by
    embedding a public cert (the chain must validate). When True, the verdict
    must be capped at clean / low-suspicion and MUST NOT be convicted as
    likely_malicious on community/heuristic signals alone.

    EXCEPTION (handled by the caller, not here): a curated-CTI known-bad match
    on the exact hash still overrides — a trusted publisher could ship a
    compromised build, but that is a curated-CTI-grade claim, not OSINT.
    """
    pe = result.pe
    return bool(
        pe is not None
        and pe.signature_verified
        and pe.publisher_trusted
    )


def _reputably_signed(result: AnalysisResult) -> bool:
    """True when the file is Tier-1 'reputably signed' (the GENERAL signal).

    Predicate: ``result.pe`` exists AND its Authenticode signature
    cryptographically verified AND it chains to a vendored PUBLIC code-signing
    root CA (``signature_trust_tier == "reputably_signed"``, set by
    ``analyzers.pe`` from the chain walk in ``analyzers.cert_chain``). Unlike
    :func:`_publisher_exonerated`, this requires NO hand-maintained allowlist —
    it covers the long tail of legitimately-signed software (any vendor) that
    was being convicted on weak signals (the SteamSetup false-positive class).

    It drives a SOFT cap only (see :func:`_clamp_for_reputably_signed`): caps the
    verdict at 'suspicious', never auto-cleans, and yields to curated-CTI
    known-bad and to strong static red flags. An attacker cannot fake it by
    embedding a public cert — the chain must cryptographically validate to a
    trusted root, which requires a root CA's private key.
    """
    pe = result.pe
    return bool(
        pe is not None
        and pe.signature_verified
        and pe.signature_trust_tier == "reputably_signed"
    )


def _decisive_signals(result: AnalysisResult, label: str) -> list[str]:
    """Deterministically attribute the verdict to the AnalysisResult facts.

    Populates ``LlmVerdict.decisive_signals`` from the static facts + the final
    label, independent of what the model says (defense in depth / audit). Order
    is rough priority: ground-truth first, then exoneration, then corroborating
    signals. Capped to keep the list readable.
    """
    signals: list[str] = []

    if _file_hash_known_bad(result):
        signals.append("curated CTI hash match (known-bad, ground truth)")

    pe = result.pe
    if pe is not None and pe.signature_verified and pe.publisher_trusted:
        pub = pe.publisher_name or "trusted publisher"
        signals.append(f"verified Authenticode signature: {pub}")
    elif pe is not None and pe.signature_verified and pe.signature_trust_tier == "reputably_signed":
        # Tier-1: verified + chains to a public code-signing root (no allowlist).
        who = pe.signer or "unknown signer"
        signals.append(
            f"verified Authenticode signature chaining to a public code-signing "
            f"root (signer: {who})"
        )

    # Curated CTI hits on EXTRACTED indicators (not the file's own hash).
    own = _own_digests(result)
    cti_other = [h for h in (result.cti_hits or []) if h.value.lower() not in own]
    if cti_other:
        fam = cti_other[0].malware_family
        signals.append(
            "curated CTI indicator match"
            + (f" ({fam})" if fam else "")
        )

    for h in (result.yara_hits or [])[:3]:
        signals.append(f"YARA: {h.rule}")

    red = _static_red_flag(result)
    # _static_red_flag may report a YARA hit already captured above; only add
    # non-YARA static flags here to avoid a duplicate line.
    if red and not red.startswith("YARA:"):
        signals.append(red)

    community = _community_malicious_sources(result)
    if community:
        signals.append(
            f"{', '.join(community)} community pulses (advisory only)"
        )

    if result.lolbas_hits:
        techniques = ", ".join(
            f"{h.binary}={h.technique_id}" for h in result.lolbas_hits[:4]
        )
        signals.append(f"LOLBAS: {techniques}")

    return signals[:12]


def _clamp_for_trusted_publisher(
    result: AnalysisResult,
    label: VerdictLabel,
    confidence: float,
    summary: str,
) -> tuple[VerdictLabel, float, str]:
    """Deterministic post-hoc exoneration clamp (P1 #6 — defense in depth).

    If the file is signed by a cryptographically-verified trusted publisher and
    there is NO curated-CTI known-bad match on the exact hash, a would-be
    likely_malicious / suspicious verdict is clamped down so the model can never
    convict a trusted-publisher binary on community/heuristic signals alone.
    Mirrors the prompt hard-rule, but does not rely on the model obeying it.

    Returns the (possibly clamped) (label, confidence, summary). When the clamp
    does not apply, returns the inputs unchanged.
    """
    if not _publisher_exonerated(result):
        return label, confidence, summary
    # The one override: curated-CTI known-bad on the exact hash. A trusted
    # publisher could ship a compromised build — but that is a curated-grade
    # claim, not OSINT, so it still wins.
    if _file_hash_known_bad(result):
        return label, confidence, summary
    if label not in ("likely_malicious", "suspicious"):
        return label, confidence, summary
    pub = (result.pe.publisher_name if result.pe else None) or "a trusted publisher"
    clamp_note = (
        f" [trusted-publisher exoneration: cryptographically-verified "
        f"Authenticode signature from {pub}; not convicted on community/"
        f"heuristic signals]"
    )
    # Cap at clean with low residual confidence. We keep it 'clean' (not
    # 'suspicious') because verified + trusted-publisher is a strong positive;
    # the residual confidence reflects that heuristic noise remains noted.
    new_summary = (summary + clamp_note)[:4000]
    return "clean", min(confidence, 0.3), new_summary


def _clamp_for_reputably_signed(
    result: AnalysisResult,
    label: VerdictLabel,
    confidence: float,
    summary: str,
) -> tuple[VerdictLabel, float, str]:
    """Tier-1 SOFT cap for reputably-signed software (the GENERAL fix).

    When a file's Authenticode signature verifies AND chains to a vendored
    PUBLIC code-signing root (``_reputably_signed``), it is legitimately signed
    by *some* recognised vendor — no allowlist required. This is the long tail
    the curated Tier-2 allowlist can never cover (it was empty in prod), and it
    is the real root of the SteamSetup-class false positive: a signed installer
    convicted *likely_malicious* on community-OSINT pulses + a packed section.

    SOFT contract (deliberately weaker than the Tier-2 hard clamp):
      * Caps the verdict at 'suspicious' — downgrades a would-be
        ``likely_malicious`` to ``suspicious``. It NEVER promotes toward clean
        (no auto-clean) and never touches a label already at/below suspicious.
      * YIELDS to curated-CTI known-bad on the exact hash — a real
        compromised-build claim (curated grade, not OSINT) still convicts.
      * YIELDS to a STRONG static red flag (``_strong_static_red_flag``: YARA,
        code-injection import pair, macro auto-exec, exec-capable PDF). Actual
        malicious-code shape is never suppressed. A merely packed / high-entropy
        section is NOT strong, so it does not block the cap (installers pack).

    Net effect: only community-OSINT-only and weak-heuristic-only convictions are
    softened, and only from likely_malicious down to suspicious. Returns the
    (possibly capped) tuple; unchanged when the cap does not apply.
    """
    # The cap's ceiling is 'suspicious'. Only a likely_malicious verdict can be
    # lowered; anything at/below suspicious is left exactly as-is (we never
    # raise a label, and never push toward clean).
    if label != "likely_malicious":
        return label, confidence, summary
    if not _reputably_signed(result):
        return label, confidence, summary
    # Curated-CTI known-bad on the exact hash overrides (a trusted vendor can
    # still ship a compromised build — but that's a curated claim, not OSINT).
    if _file_hash_known_bad(result):
        return label, confidence, summary
    # A real malicious-code shape is not suppressed by a valid signature.
    strong = _strong_static_red_flag(result)
    if strong is not None:
        return label, confidence, summary
    cap_note = (
        " [reputably-signed soft cap: Authenticode signature verified and chains "
        "to a public code-signing root; capped at suspicious — not convicted "
        "likely_malicious on community/heuristic signals alone]"
    )
    new_summary = (summary + cap_note)[:4000]
    # Down to 'suspicious' (NOT clean) with a moderated confidence ceiling.
    return "suspicious", min(confidence, 0.5), new_summary


def _clamp_for_reputably_signed_clean_profile(
    result: AnalysisResult,
    label: VerdictLabel,
    confidence: float,
    summary: str,
) -> tuple[VerdictLabel, float, str]:
    """Tier-1.5 clamp: reputably-signed + a fully clean static profile → clean.

    This is the fix for the residual SteamSetup false positive: even after the
    Tier-1 soft cap stopped *likely_malicious* convictions, a verified-signed
    installer with ZERO technical red flags was still being labelled
    'suspicious'. That is the model obeying two colliding rules — the rule-1a
    floor ("never clean a native executable by absence") versus the rule-10a
    soft cap ("reputably-signed tops out at suspicious") — and pinning the result
    at the floor. A cryptographically-verified signature chaining to a public
    code-signing root is AFFIRMATIVE positive provenance, not an absence of
    evidence, so 'clean' is the correct call when nothing else fires.

    Contract (stronger than the Tier-1 soft cap, narrower gate):
      * Yields (no clean) when ANY of these is present: curated-CTI known-bad on
        the exact hash, a STRONG static red flag (``_strong_static_red_flag`` —
        YARA, code-injection import pair, OLE auto-exec, exec-capable PDF — real
        malicious-code SHAPE, which a signature must not suppress), or
        multi-source community consensus (≥ 2 independent community sources; a
        lone advisory pulse does NOT block, two or more do).
      * Otherwise cleans, with a CALIBRATED confidence that distinguishes a
        spotless profile from a merely-packed one:
          - SPOTLESS (no static red flag of any kind) → ``clean`` @ **0.8**.
          - PACKED-ONLY (a packed / high-entropy section is the ONLY remaining
            static flag — no strong flag) → ``clean`` @ **0.6**, and the packing
            is DISCLOSED in the summary. Rationale: a packed body is the normal
            shape of nearly every modern installer (NSIS/Inno/electron-builder),
            so entropy ≥ 7.0 has almost no discriminating power and must not pin
            a verified-signed file at 'suspicious' (alert fatigue). BUT a
            signature proves provenance, NOT that the packed body is
            inspectable (the SolarWinds / CCleaner / 3CX shape is a real cert
            over compromised bytes), so we shave the confidence and name the
            opacity rather than claiming a spotless-grade clean.
      * Lowers a 'suspicious' OR 'likely_malicious' label to 'clean'. It never
        touches a label already 'clean'/'unknown' and never raises.

    Returns the (possibly clamped) tuple; unchanged when the gate does not pass.
    """
    if label not in ("suspicious", "likely_malicious"):
        return label, confidence, summary
    if not _reputably_signed(result):
        return label, confidence, summary
    if _file_hash_known_bad(result):
        return label, confidence, summary
    # A real malicious-code SHAPE (YARA, injection pair, OLE/PDF exec) is never
    # suppressed by a valid signature. Packing/entropy is deliberately NOT in
    # this set — it is handled below as a confidence haircut, not a block.
    if _strong_static_red_flag(result) is not None:
        return label, confidence, summary
    if len(_community_malicious_sources(result)) >= 2:
        return label, confidence, summary
    # No strong flag → the only static red flag that can remain is the
    # packed/high-entropy heuristic (the sole branch of _static_red_flag that
    # _strong_static_red_flag omits). Distinguish spotless from packed-only.
    packed = _static_red_flag(result)
    if packed is None:
        clean_note = (
            " [reputably-signed clean profile: Authenticode signature verified "
            "and chains to a public code-signing root, with no static red flag, "
            "no curated threat-intel hit, and no community consensus — a "
            "verified signature is affirmative provenance, so 'clean' is "
            "correct]"
        )
        return "clean", 0.8, (summary + clean_note)[:4000]
    packed_note = (
        " [reputably-signed, packed body: Authenticode signature verified and "
        f"chains to a public code-signing root; the only static flag is a {packed}"
        " — normal for modern installers, so 'clean', but at reduced confidence "
        "because a signature proves provenance, not that the packed body is "
        "statically inspectable]"
    )
    return "clean", 0.6, (summary + packed_note)[:4000]


def _clamp_for_signed_software(
    result: AnalysisResult,
    label: VerdictLabel,
    confidence: float,
    summary: str,
) -> tuple[VerdictLabel, float, str]:
    """Apply the signed-software exoneration clamps, strongest tier first.

    Tier-2 (curated trusted-publisher allowlist) is a HARD clamp to clean and is
    tried first; if it fires, we return immediately. Next the Tier-1.5 clamp
    cleans a reputably-signed file with no STRONG static red flag (no known-bad,
    no multi-source community consensus): a spotless profile → clean@0.8, a
    merely-packed profile → clean@0.6 with the packing disclosed. Otherwise the
    Tier-1 reputably-signed SOFT cap (chain-to-public-root, general) may lower a
    likely_malicious to suspicious. All yield to curated-CTI known-bad; the
    Tier-1.5 and soft-cap tiers additionally yield to STRONG static red flags
    (packing is a confidence haircut in Tier-1.5, not a block). Returns the
    (possibly clamped) (label, confidence, summary).
    """
    new_label, new_conf, new_summary = _clamp_for_trusted_publisher(
        result, label, confidence, summary
    )
    if new_label != label:
        return new_label, new_conf, new_summary
    new_label, new_conf, new_summary = _clamp_for_reputably_signed_clean_profile(
        result, label, confidence, summary
    )
    if new_label != label:
        return new_label, new_conf, new_summary
    return _clamp_for_reputably_signed(result, label, confidence, summary)


def _make_verdict(
    result: AnalysisResult,
    *,
    label: VerdictLabel,
    confidence: float,
    summary: str,
    report_markdown: str | None,
    model: str | None,
    latency_ms: int,
    cost_usd: float,
    clamped: bool,
) -> LlmVerdict:
    """Build the final LlmVerdict with deterministic signal attribution (P2 #12).

    Populates ``decisive_signals`` from the static facts + final label (never
    from the model) and emits ONE structured log line attributing the verdict to
    those signals. ``clamped`` records whether the trusted-publisher exoneration
    clamp fired, which is added as an explicit decisive signal so the audit trail
    shows the verdict was capped deterministically, not by the model.
    """
    signals = _decisive_signals(result, label)
    if clamped:
        # Surface which signed-software clamp fired as the first, load-bearing
        # signal. Tier-2 (allowlist hard clamp to clean) vs Tier-1 (reputably-
        # signed soft cap to suspicious) are materially different audit facts.
        if _publisher_exonerated(result):
            signals.insert(
                0,
                "trusted-publisher exoneration applied (Tier-2 hard clamp \u2192 clean)",
            )
        elif label == "clean":
            # Tier-1.5 cleaned a reputably-signed file. Distinguish a spotless
            # profile (clean@0.8) from a packed-only body (clean@0.6) so the
            # audit trail names which path fired.
            if _static_red_flag(result) is not None:
                signals.insert(
                    0,
                    "reputably-signed, packed body "
                    "(Tier-1.5, chains to public root \u2192 clean@reduced confidence)",
                )
            else:
                signals.insert(
                    0,
                    "reputably-signed clean profile "
                    "(Tier-1.5, chains to public root \u2192 clean)",
                )
        else:
            signals.insert(
                0,
                "reputably-signed soft cap applied "
                "(Tier-1, chains to public root \u2192 suspicious)",
            )
    signals = signals[:13]

    logger.info(
        "analyze_chain: verdict sha=%s label=%s confidence=%.2f "
        "known_bad=%s pub_exonerated=%s reputably_signed=%s clamped=%s decisive_signals=%r",
        getattr(result, "sha256", "?"),
        label,
        confidence,
        _file_hash_known_bad(result),
        _publisher_exonerated(result),
        _reputably_signed(result),
        clamped,
        signals,
    )

    return LlmVerdict(
        label=label,
        confidence=confidence,
        summary=summary,
        report_markdown=report_markdown,
        model=model,
        latency_ms=latency_ms,
        cost_usd=cost_usd,
        decisive_signals=signals,
    )


def _lolbas_line(result: AnalysisResult) -> str:
    """One-line LOLBAS / MITRE-TTP signal for the triage prompt.

    Renders the deterministic ``result.lolbas_hits`` as ``binary=TECHNIQUE``
    pairs so the model sees the living-off-the-land techniques the sample
    references. Server-determined (our own detector output, not echoed sample
    text), so it is NOT attacker-wrapped. Advisory — a corroborating signal,
    never decisive alone.
    """
    hits = result.lolbas_hits or []
    if not hits:
        return "lolbas=none\n"
    rendered = " ".join(
        f"{h.binary}={h.technique_id}({h.evidence})" for h in hits[:16]
    )
    return f"lolbas={rendered}\n"


def _get_client() -> Any | None:
    """Return a lazily-constructed AsyncAnthropic, or None if SDK is missing.

    ``max_retries=4`` (2026-05-31 pre-launch latency pass, down from 8). The
    8-retry value is appropriate for the latency-insensitive batch jobs
    (``routes/alerts.py``, ``correlation/pipeline.py`` — the weekly
    injection-corpus run that absorbs sustained 529 OverloadedError bursts).
    But ``/v1/analyze`` is an INTERACTIVE upload: a user is staring at the
    progress bar. Eight retries with exponential backoff can stack into
    30–60s of dead air on a transient overload, which reads as "the product
    hung". Four retries keeps real resilience while bounding the worst-case
    wait — a genuinely sustained outage should fail fast and let the user
    retry, not freeze the tab.
    """
    global _anthropic_client
    if _anthropic_client is not None:
        return _anthropic_client
    try:
        from anthropic import AsyncAnthropic
    except ImportError:
        return None
    _anthropic_client = AsyncAnthropic(
        api_key=settings.anthropic_api_key,
        max_retries=4,
    )
    return _anthropic_client


def _extraction_is_empty(result: AnalysisResult) -> bool:
    """True if no extractor found anything worth burning an LLM token on.

    Cost-as-DoS defense — same shape as ``routes/alerts.py::_alert_is_empty``.
    A caller holding a leaked token could otherwise POST 100-byte empty files
    in a loop and bleed the Anthropic budget at near-zero attacker cost.
    """
    iocs = result.iocs
    has_iocs = bool(
        iocs.ipv4 or iocs.ipv6 or iocs.domains or iocs.urls
        or iocs.hashes or iocs.emails
    )
    has_strings = bool(result.strings)
    has_yara = bool(result.yara_hits)
    has_pe = result.pe is not None
    has_ole = result.ole is not None
    has_pdf = result.pdf is not None
    return not (
        has_iocs or has_strings or has_yara or has_pe or has_ole or has_pdf
    )


def _build_triage_prompt(result: AnalysisResult) -> str:
    """Assemble the triage user prompt. Every attacker-shaped field is wrapped.

    The static fields (file_type.detected, file_type.confidence,
    size_bytes, sha256) are server-determined and don't need wrapping;
    everything else is treated as attacker-controlled.

    2026-05-21 (layer-2): IOCs are rendered with per-value context tags
    (``contact``/``malware``/``neutral``) computed by
    ``classify_ioc_contexts``. PDF suspicious_keywords are bucketed by
    weight (high/medium/low) so the model sees structured signal rather
    than a flat dictionary-name list. A CTI coverage line surfaces the
    "X of Y IOCs matched the threat-intel feed" signal explicitly.
    """
    pe = result.pe
    ole = result.ole
    pdf = result.pdf
    iocs = result.iocs

    # Per-IOC context classification (layer-2 side-channel signal). Read-only,
    # never persisted; the dashboard never sees it. See
    # ioc_extract.classify_ioc_contexts for the heuristic.
    try:
        ioc_contexts = classify_ioc_contexts(iocs, result.strings)
    except Exception as e:  # noqa: BLE001 — never break triage on a side-channel
        logger.debug(
            "analyze_chain: classify_ioc_contexts failed: %s",
            e.__class__.__name__,
        )
        ioc_contexts = {}

    pe_block = "absent"
    if pe is not None:
        # Surface section entropy, not just names: hard rule 1's "high-entropy
        # packed section" clause was previously unevaluable because only names
        # reached the model. Show each section as name:entropy plus an explicit
        # max + packed-section summary (>7.0 = packed/encrypted convention).
        sec_pairs = [
            f"{s.get('name')}:{s.get('entropy')}" for s in pe.sections[:10]
        ]
        entropies = [
            float(s.get("entropy") or 0.0) for s in pe.sections
        ]
        max_entropy = round(max(entropies), 3) if entropies else 0.0
        packed = [
            str(s.get("name"))
            for s in pe.sections
            if float(s.get("entropy") or 0.0) >= 7.0
        ][:10]
        pe_block = wrap_untrusted(
            f"machine={pe.machine} signed={pe.signed} "
            f"is_dll={pe.is_dll} is_exe={pe.is_exe} is_driver={pe.is_driver} "
            f"imports={pe.imports[:20]} "
            f"suspicious_imports={pe.suspicious_imports[:20]} "
            f"sections={sec_pairs} "
            f"max_section_entropy={max_entropy} "
            f"packed_sections={packed}"
        )

    ole_block = "absent"
    if ole is not None:
        ole_block = wrap_untrusted(
            f"has_macros={ole.has_macros} macro_count={ole.macro_count} "
            f"autoexec_triggers={ole.autoexec_triggers[:10]} "
            f"suspicious_patterns={ole.suspicious_patterns[:10]} "
            f"external_relationships={ole.external_relationships[:5]}"
        )

    pdf_block = "absent"
    if pdf is not None:
        kw_high, kw_med, kw_low, kw_other = _bucket_pdf_keywords(
            pdf.suspicious_keywords[:20]
        )
        pdf_block = wrap_untrusted(
            f"page_count={pdf.page_count} "
            f"has_javascript={pdf.has_javascript} "
            f"has_embedded_files={pdf.has_embedded_files} "
            f"has_launch_actions={pdf.has_launch_actions} "
            f"has_open_action={pdf.has_open_action} "
            f"keywords_high_weight={kw_high} "
            f"keywords_medium_weight={kw_med} "
            f"keywords_low_weight={kw_low} "
            f"keywords_other={kw_other}"
        )

    # Render IOCs with context tags so the model sees, per-value:
    #   analyst@example.com[contact]   — strip from suspicion score (rule 2)
    #   45.33.32.156[malware]      — high-weight signal (rule 3)
    #   8.8.8.8[neutral]           — defer to other evidence
    iocs_block = wrap_untrusted(
        f"ipv4={_format_iocs_with_context(iocs.ipv4, ioc_contexts, 10)} "
        f"domains={_format_iocs_with_context(iocs.domains, ioc_contexts, 10)} "
        f"urls={_format_iocs_with_context(iocs.urls, ioc_contexts, 10)} "
        f"hashes={_format_iocs_with_context(iocs.hashes, ioc_contexts, 10)} "
        f"emails={_format_iocs_with_context(iocs.emails, ioc_contexts, 5)}"
    )

    yara_block = wrap_untrusted(
        ", ".join(f"{h.rule}[{','.join(h.tags)}]" for h in result.yara_hits[:20])
    ) if result.yara_hits else "none"

    cti_block = wrap_untrusted(
        "; ".join(
            f"{h.ioc_type}={h.value} family={h.malware_family or '-'} "
            f"tags={h.tags[:5]} confidence={h.confidence}"
            for h in result.cti_hits[:15]
        )
    ) if result.cti_hits else "none"

    strings_block = wrap_untrusted(
        " | ".join(s.value for s in result.strings[:30])
    ) if result.strings else "none"

    reputation_block = wrap_untrusted(
        "; ".join(
            f"{r.source}:{r.ioc_type}={r.value} "
            f"malicious={r.malicious} score={r.score} "
            f"label={r.label or '-'} malware={r.malware[:3]}"
            for r in result.ioc_reputation[:15]
        )
    ) if result.ioc_reputation else "none"

    filename_block = wrap_untrusted(result.filename or "-")
    ctype_block = wrap_untrusted(result.content_type or "-")
    cti_coverage = _cti_coverage_line(result)

    # Native-executable signal (server-determined, not attacker-wrapped). True
    # for stand-alone machine-code binaries (PE/ELF/Mach-O), which are
    # execution-capable by definition. Gates hard rule 1a: clean-by-absence is
    # for document/container formats only, never for a native executable.
    native_executable = result.file_type.detected in ("pe", "elf", "macho")
    native_line = f"native_executable={str(native_executable).lower()}\n"

    # LOLBAS / living-off-the-land signal: commonly-abused system binaries and
    # the MITRE techniques they enable, detected over imports/strings/filename.
    lolbas_line = _lolbas_line(result)

    # File-hash ground truth: the sample's OWN digest is in a CURATED malicious
    # feed. Strongest possible signal (mirror of the known-good short-circuit).
    # Community/OSINT reputation hits on the own hash do NOT set this (P0 #1).
    file_hash_line = (
        f"file_hash_known_bad={str(_file_hash_known_bad(result)).lower()}\n"
    )

    # Trusted-publisher exoneration signal (server-determined, NOT
    # attacker-wrapped: these come from cryptographic Authenticode verification,
    # not echoed sample bytes). Gates hard rule 10 — a verified + allowlisted
    # publisher caps the verdict at clean/low and forbids conviction on
    # community/heuristic signals alone. Distinct from the legacy CLAIMED
    # signed=/signer fields, which grant no trust.
    if pe is not None and pe.signature_verified and pe.publisher_trusted:
        sig_pub = pe.publisher_name or "trusted-publisher"
        signature_trust_line = (
            "signature_trust=VERIFIED_TRUSTED_PUBLISHER "
            f"publisher={wrap_untrusted(sig_pub)} "
            f"status={pe.signature_status or 'verified'} "
            "(cryptographically-verified Authenticode + curated allowlist — "
            "rule 10 exoneration applies)\n"
        )
    elif (
        pe is not None
        and pe.signature_verified
        and pe.signature_trust_tier == "reputably_signed"
    ):
        # Tier-1 (GENERAL): verified signature chaining to a PUBLIC code-signing
        # root, but the vendor is not on our curated allowlist. Gates rule 10a:
        # cap at 'suspicious', do NOT convict likely_malicious on community/
        # heuristic signals alone, but YIELD to a strong static red flag.
        sig_who = pe.signer or "unknown-signer"
        signature_trust_line = (
            "signature_trust=VERIFIED_REPUTABLY_SIGNED "
            f"signer={wrap_untrusted(sig_who)} "
            f"status={pe.signature_status or 'verified'} "
            "(cryptographically-verified Authenticode chaining to a public "
            "code-signing root, vendor NOT on the curated allowlist — rule 10a "
            "soft cap applies: cap at suspicious, yield to strong static flags)\n"
        )
    elif pe is not None:
        signature_trust_line = (
            "signature_trust=not_verified_trusted "
            f"(signature_verified={str(pe.signature_verified).lower()} "
            f"signature_trust_tier={pe.signature_trust_tier} "
            f"publisher_trusted={str(pe.publisher_trusted).lower()}; "
            "legacy signed/signer are CLAIMED-only and grant no trust)\n"
        )
    else:
        signature_trust_line = "signature_trust=not_applicable\n"

    # Community-reputation consensus (server-determined). Counts INDEPENDENT
    # community OSINT sources calling any indicator malicious + whether a static
    # red flag exists. Gates hard rule 8a: one community source alone is
    # advisory; >=2 sources, or 1 source + a static red flag, justify a lean.
    community_sources = _community_malicious_sources(result)
    static_red = _static_red_flag(result)
    consensus_line = (
        "community_reputation_consensus="
        f"sources={len(community_sources)}{list(community_sources)} "
        f"static_red_flag={static_red or 'none'} "
        "(>=2 independent community sources OR 1 source + a static red flag "
        "needed before community reputation justifies a malicious lean — "
        "a single community hit is advisory only)\n"
    )

    # System-binary impersonation (server-determined, NOT attacker-wrapped: this
    # is our own verdict, not an echoed input). True only when the file *calls
    # itself* a known OS-binary name, is a PE, and carries code-injection
    # imports — yet did NOT match a known-good hash (trusted files short-circuit
    # before the chain, so reaching here already implies hash-not-known-good).
    # Gating on suspicious_imports keeps precision high: a legitimate cmd.exe
    # from an OS build we haven't catalogued has no injection imports and is NOT
    # flagged. See known_good.matches_system_binary_name.
    impersonated_name = (
        known_good.matches_system_binary_name(result.filename)
        if pe is not None and pe.suspicious_imports
        else None
    )
    impersonation_line = (
        f"system_name_impersonation={impersonated_name} "
        "(file claims this OS-binary name but its hash is NOT known-good AND it "
        "carries code-injection imports — treat the name as IMPERSONATION "
        "evidence, not reassurance)\n"
        if impersonated_name
        else "system_name_impersonation=none\n"
    )

    return (
        "Triage this static-analysis result. Reply with STRICT JSON only.\n"
        f"sha256={result.sha256}\n"
        f"size_bytes={result.size_bytes}\n"
        f"file_type.detected={result.file_type.detected}\n"
        f"file_type.confidence={result.file_type.confidence}\n"
        f"filename={filename_block}\n"
        f"content_type={ctype_block}\n"
        f"{file_hash_line}"
        f"{signature_trust_line}"
        f"{consensus_line}"
        f"{native_line}"
        f"{impersonation_line}"
        f"{lolbas_line}"
        f"pe={pe_block}\n"
        f"ole={ole_block}\n"
        f"pdf={pdf_block}\n"
        f"iocs={iocs_block}\n"
        f"{cti_coverage}\n"
        f"yara_hits={yara_block}\n"
        f"cti_hits={cti_block}\n"
        f"ioc_reputation={reputation_block}\n"
        f"strings_sample={strings_block}"
    )


def _build_enrich_prompt(result: AnalysisResult, triage_summary: str) -> str:
    iocs = result.iocs
    iocs_block = wrap_untrusted(
        f"ipv4={iocs.ipv4[:10]} domains={iocs.domains[:10]} "
        f"urls={iocs.urls[:10]} hashes={iocs.hashes[:10]}"
    )
    cti_block = wrap_untrusted(
        "; ".join(
            f"{h.ioc_type}={h.value} family={h.malware_family or '-'} "
            f"attack_type={h.attack_type or '-'} tags={h.tags[:5]} "
            f"confidence={h.confidence} source={h.source or '-'}"
            for h in result.cti_hits[:15]
        )
    ) if result.cti_hits else "none"
    triage_block = wrap_untrusted(triage_summary)

    return (
        "Produce a 2-3 sentence enrichment narrative linking the IOCs and "
        "CTI hits to known threat patterns where the evidence supports it.\n"
        f"triage_summary={triage_block}\n"
        f"iocs={iocs_block}\n"
        f"cti_hits={cti_block}"
    )


def _build_report_prompt(
    result: AnalysisResult, triage_summary: str, enrichment: str | None,
    *, label: str = "likely_malicious", investigation: str | None = None,
) -> str:
    # The triage prompt assembler does the wrapping work — reuse it as the
    # technical-details block, then append the natural-language pieces.
    indicators_block = _build_triage_prompt(result)
    triage_block = wrap_untrusted(triage_summary)
    enrich_block = wrap_untrusted(enrichment or "(no enrichment narrative)")
    investigation_block = (
        wrap_untrusted(investigation) if investigation else None
    )

    # `label` is a whitelisted enum from _parse_triage (likely_malicious /
    # suspicious / clean / unknown) — never free-form user text — so it is safe
    # to interpolate outside the untrusted wrapper. Leading the prompt with it
    # keeps a "suspicious" report calibrated: the writer must not escalate a
    # borderline verdict into a confirmed-malicious claim.
    return (
        "Write the full markdown analysis report. Use the sections listed in "
        "the system prompt.\n\n"
        f"## Verdict label\n**{label}** — lead the report with this exact "
        "classification and calibrate the language to it. A 'suspicious' "
        "sample is NOT confirmed malicious; say what raises suspicion and what "
        "would confirm or clear it, without overstating.\n\n"
        f"## Triage classification\n{triage_block}\n\n"
        f"## Enrichment narrative\n{enrich_block}\n\n"
        + (
            f"## Investigation findings\n{investigation_block}\n\n"
            if investigation_block
            else ""
        )
        + f"## Raw technical indicators\n{indicators_block}"
    )


def _parse_triage(text: str) -> tuple[VerdictLabel, float, str] | None:
    """Parse the strict-JSON triage response. Returns None on any parse error.

    Defensively strips markdown fences in case the model ignored "no fences".
    """
    stripped = text.strip()
    if stripped.startswith("```"):
        # Drop the first fence line and the trailing fence.
        lines = stripped.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        stripped = "\n".join(lines).strip()

    try:
        obj = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(obj, dict):
        return None

    label = obj.get("label")
    if label not in ("likely_malicious", "suspicious", "clean", "unknown"):
        return None

    confidence_raw = obj.get("confidence", 0.0)
    try:
        confidence = float(confidence_raw)
    except (TypeError, ValueError):
        return None
    if not 0.0 <= confidence <= 1.0:
        confidence = max(0.0, min(1.0, confidence))

    summary = obj.get("summary", "")
    if not isinstance(summary, str):
        return None
    summary = summary[:4000]

    return label, confidence, summary  # type: ignore[return-value]


def _extract_text(resp: Any) -> str:
    return "".join(getattr(b, "text", "") for b in (resp.content or [])).strip()


def _resp_cost_cents(model: str, resp: Any) -> int:
    """Compute cost in cents for one Anthropic response. Never raises."""
    try:
        usage = getattr(resp, "usage", None)
        if usage is None:
            return 0
        in_toks = int(getattr(usage, "input_tokens", 0) or 0)
        out_toks = int(getattr(usage, "output_tokens", 0) or 0)
        return telemetry.cost_cents(model, in_toks, out_toks)
    except Exception:  # noqa: BLE001
        return 0


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #


async def run_analyze_chain(
    result: AnalysisResult,
    *,
    tier: str | None = None,
    sample_bytes: bytes | None = None,
) -> LlmVerdict | None:
    """Three-step LLM chain for /v1/analyze.

    Returns:
      - ``LlmVerdict(...)`` on any chain run, including failure paths (label
        falls back to ``"unknown"`` with the failure reason in ``summary``).
      - ``None`` when the entire chain was skipped — no API key, no SDK
        installed, or the all-extractor-blank short-circuit fired.

    ``tier`` is the caller's Verdict tier (from the quota lookup). It gates
    chain DEPTH, not chain access:

      * ``"community"`` → triage-only funnel. The free tier gets the Haiku
        classification (label + confidence + one-line summary) and an
        upgrade prompt for the enriched Sonnet report — it never triggers
        the enrich/Sonnet spend. Matches the /pricing "classification only"
        copy and keeps the free tier's unit economics flat (one Haiku call,
        capped at 1/day by the quota gate).
      * any paid tier OR ``None`` (service principals / testbed / Wazuh
        integrator path, which skip the quota lookup) → full chain.

    Never raises. The route's wrapper is belt-and-braces.
    """
    # Trust anchor (highest precedence, runs even with no API key): an exact
    # known-good OS-binary hash match is unforgeable ground truth that the file
    # is verified-clean (the route sets result.trusted_os_binary after the
    # allowlist lookup + CTI override guard). Return a deterministic clean
    # verdict and SKIP the LLM entirely — there is nothing for a model to add
    # about a byte-for-byte known file, and asking would only introduce
    # variance into a known-correct answer. Cost/latency are zero by construction.
    if result.trusted_os_binary:
        telemetry.record_skipped(_HAIKU_MODEL, "analyze_triage")
        return LlmVerdict(
            label="clean",
            confidence=0.99,
            summary=(
                result.trust_reason
                or "Known-good operating-system binary (sha256 matches a "
                "verified OS file)."
            ),
            report_markdown=None,
            model=None,
            latency_ms=0,
            cost_usd=0.0,
        )

    # Skip-1: API key unset (dev/test path). Matches the pre-#19 contract.
    if not settings.anthropic_api_key:
        telemetry.record_skipped(_HAIKU_MODEL, "analyze_triage")
        return None

    # Skip-2: SDK missing. Treat as "no LLM available" — same as no key.
    client = _get_client()
    if client is None:
        telemetry.record_skipped(_HAIKU_MODEL, "analyze_triage")
        return None

    # Skip-3: extractors found nothing. Don't burn tokens classifying air.
    if _extraction_is_empty(result):
        telemetry.record_skipped(_HAIKU_MODEL, "analyze_triage")
        return LlmVerdict(
            label="unknown",
            confidence=0.0,
            summary=(
                "No extractable signals; static analysis yielded no IOCs, "
                "YARA hits, or per-type metadata."
            ),
            report_markdown=None,
            model=None,
            latency_ms=0,
            cost_usd=0.0,
        )

    total_latency_ms = 0
    total_cost_cents = 0
    last_model_used: str | None = None

    # --- Step 1: triage ---------------------------------------------------- #
    triage_prompt = _build_triage_prompt(result)
    t0 = time.monotonic()
    try:
        triage_resp = await telemetry.track(
            model=_HAIKU_MODEL,
            purpose="analyze_triage",
            fn=lambda: client.messages.create(
                model=_HAIKU_MODEL,
                max_tokens=_HAIKU_TRIAGE_MAX_TOKENS,
                system=_current_date_context() + _TRIAGE_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": triage_prompt}],
                timeout=_HAIKU_TIMEOUT_SECS,
            ),
        )
    except Exception as e:  # noqa: BLE001 — failure is in-scope for this chain
        latency_ms = int((time.monotonic() - t0) * 1000)
        logger.warning("analyze_chain: triage failed: %s", e.__class__.__name__)
        return LlmVerdict(
            label="unknown",
            confidence=0.0,
            summary=f"LLM chain failed at triage ({e.__class__.__name__}).",
            report_markdown=None,
            model=_HAIKU_MODEL,
            latency_ms=latency_ms,
            cost_usd=0.0,
        )

    step_latency = int((time.monotonic() - t0) * 1000)
    total_latency_ms += step_latency
    total_cost_cents += _resp_cost_cents(_HAIKU_MODEL, triage_resp)
    last_model_used = _HAIKU_MODEL

    parsed = _parse_triage(_extract_text(triage_resp))
    if parsed is None:
        return LlmVerdict(
            label="unknown",
            confidence=0.0,
            summary="Triage parse error: model returned non-JSON or wrong shape.",
            report_markdown=None,
            model=_HAIKU_MODEL,
            latency_ms=total_latency_ms,
            cost_usd=round(total_cost_cents / 100.0, 6),
        )
    label, confidence, summary = parsed

    # Deterministic trusted-publisher exoneration clamp (P1 #6 — defense in
    # depth). Applied BEFORE every downstream gate so a would-be malicious model
    # call on a cryptographically-verified trusted-publisher binary is capped at
    # clean/low here, regardless of what the model said — and the downgrade then
    # correctly skips the enrichment/Sonnet spend at Gate-1. The one override
    # (curated-CTI known-bad on the exact hash) is honoured inside the clamp.
    clamped_label, clamped_conf, clamped_summary = _clamp_for_signed_software(
        result, label, confidence, summary
    )
    exoneration_clamped = clamped_label != label
    label, confidence, summary = clamped_label, clamped_conf, clamped_summary
    label, confidence, summary = _clamp_for_community_only(result, label, confidence, summary)

    # Gate-0 (tier): Community is a triage-only funnel. Free users get the
    # Haiku classification and nothing more — no enrichment, no Sonnet
    # report — regardless of how malicious the triage looks. They convert
    # to Researcher for the full Flash→Haiku→Sonnet chain. This must come
    # BEFORE the malicious/suspicious gates so a community-tier upload of a
    # known-bad sample still stops at triage.
    if tier == "community":
        return _make_verdict(
            result,
            label=label,
            confidence=confidence,
            summary=summary,
            report_markdown=None,
            model=_HAIKU_MODEL,
            latency_ms=total_latency_ms,
            cost_usd=round(total_cost_cents / 100.0, 6),
            clamped=exoneration_clamped,
        )

    # Gate-1: don't enrich/report for clean or unknown.
    if label not in ("likely_malicious", "suspicious"):
        return _make_verdict(
            result,
            label=label,
            confidence=confidence,
            summary=summary,
            report_markdown=None,
            model=_HAIKU_MODEL,
            latency_ms=total_latency_ms,
            cost_usd=round(total_cost_cents / 100.0, 6),
            clamped=exoneration_clamped,
        )

    # Gate-2: enrichment only if there's signal worth enriching.
    iocs = result.iocs
    has_signal = bool(
        iocs.ipv4 or iocs.ipv6 or iocs.domains or iocs.urls
        or iocs.hashes or iocs.emails
        or result.cti_hits or result.yara_hits
    )
    enrichment_text: str | None = None
    if has_signal:
        enrich_prompt = _build_enrich_prompt(result, summary)
        t1 = time.monotonic()
        try:
            enrich_resp = await telemetry.track(
                model=_HAIKU_MODEL,
                purpose="analyze_enrichment",
                fn=lambda: client.messages.create(
                    model=_HAIKU_MODEL,
                    max_tokens=_HAIKU_ENRICH_MAX_TOKENS,
                    system=_current_date_context() + _ENRICH_SYSTEM_PROMPT,
                    messages=[{"role": "user", "content": enrich_prompt}],
                    timeout=_HAIKU_TIMEOUT_SECS,
                ),
            )
            total_latency_ms += int((time.monotonic() - t1) * 1000)
            total_cost_cents += _resp_cost_cents(_HAIKU_MODEL, enrich_resp)
            enrichment_text = _extract_text(enrich_resp) or None
        except Exception as e:  # noqa: BLE001
            total_latency_ms += int((time.monotonic() - t1) * 1000)
            logger.warning(
                "analyze_chain: enrichment failed: %s", e.__class__.__name__,
            )
            # Continue — enrichment is optional. The report step can still run
            # without it, and the triage verdict is already populated.

    # Report step: a long-form Sonnet report for BOTH actionable labels —
    # likely_malicious AND suspicious. A paying Researcher who uploads a
    # borderline sample needs the analyst write-up just as much as for a
    # confirmed-bad one; withholding it created a paid dead-zone (a
    # "suspicious" verdict with no report to act on). Only these two labels
    # reach here: Gate-0 returned community, and Gate-1 returned clean/unknown,
    # so the report only ever runs for a paid/service principal on an
    # actionable label. Cost stays bounded by the per-tier daily quota
    # (Researcher 20/day → at most 20 Sonnet calls/day/user; ~$0.005 each).
    # The label is threaded into the prompt so the report LEADS with the
    # correct verdict word — a "suspicious" report must not assert "malicious".
    # `label` is a constrained enum from _parse_triage (one of four whitelisted
    # values), not user-controlled text, so interpolating it raw is safe.
    # Agentic investigation (paid tier only, flag-gated, default off). Between
    # enrichment and the report, hand the model read-only tools so it can pull on
    # a thread the one-shot triage couldn't — pivot a single IOC through the CTI
    # feed, confirm/rule out a specific indicator. Requires the raw bytes (the
    # one thing the summary-only chain never had). Best-effort: any failure
    # leaves findings None and the report runs exactly as before. Cost/latency
    # roll into the chain totals so the per-tier quota still bounds spend.
    investigation_text: str | None = None
    if (
        settings.analyze_agentic_tools_enabled
        and sample_bytes is not None
    ):
        t_inv = time.monotonic()
        try:
            ctx = ToolContext(data=sample_bytes, result=result)
            outcome = await run_investigation(
                client,
                ctx,
                user_prompt=build_investigation_prompt(summary, label),
                model=_HAIKU_MODEL,
            )
            total_latency_ms += outcome.latency_ms
            total_cost_cents += outcome.cost_cents
            investigation_text = outcome.findings
        except Exception as e:  # noqa: BLE001 — investigation is optional
            total_latency_ms += int((time.monotonic() - t_inv) * 1000)
            logger.warning(
                "analyze_chain: investigation failed: %s", e.__class__.__name__,
            )

    report_prompt = _build_report_prompt(
        result, summary, enrichment_text, label=label,
        investigation=investigation_text,
    )
    sonnet_model = settings.correlation_model
    t2 = time.monotonic()
    try:
        report_resp = await telemetry.track(
            model=sonnet_model,
            purpose="analyze_report",
            fn=lambda: client.messages.create(
                model=sonnet_model,
                max_tokens=_SONNET_MAX_TOKENS,
                system=_current_date_context() + _REPORT_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": report_prompt}],
                timeout=_SONNET_TIMEOUT_SECS,
            ),
        )
        total_latency_ms += int((time.monotonic() - t2) * 1000)
        total_cost_cents += _resp_cost_cents(sonnet_model, report_resp)
        report_md: str | None = _extract_text(report_resp) or None
        last_model_used = sonnet_model
        # Fail-loud truncation observability. A complete report should end
        # because the model finished ("end_turn"), NEVER because it ran into the
        # token cap ("max_tokens"). If it hit the wall the report is clipped
        # mid-sentence — the exact bug we fixed by raising _SONNET_MAX_TOKENS +
        # mandating structural completeness. Surface it as a WARNING with the
        # sha so a regression is caught in logs/metrics instead of silently
        # shipping a half-report to a paying analyst.
        if getattr(report_resp, "stop_reason", None) == "max_tokens":
            logger.warning(
                "analyze_chain: report TRUNCATED at token cap "
                "(stop_reason=max_tokens, max_tokens=%d, sha=%s) — report is "
                "clipped; raise _SONNET_MAX_TOKENS or tighten the prompt",
                _SONNET_MAX_TOKENS,
                getattr(result, "sha256", "?"),
            )
    except Exception as e:  # noqa: BLE001
        total_latency_ms += int((time.monotonic() - t2) * 1000)
        logger.warning(
            "analyze_chain: report failed: %s", e.__class__.__name__,
        )
        report_md = None
        # last_model_used stays as Haiku — the report call burned but produced
        # nothing usable, so surface the prose-step model as None below.

    return _make_verdict(
        result,
        label=label,
        confidence=confidence,
        summary=(
            f"{summary} {enrichment_text}".strip()
            if enrichment_text else summary
        )[:4000],
        report_markdown=report_md,
        model=last_model_used,
        latency_ms=total_latency_ms,
        cost_usd=round(total_cost_cents / 100.0, 6),
        clamped=exoneration_clamped,
    )
