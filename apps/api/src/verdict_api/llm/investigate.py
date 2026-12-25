"""Agentic read-only investigation layer for ``/v1/analyze`` (M2 deepening).

The triage chain in ``analyze_chain.py`` is *one-shot*: the model reasons once
over a fixed extraction summary and cannot pull on a thread it spots (decode a
blob, pivot a single IOC through the CTI feed, re-read a structure). That is the
real ceiling on accuracy. This module gives the model a small set of READ-ONLY
tools it can call on demand between triage and the report, then concludes with a
short findings narrative the report step can ground on.

Design constraints (all load-bearing):

* **Read-only.** Tools observe the sample; none execute it, write files, or
  reach the network outside our own CTI mirror. Dynamic detonation is Pro-tier,
  deferred — see ``project_analysis_roadmap`` memory.
* **Bounded.** ``MAX_TOOL_ITERATIONS`` caps tool-call rounds per investigation,
  so a looping or adversarial model cannot farm unbounded LLM/tool spend on one
  upload (cost-as-DoS defense, same posture as ``analyze_chain._extraction_is_empty``).
* **Injection-safe.** Every tool result is attacker-influenced (it derives from
  the uploaded sample) and is wrapped in ``wrap_untrusted`` before it re-enters
  the model context — identical contract to the triage prompt.
* **Fail-open.** No tool and no loop step ever raises out of here. A failed tool
  returns an error string the model can read and route around; a failed
  investigation returns ``findings=None`` and the chain proceeds without it.
* **Deterministic + cached.** Tool output is cached per ``(tool, canonical-args)``
  within one investigation, so the model re-asking the same question is free and
  can't be used to amplify cost.

Tools live in ``_REGISTRY`` behind one uniform contract; current roster is
``cti_lookup`` (CTI feed pivot), ``pdfid`` (raw PDF keyword/structure scan),
``pe_dump`` (full parsed-PE detail past the summary truncation), and
``decode_blob`` (dependency-free base64/hex de-obfuscation). Heavier candidates
(capa, FLOSS) must pass the repo dependency-hygiene gate before adoption.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from verdict_api import telemetry
from verdict_api.analyzers import decode_blob as decode_mod
from verdict_api.analyzers import pdfid as pdfid_mod
from verdict_api.analyzers import strings as strings_mod
from verdict_api.enrichment.cti import lookup_iocs
from verdict_api.llm._prompt_safety import UNTRUSTED_TAG_CONTRACT, wrap_untrusted
from verdict_api.schemas.analysis import AnalysisResult

logger = logging.getLogger("verdict.llm.investigate")

# --------------------------------------------------------------------------- #
# Caps
# --------------------------------------------------------------------------- #

# Hard ceiling on tool-call ROUNDS in a single investigation. Each round may
# carry several tool_use blocks; we also cap total tool calls below. After this
# many rounds we force one final tool-less turn so the model must conclude.
MAX_TOOL_ITERATIONS = 6

# Absolute cap on individual tool invocations across all rounds — a single round
# could request many tool_use blocks, so the per-round cap alone isn't enough to
# bound spend. Once hit, further tool_use blocks are answered with a "budget
# exhausted" result instead of being dispatched.
MAX_TOOL_CALLS = 10

_MAX_INDICATOR_LEN = 2048
_MAX_TOOL_OUTPUT_CHARS = 8000

_INVESTIGATE_MAX_TOKENS = 700
_INVESTIGATE_TIMEOUT_SECS = 20.0

# Supported cti_lookup indicator types → the key shape ``cti.lookup_iocs``
# expects. ``hash`` maps to the "hashes" bucket; the CTI layer infers md5/sha1/
# sha256 from length and drops malformed ones.
_CTI_TYPE_TO_BUCKET = {
    "ipv4": "ipv4",
    "domain": "domains",
    "url": "urls",
    "hash": "hashes",
}


# --------------------------------------------------------------------------- #
# Tool context + registry
# --------------------------------------------------------------------------- #


@dataclass
class ToolContext:
    """Per-investigation handle passed to every tool handler.

    Carries the raw sample bytes (the thing the one-shot chain never had) plus
    the already-computed ``AnalysisResult`` so a tool can cross-reference what
    the extractors found. ``_cache`` memoises ``(tool, canonical-args) → output``
    for the lifetime of one investigation.
    """

    data: bytes
    result: AnalysisResult
    _cache: dict[tuple[str, str], str] = field(default_factory=dict)

    @property
    def sha256(self) -> str:
        return self.result.sha256


ToolHandler = Callable[[dict[str, Any], ToolContext], Awaitable[str]]


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: ToolHandler


# --------------------------------------------------------------------------- #
# Tool: cti_lookup
# --------------------------------------------------------------------------- #


async def _cti_lookup_handler(args: dict[str, Any], ctx: ToolContext) -> str:
    """Look one indicator up in the local CTI feed.

    Structured args only: ``indicator`` (str) + ``indicator_type`` (one of
    ipv4/domain/url/hash). Returns matched feed rows, or an explicit
    zero-hits-is-evidence message — a clean miss across a large feed is
    meaningful negative evidence, not nothing.
    """
    indicator = args.get("indicator")
    if not isinstance(indicator, str) or not indicator.strip():
        return "error: 'indicator' must be a non-empty string."
    indicator = indicator.strip()[:_MAX_INDICATOR_LEN]

    itype = args.get("indicator_type")
    bucket = _CTI_TYPE_TO_BUCKET.get(itype) if isinstance(itype, str) else None
    if bucket is None:
        return (
            f"error: unsupported indicator_type {itype!r}; expected one of "
            "ipv4, domain, url, hash."
        )

    matches = await lookup_iocs({bucket: [indicator]})
    if not matches:
        return (
            f"No CTI feed match for {itype}={indicator!r}. Zero hits across the "
            "curated CTI feed is meaningful NEGATIVE evidence — real "
            "malware infrastructure is usually seen there within months of "
            "activity."
        )
    lines = [m.to_prompt_line() for m in matches[:10]]
    return f"CTI feed hits for {itype}={indicator!r} ({len(matches)}):\n" + "\n".join(lines)


_CTI_LOOKUP_TOOL = Tool(
    name="cti_lookup",
    description=(
        "Look a single indicator of compromise up in Verdict's threat-intel "
        "feed. Use it to confirm or rule out a specific IP, domain, "
        "URL, or file hash you saw in the extraction summary. A zero-hit result "
        "is meaningful negative evidence."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "indicator": {
                "type": "string",
                "description": "The exact indicator value to look up.",
            },
            "indicator_type": {
                "type": "string",
                "enum": ["ipv4", "domain", "url", "hash"],
                "description": "The kind of indicator.",
            },
        },
        "required": ["indicator", "indicator_type"],
    },
    handler=_cti_lookup_handler,
)


# --------------------------------------------------------------------------- #
# Tool: pdfid
# --------------------------------------------------------------------------- #


async def _pdfid_handler(args: dict[str, Any], ctx: ToolContext) -> str:
    """Run the PDFID-style raw-byte scan on the sample.

    Takes no args. Returns the de-obfuscated keyword histogram + structure
    counts — the signal the structured pypdf walk can't give (notably
    ``#``-hex-hidden ``/JavaScript``). Refuses non-PDF samples so the model
    doesn't reason over a meaningless all-zero scan of, say, a PE.
    """
    data = ctx.data
    detected = ctx.result.file_type.detected if ctx.result.file_type else ""
    if detected != "pdf" and b"%PDF-" not in data[:1024]:
        return (
            "error: sample is not a PDF "
            f"(detected file type={detected!r}); pdfid does not apply."
        )
    scan = pdfid_mod.scan(data)
    return pdfid_mod.format_for_prompt(scan)


_PDFID_TOOL = Tool(
    name="pdfid",
    description=(
        "Scan a PDF sample's raw bytes for suspicious structure: a de-obfuscated "
        "histogram of dangerous keywords (/JS, /OpenAction, /Launch, /JBIG2Decode, "
        "/EmbeddedFile, ...) plus object/stream counts. Crucially it decodes "
        "#-hex-obfuscated names (e.g. /J#61vaScript) that a plain keyword scan "
        "misses, and flags obj/endobj mismatches. Use it on a borderline PDF to "
        "confirm or rule out an exploit shape. Only valid for PDF samples."
    ),
    input_schema={"type": "object", "properties": {}},
    handler=_pdfid_handler,
)


# --------------------------------------------------------------------------- #
# Tool: pe_dump
# --------------------------------------------------------------------------- #

# Higher caps than the triage summary (which truncates imports to [:20]). A
# packed dropper can hide its intent in the 21st..200th import; the whole point
# of this tool is to let the model see past the summary's truncation. Still
# bounded so a crafted import table can't blow the prompt budget.
_PE_IMPORTS_CAP = 200
_PE_SECTIONS_CAP = 40
_PE_EXPORTS_CAP = 100


async def _pe_dump_handler(args: dict[str, Any], ctx: ToolContext) -> str:
    """Return the FULL (bounded) parsed-PE detail the triage summary truncates.

    Reads the already-extracted ``PeInfo`` — no re-parse, no new dependency. The
    summary caps imports at 20; a packer's give-away API can sit past that. This
    surfaces the full import table, every section + entropy, and exports on
    demand.
    """
    pe = ctx.result.pe
    if pe is None:
        return "error: sample has no parsed PE structure; pe_dump does not apply."

    sections = "; ".join(
        f"{s.get('name')}(entropy={s.get('entropy')})"
        for s in pe.sections[:_PE_SECTIONS_CAP]
    ) or "none"
    return (
        f"machine={pe.machine} is_dll={pe.is_dll} is_exe={pe.is_exe} "
        f"is_driver={pe.is_driver} entry_point={pe.entry_point} "
        f"image_base={pe.image_base} signed={pe.signed} signer={pe.signer}\n"
        f"suspicious_imports ({len(pe.suspicious_imports)}): "
        f"{pe.suspicious_imports[:_PE_IMPORTS_CAP]}\n"
        f"imports ({len(pe.imports)}): {pe.imports[:_PE_IMPORTS_CAP]}\n"
        f"exports ({len(pe.exports)}): {pe.exports[:_PE_EXPORTS_CAP]}\n"
        f"sections: {sections}"
    )


_PE_DUMP_TOOL = Tool(
    name="pe_dump",
    description=(
        "Return the full parsed detail of a PE (Windows executable/DLL/driver) "
        "sample: the complete import table, every section with its entropy, and "
        "exports — beyond the truncated set in the triage summary. Use it when a "
        "PE looks borderline and you need to see imports or a high-entropy "
        "(packed) section the summary cut off. Only valid for PE samples."
    ),
    input_schema={"type": "object", "properties": {}},
    handler=_pe_dump_handler,
)


# --------------------------------------------------------------------------- #
# Tool: decode_blob
# --------------------------------------------------------------------------- #

_MAX_DECODE_INPUT = 100_000


async def _decode_blob_handler(args: dict[str, Any], ctx: ToolContext) -> str:
    """Decode a base64/hex blob the model spotted in the triage summary.

    Structured args: ``blob`` (str, the encoded text) + optional ``encoding``
    (auto/base64/hex, default auto). Correctly renders UTF-16LE (PowerShell
    ``-EncodedCommand``) and flags a nested second layer. A failure to decode is
    itself evidence and is returned as such, not as an error the model ignores.
    """
    blob = args.get("blob")
    if not isinstance(blob, str) or not blob.strip():
        return "error: 'blob' must be a non-empty string (the encoded text to decode)."
    blob = blob[:_MAX_DECODE_INPUT]

    encoding = args.get("encoding", "auto")
    if not isinstance(encoding, str):
        encoding = "auto"

    result = decode_mod.decode(blob, encoding=encoding)
    return decode_mod.format_for_prompt(result)


_DECODE_BLOB_TOOL = Tool(
    name="decode_blob",
    description=(
        "Decode an encoded string you saw in the triage summary (a base64 or hex "
        "blob — e.g. a PowerShell -EncodedCommand, an embedded URL, a config "
        "string). Pass the exact encoded text as 'blob'. It correctly renders "
        "UTF-16LE PowerShell payloads and flags a nested second encoding layer. "
        "Use it to reveal what an obfuscated blob actually contains; a clean "
        "failure to decode is also informative."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "blob": {
                "type": "string",
                "description": "The exact encoded text to decode.",
            },
            "encoding": {
                "type": "string",
                "enum": ["auto", "base64", "hex"],
                "description": "Codec hint; 'auto' tries each and keeps the most plausible.",
            },
        },
        "required": ["blob"],
    },
    handler=_decode_blob_handler,
)


# --------------------------------------------------------------------------- #
# Tool: strings_search
# --------------------------------------------------------------------------- #

# Scan a generous slice of the sample's printable strings — far past the triage
# summary's truncation — but bounded so a pure-text upload can't farm work.
_STRINGS_SEARCH_MAX_STRINGS = 20_000
_STRINGS_SEARCH_MAX_HITS = 50
_STRINGS_QUERY_MAX_LEN = 256


async def _strings_search_handler(args: dict[str, Any], ctx: ToolContext) -> str:
    """Grep the sample's printable strings for a query the model spotted.

    The triage summary caps strings at a couple thousand and truncates; a C2
    domain or a give-away API name can sit past the cut. This re-extracts a
    generous slice of ASCII+UTF-16LE strings from the raw bytes and filters them
    by a literal substring (default, case-insensitive) or a regex.
    """
    query = args.get("query")
    if not isinstance(query, str) or not query.strip():
        return "error: 'query' must be a non-empty string."
    query = query[:_STRINGS_QUERY_MAX_LEN]

    use_regex = bool(args.get("regex", False))
    matcher: Any
    if use_regex:
        try:
            matcher = re.compile(query, re.IGNORECASE)
        except re.error as e:
            return f"error: invalid regex {query!r}: {e}."
    else:
        needle = query.lower()
        matcher = None

    hits, _errors = strings_mod.extract(ctx.data, max_strings=_STRINGS_SEARCH_MAX_STRINGS)
    matched: list[str] = []
    for h in hits:
        if len(matched) >= _STRINGS_SEARCH_MAX_HITS:
            break
        value = h.value
        ok = matcher.search(value) if matcher is not None else (needle in value.lower())
        if ok:
            matched.append(f"@0x{h.offset:x} [{h.encoding}] {value}")

    if not matched:
        scanned = len(hits)
        cap_note = " (string scan hit its cap; result may be incomplete)" if (
            scanned >= _STRINGS_SEARCH_MAX_STRINGS
        ) else ""
        return (
            f"No printable string matched {query!r} across {scanned} extracted "
            f"strings{cap_note}. Absence is evidence but not proof — the string "
            "could be encoded (try decode_blob) or in a packed/encrypted section."
        )
    more = "" if len(matched) < _STRINGS_SEARCH_MAX_HITS else " (capped; refine the query)"
    return f"{len(matched)} string match(es) for {query!r}{more}:\n" + "\n".join(matched)


_STRINGS_SEARCH_TOOL = Tool(
    name="strings_search",
    description=(
        "Search the sample's printable strings (ASCII + UTF-16LE) for a substring "
        "or regex — across the FULL sample, past the truncation in the triage "
        "summary. Use it to confirm a suspected URL, domain, API name, file path, "
        "registry key, or command fragment is actually present, with its byte "
        "offset. Set regex=true to use a regular expression. A no-match result is "
        "meaningful (the string may be encoded — try decode_blob)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": (
                    "Literal substring (case-insensitive) or, with regex=true, a pattern."
                ),
            },
            "regex": {
                "type": "boolean",
                "description": "Treat 'query' as a regular expression. Default false.",
            },
        },
        "required": ["query"],
    },
    handler=_strings_search_handler,
)


# Registry. Insertion order is the order the tools are advertised to the model.
_REGISTRY: dict[str, Tool] = {
    _CTI_LOOKUP_TOOL.name: _CTI_LOOKUP_TOOL,
    _PDFID_TOOL.name: _PDFID_TOOL,
    _PE_DUMP_TOOL.name: _PE_DUMP_TOOL,
    _DECODE_BLOB_TOOL.name: _DECODE_BLOB_TOOL,
    _STRINGS_SEARCH_TOOL.name: _STRINGS_SEARCH_TOOL,
}


def _anthropic_tool_specs() -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "description": t.description,
            "input_schema": t.input_schema,
        }
        for t in _REGISTRY.values()
    ]


def _canonical_args(args: dict[str, Any]) -> str:
    """Stable cache key for an args dict. ``default=str`` keeps it total."""
    try:
        return json.dumps(args, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return repr(sorted(args.items())) if isinstance(args, dict) else repr(args)


async def dispatch_tool(name: str, args: dict[str, Any], ctx: ToolContext) -> str:
    """Run a tool by name, with caching + injection-wrapping + fail-open.

    The returned string is ALWAYS wrapped in ``<untrusted>`` — tool output is
    sample-derived and therefore attacker-influenced. Never raises: an unknown
    tool or a handler exception becomes a readable error string the model can
    route around.
    """
    tool = _REGISTRY.get(name)
    if tool is None:
        return wrap_untrusted(f"error: unknown tool {name!r}.")

    if not isinstance(args, dict):
        return wrap_untrusted(f"error: tool {name!r} expects an object of arguments.")

    key = (name, _canonical_args(args))
    cached = ctx._cache.get(key)
    if cached is not None:
        return cached

    try:
        raw = await tool.handler(args, ctx)
    except Exception as e:  # noqa: BLE001 — fail-open is the whole contract
        logger.warning(
            "investigate: tool %s raised: %s", name, e.__class__.__name__
        )
        raw = f"error: tool {name!r} failed ({e.__class__.__name__})."

    if not isinstance(raw, str):
        raw = str(raw)
    wrapped = wrap_untrusted(raw[:_MAX_TOOL_OUTPUT_CHARS])
    ctx._cache[key] = wrapped
    return wrapped


# --------------------------------------------------------------------------- #
# System prompt + loop
# --------------------------------------------------------------------------- #

INVESTIGATE_SYSTEM_PROMPT = (
    "You are Verdict's static-analysis investigator. You have already seen a "
    "first-pass triage of a sample. You now have READ-ONLY tools to pull on any "
    "thread you find unresolved — confirm or rule out a specific indicator, "
    "check the threat-intel feed. Investigate ONLY what would change or "
    "strengthen the verdict; do not call tools gratuitously. When you have "
    "enough, STOP calling tools and reply with a concise findings narrative "
    "(<=120 words): what you checked, what it showed, and how it affects the "
    "verdict. Ground every claim in a tool result or the provided summary — "
    "never invent indicators or attribution.\n\n"
    f"{UNTRUSTED_TAG_CONTRACT}"
)


@dataclass
class InvestigationOutcome:
    """Result of one bounded investigation. ``findings`` is None when the model
    produced nothing usable (or the loop was skipped)."""

    findings: str | None
    tool_calls: int
    cost_cents: int
    latency_ms: int


def _resp_cost_cents(model: str, resp: Any) -> int:
    try:
        usage = getattr(resp, "usage", None)
        if usage is None:
            return 0
        in_toks = int(getattr(usage, "input_tokens", 0) or 0)
        out_toks = int(getattr(usage, "output_tokens", 0) or 0)
        return telemetry.cost_cents(model, in_toks, out_toks)
    except Exception:  # noqa: BLE001
        return 0


def _text_of(resp: Any) -> str:
    return "".join(
        getattr(b, "text", "")
        for b in (getattr(resp, "content", None) or [])
        if getattr(b, "type", None) == "text"
    ).strip()


def _tool_use_blocks(resp: Any) -> list[Any]:
    return [
        b
        for b in (getattr(resp, "content", None) or [])
        if getattr(b, "type", None) == "tool_use"
    ]


async def run_investigation(
    client: Any,
    ctx: ToolContext,
    *,
    user_prompt: str,
    model: str,
) -> InvestigationOutcome:
    """Drive a bounded read-only tool loop, returning a findings narrative.

    Never raises. The loop runs at most ``MAX_TOOL_ITERATIONS`` tool rounds and
    ``MAX_TOOL_CALLS`` total tool invocations; the final round is forced
    tool-less so the model must conclude rather than loop forever.
    """
    messages: list[dict[str, Any]] = [{"role": "user", "content": user_prompt}]
    tool_specs = _anthropic_tool_specs()
    total_cost = 0
    total_calls = 0
    t0 = time.monotonic()

    for round_idx in range(MAX_TOOL_ITERATIONS + 1):
        # Last iteration (or once the call budget is spent): drop tools so the
        # model is forced to emit a final text conclusion.
        offer_tools = round_idx < MAX_TOOL_ITERATIONS and total_calls < MAX_TOOL_CALLS
        create_kwargs: dict[str, Any] = {
            "model": model,
            "max_tokens": _INVESTIGATE_MAX_TOKENS,
            "system": INVESTIGATE_SYSTEM_PROMPT,
            "messages": messages,
            "timeout": _INVESTIGATE_TIMEOUT_SECS,
        }
        if offer_tools:
            create_kwargs["tools"] = tool_specs

        try:
            resp = await telemetry.track(
                model=model,
                purpose="analyze_investigate",
                fn=lambda kw=create_kwargs: client.messages.create(**kw),
            )
        except Exception as e:  # noqa: BLE001
            logger.warning(
                "investigate: round %d failed: %s", round_idx, e.__class__.__name__
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            return InvestigationOutcome(None, total_calls, total_cost, latency_ms)

        total_cost += _resp_cost_cents(model, resp)
        tool_uses = _tool_use_blocks(resp)

        if not offer_tools or not tool_uses:
            # Model concluded (or we forced it to). Harvest its text.
            findings = _text_of(resp) or None
            latency_ms = int((time.monotonic() - t0) * 1000)
            return InvestigationOutcome(findings, total_calls, total_cost, latency_ms)

        # Append the assistant turn verbatim so the tool_result blocks below
        # bind to the right tool_use_id.
        messages.append({"role": "assistant", "content": resp.content})

        tool_results: list[dict[str, Any]] = []
        for block in tool_uses:
            tool_use_id = getattr(block, "id", "")
            tool_name = getattr(block, "name", "")
            tool_input = getattr(block, "input", {}) or {}
            if total_calls >= MAX_TOOL_CALLS:
                content = wrap_untrusted(
                    "error: tool-call budget exhausted for this investigation."
                )
            else:
                total_calls += 1
                content = await dispatch_tool(tool_name, tool_input, ctx)
            tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tool_use_id,
                    "content": content,
                }
            )
        messages.append({"role": "user", "content": tool_results})

    # Unreachable: the range includes a final tool-less round that always
    # returns. Kept as a total-function backstop.
    latency_ms = int((time.monotonic() - t0) * 1000)
    return InvestigationOutcome(None, total_calls, total_cost, latency_ms)


def build_investigation_prompt(triage_summary: str, label: str) -> str:
    """User prompt that hands the investigator the triage result to dig into.

    ``label`` is a constrained enum from ``_parse_triage`` (not user text), so it
    is safe to interpolate raw. ``triage_summary`` is model-generated prose about
    attacker-controlled input, so it is wrapped defensively.
    """
    return (
        "A first-pass triage produced this verdict. Investigate any unresolved "
        "thread that would confirm, strengthen, or overturn it, then conclude.\n"
        f"triage_label={label}\n"
        f"triage_summary={wrap_untrusted(triage_summary)}"
    )
