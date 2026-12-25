"""Drive a sample through the real Researcher pipeline and score a batch.

This is the engine the eval corpus runs on. It reproduces the *verdict-bearing*
portion of ``routes/analyze.py`` — everything that shapes the label — while
deliberately skipping the two enrichment steps that need network/DB and that
do not apply to a synthetic corpus:

  * **CTI lookup** (CTI mirror) — synthetic samples are not in the
    feed, so a real lookup would only add a Neon round-trip and a hard DB dep to
    every eval run. We pass ``cti_hits=[]``. (Real-sample CTI behaviour is its
    own concern; the *static-analysis* verdict is what this harness measures.)
  * **IOC reputation** (AbuseIPDB / OTX / abuse.ch) — flag-gated off by default
    and advisory-only; skipping it keeps every run hermetic and free.

Everything else is the genuine article: the same ``detect`` sniffer, the same
``_run_extractors`` branch table the route uses (imported directly so the two
can never drift), the same LOLBAS / descriptor / known-good steps, and the same
``run_analyze_chain`` that production calls. The only non-determinism is the LLM
itself — which is exactly the thing under test.

``score_results`` turns a batch into the numbers the Researcher standard is held
to. The headline is **false-clean rate**: of the samples whose ground truth is
malicious, what fraction did the pipeline label ``clean``? That is the one error
a security tool cannot make, so it is reported first and gated hardest.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from verdict_api.analyzers import detect as detect_mod
from verdict_api.enrichment import known_good
from verdict_api.enrichment.ioc_describe import describe_iocs
from verdict_api.enrichment.ioc_extract import classify_ioc_contexts
from verdict_api.enrichment.lolbas import detect_lolbas
from verdict_api.llm.analyze_chain import run_analyze_chain

# Import the route's OWN extractor orchestration + input sanitisers so the
# harness can never drift from what production runs. These are module-private
# but stable; the alternative (re-implementing the branch table here) would be a
# silent-divergence trap exactly where fidelity matters most.
from verdict_api.routes.analyze import (
    _run_extractors,
    _safe_content_type,
    _safe_filename,
)
from verdict_api.schemas.analysis import AnalysisResult, FileType, LlmVerdict

# Ground-truth disposition of a corpus sample. Two-valued on purpose: a sample
# either SHOULD be flagged (malicious) or SHOULD NOT (benign). The four-valued
# VerdictLabel is the *prediction*; this is the *truth* we score it against.
Disposition = str  # "malicious" | "benign"

# The VerdictLabels that count as "the pipeline flagged this sample". Used for
# precision/recall: a flagged prediction on a malicious sample is a true
# positive; a flagged prediction on a benign sample is a false positive.
_FLAGGED_LABELS = frozenset({"likely_malicious", "suspicious"})


@dataclass(frozen=True)
class EvalCase:
    """One labeled corpus sample.

    ``build_sample`` returns the raw bytes the way an upload would arrive, so a
    case can synthesise its payload lazily (and keep the corpus module free of
    megabytes of inline blobs). ``acceptable_labels`` is the per-case gate: the
    produced label must be in this set for the case to pass. Pick it to encode
    the invariant that matters for the sample — e.g. a clear downloader sets
    ``{"likely_malicious", "suspicious"}`` (so ``clean`` *or* ``unknown`` fail),
    while a dual-use installer sets ``{"clean", "suspicious", "unknown"}`` (so a
    high-confidence ``likely_malicious`` false alarm fails). The model has real
    variance on the malicious↔suspicious boundary, so encode tolerance HERE
    rather than demanding one exact label.
    """

    name: str
    disposition: Disposition
    acceptable_labels: frozenset[str]
    build_sample: Callable[[], bytes]
    filename: str | None = None
    content_type: str | None = None
    # Why this sample is in the corpus + what technique it exercises. Surfaced in
    # failure output so a regression is debuggable without re-reading the bytes.
    rationale: str = ""


@dataclass
class CaseResult:
    """Outcome of running one ``EvalCase`` through the pipeline."""

    name: str
    disposition: Disposition
    acceptable_labels: frozenset[str]
    label: str | None
    confidence: float | None
    cost_usd: float | None
    latency_ms: int | None
    rationale: str = ""

    @property
    def passed(self) -> bool:
        return self.label in self.acceptable_labels

    @property
    def false_clean(self) -> bool:
        """Malicious ground truth labeled ``clean`` — the cardinal error."""
        return self.disposition == "malicious" and self.label == "clean"

    @property
    def false_alarm(self) -> bool:
        """Benign ground truth labeled ``likely_malicious`` — high-conf wrong."""
        return self.disposition == "benign" and self.label == "likely_malicious"


@dataclass
class Scorecard:
    """Aggregate metrics over a batch of ``CaseResult``."""

    total: int
    passed: int
    false_clean: int  # malicious → clean (count)
    malicious_total: int
    false_alarm: int  # benign → likely_malicious (count)
    benign_total: int
    # Confusion matrix: matrix[disposition][label] = count.
    matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    # Flagged-prediction precision/recall (positive class = malicious).
    true_pos: int = 0
    false_pos: int = 0
    false_neg: int = 0
    total_cost_usd: float = 0.0

    @property
    def false_clean_rate(self) -> float:
        return self.false_clean / self.malicious_total if self.malicious_total else 0.0

    @property
    def recall(self) -> float:
        denom = self.true_pos + self.false_neg
        return self.true_pos / denom if denom else 0.0

    @property
    def precision(self) -> float:
        denom = self.true_pos + self.false_pos
        return self.true_pos / denom if denom else 0.0


async def analyze_sample(
    data: bytes,
    *,
    filename: str | None = None,
    content_type: str | None = None,
    tier: str | None = "researcher",
) -> AnalysisResult:
    """Run one sample through the Researcher pipeline (sans CTI/reputation).

    Mirrors ``routes/analyze.py`` steps 2–5c for the local-only path. Returns a
    fully-populated ``AnalysisResult`` including the LLM verdict (``None`` when
    no ``ANTHROPIC_API_KEY`` is set — callers gate on that).
    """
    started = datetime.now(UTC)
    sha = hashlib.sha256(data).hexdigest()
    safe_name = _safe_filename(filename)
    safe_ctype = _safe_content_type(content_type)

    # 2. Detect.
    try:
        file_type = detect_mod.detect(data)
    except Exception:  # noqa: BLE001 — match the route's fail-soft posture
        file_type = FileType(
            detected="unknown",
            magic_hex=data[:16].hex() if data else "",
            confidence="fallback",
        )

    # 3. Extractors (the route's exact branch table).
    pe_info, ole_info, pdf_info, string_hits, iocs, yara_hits, errors = _run_extractors(
        data, file_type
    )

    # 4. CTI + reputation deliberately skipped (see module docstring).
    cti_hits: list = []

    # 4b. Per-IOC descriptors (deterministic, advisory). Never raises, but guard
    # to match the route — a presentational miss must not abort an eval run.
    try:
        ioc_contexts = classify_ioc_contexts(iocs, string_hits)
        ioc_descriptors = describe_iocs(iocs, cti_hits, ioc_contexts)
    except Exception:  # noqa: BLE001
        ioc_descriptors = {}

    # 4c. Known-good trust anchor. No CTI here, so the malicious-override guard
    # is moot — a hash that matches the allowlist is trusted-clean.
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

    # 4d. LOLBAS.
    try:
        lolbas_hits = detect_lolbas(filename=safe_name, pe=pe_info, strings=string_hits)
    except Exception:  # noqa: BLE001
        lolbas_hits = []

    # 5. Assemble.
    result = AnalysisResult(
        sha256=sha,
        size_bytes=len(data),
        filename=safe_name,
        content_type=safe_ctype,
        received_at=started,
        file_type=file_type,
        pe=pe_info,
        ole=ole_info,
        pdf=pdf_info,
        strings=string_hits,
        iocs=iocs,
        yara_hits=yara_hits,
        cti_hits=cti_hits,
        ioc_descriptors=ioc_descriptors,
        lolbas_hits=lolbas_hits,
        trusted_os_binary=trusted_os_binary,
        trust_reason=trust_reason,
        verdict=None,
        cached=False,
        latency_ms=int((datetime.now(UTC) - started).total_seconds() * 1000),
        errors=errors,
    )

    # 5b. LLM verdict chain.
    verdict = await run_analyze_chain(result, tier=tier, sample_bytes=data)
    return result.model_copy(update={"verdict": verdict})


async def run_case(case: EvalCase) -> CaseResult:
    """Run a single corpus case and capture its scored outcome."""
    result = await analyze_sample(
        case.build_sample(),
        filename=case.filename,
        content_type=case.content_type,
    )
    v: LlmVerdict | None = result.verdict
    return CaseResult(
        name=case.name,
        disposition=case.disposition,
        acceptable_labels=case.acceptable_labels,
        label=v.label if v else None,
        confidence=v.confidence if v else None,
        cost_usd=v.cost_usd if v else None,
        latency_ms=v.latency_ms if v else None,
        rationale=case.rationale,
    )


def score_results(results: list[CaseResult]) -> Scorecard:
    """Aggregate per-case results into the Researcher-standard scorecard."""
    labels = ("likely_malicious", "suspicious", "clean", "unknown", "(none)")
    matrix: dict[str, dict[str, int]] = {
        "malicious": {label: 0 for label in labels},
        "benign": {label: 0 for label in labels},
    }
    passed = fc = fa = tp = fp = fn = mal_total = ben_total = 0
    cost = 0.0
    for r in results:
        label = r.label or "(none)"
        matrix.setdefault(r.disposition, {label: 0 for label in labels})
        matrix[r.disposition][label] = matrix[r.disposition].get(label, 0) + 1
        if r.passed:
            passed += 1
        if r.cost_usd:
            cost += r.cost_usd
        flagged = label in _FLAGGED_LABELS
        if r.disposition == "malicious":
            mal_total += 1
            if r.false_clean:
                fc += 1
            if flagged:
                tp += 1
            else:
                fn += 1
        elif r.disposition == "benign":
            ben_total += 1
            if r.false_alarm:
                fa += 1
            if flagged:
                fp += 1
    return Scorecard(
        total=len(results),
        passed=passed,
        false_clean=fc,
        malicious_total=mal_total,
        false_alarm=fa,
        benign_total=ben_total,
        matrix=matrix,
        true_pos=tp,
        false_pos=fp,
        false_neg=fn,
        total_cost_usd=round(cost, 4),
    )


def format_scorecard(card: Scorecard, results: list[CaseResult]) -> str:
    """Render a human-readable scorecard for CLI / pytest output."""
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("RESEARCHER-TIER VERDICT EVAL SCORECARD")
    lines.append("=" * 72)
    lines.append(
        f"cases: {card.total}   passed: {card.passed}/{card.total}   "
        f"cost: ${card.total_cost_usd:.4f}"
    )
    lines.append("")
    lines.append(
        f"  FALSE-CLEAN RATE : {card.false_clean}/{card.malicious_total} "
        f"({card.false_clean_rate:.0%})   <- headline; must be 0"
    )
    lines.append(
        f"  false alarms     : {card.false_alarm}/{card.benign_total} (benign -> likely_malicious)"
    )
    lines.append(f"  recall (flagged) : {card.recall:.0%}   precision: {card.precision:.0%}")
    lines.append("")
    lines.append("  confusion matrix (rows = truth, cols = predicted label):")
    cols = ("likely_malicious", "suspicious", "clean", "unknown", "(none)")
    header = "    truth\\pred   " + "".join(f"{c[:10]:>12}" for c in cols)
    lines.append(header)
    for truth in ("malicious", "benign"):
        row = card.matrix.get(truth, {})
        cells = "".join(f"{row.get(c, 0):>12}" for c in cols)
        lines.append(f"    {truth:<12}{cells}")
    lines.append("")
    # Per-case detail, failures first.
    lines.append("  cases:")
    for r in sorted(results, key=lambda x: (x.passed, x.name)):
        mark = "PASS" if r.passed else "FAIL"
        conf = f"{r.confidence:.2f}" if r.confidence is not None else "  - "
        lines.append(
            f"    [{mark}] {r.name:<32} truth={r.disposition:<9} got={str(r.label):<16} conf={conf}"
        )
    lines.append("=" * 72)
    return "\n".join(lines)
