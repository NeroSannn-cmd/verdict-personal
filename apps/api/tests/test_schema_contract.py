"""F27 — pydantic↔frontend schema contract pin.

This test exists because of the 2026-05-21 silent breakage class:
when #19 landed the LLM chain, the API's ``AnalysisResult.verdict``
field gained the shape ``LlmVerdict | None`` (an object). The
frontend's ``apps/web/app/report/[id]/report-view.tsx`` was hand-
maintained at ``verdict: string``. React error #31 ("Objects are not
valid as a React child") crashed every report viewer for every user
in the window between #19 landing and the user catching it.

The drift was invisible until a real upload hit a real production
render. There is no automated check today that the TS interface
matches the pydantic source of truth — the comment block at the
top of ``report-view.tsx`` calls itself "the AUTHORITATIVE frontend
mirror" but a comment is not a CI gate.

What this test does
===================

Pins the JSON Schema shape of:

  - ``AnalysisResult`` (top-level envelope)
  - ``LlmVerdict``     (the field that broke)
  - ``IocBundle``      (the OTHER field that broke — declared as
                       ``Ioc[]`` flat array on the frontend, was
                       actually a bucket dict keyed by ioc-type)

The pins are intentionally narrow — only the fields the frontend
reads. Adding internal-only fields to the pydantic models does NOT
break this test; the goal is to catch CHANGES TO FIELDS THE FRONTEND
ALREADY CONSUMES, not to lock the entire schema down.

Failure mode by design
======================

When a legitimate API contract change is needed (rename a field,
change a type, drop a field that the frontend reads), the dev:

1. Updates the pydantic model in ``schemas/analysis.py``.
2. Runs this test — it fails LOUDLY with a diff showing the changed
   field plus a one-line pointer to ``report-view.tsx``.
3. Updates the TS interface + any consuming JSX in the same PR.
4. Re-runs this test (now passes because the contract block below
   was also updated).
5. Same PR also updates the contract block here so future PRs are
   pinned to the new shape.

That sequence is exactly what was missing on 2026-05-21. Without
this test, step 3 was silent guesswork and step 4 had no feedback.

Product-not-project frame
=========================

Every paying user views their report through ``report-view.tsx``.
A field-rename in pydantic with no corresponding TS update affects
EVERY user simultaneously — multi-user concurrency makes the blast
radius identical to a deploy, not to a per-user failure. This test
is the cheapest possible insurance against that class.
"""

from __future__ import annotations

import pytest

from verdict_api.schemas.analysis import (
    AnalysisResult,
    CveFinding,
    IocBundle,
    LlmVerdict,
)

# --------------------------------------------------------------------------- #
# Helper: extract a normalised view of a pydantic model's fields.            #
# --------------------------------------------------------------------------- #


def _field_signature(model_cls: type) -> dict[str, str]:
    """Return ``{field_name: pretty_type_str}`` for a pydantic v2 model.

    Why not ``.model_json_schema()`` directly: that emits a ton of structural
    noise (``$defs``, ``title``, ``examples``, ``description``) that's
    irrelevant to the frontend contract. We only need "what fields exist
    and what's their runtime type" — that's the shape the frontend asserts.
    """
    out: dict[str, str] = {}
    for name, info in model_cls.model_fields.items():
        annotation = info.annotation
        # ``str(annotation)`` is unstable across Python micro-versions for
        # parameterised generics (``str | None`` vs ``Optional[str]`` vs
        # ``typing.Union[str, NoneType]``). Normalise to a tidy human form.
        out[name] = _pretty_type(annotation)
    return out


def _pretty_type(annotation: object) -> str:  # noqa: ANN401 — needs Any-ish
    """Render a typing annotation in a stable, diff-friendly form.

    Handles the cases this test actually sees:
      - ``str``, ``int``, ``float``, ``bool``, ``datetime``
      - ``str | None`` (PEP 604)
      - ``list[X]``, ``dict[K, V]``
      - ``Literal["a", "b"]``
      - nested pydantic models (rendered as the model class name)
    """
    import types
    import typing

    # Bare classes — datetime, str, int, the pydantic submodels, etc.
    if isinstance(annotation, type):
        return annotation.__name__

    origin = typing.get_origin(annotation)
    args = typing.get_args(annotation)

    # ``X | Y`` lands as ``types.UnionType``; ``Optional[X]`` / ``Union[…]``
    # lands as ``typing.Union``. Normalise both.
    if origin is types.UnionType or origin is typing.Union:
        parts = [_pretty_type(a) for a in args]
        # Stable order: NoneType last so ``str | None`` is canonical.
        non_none = sorted(p for p in parts if p != "NoneType")
        if "NoneType" in parts:
            return " | ".join([*non_none, "None"])
        return " | ".join(non_none)

    if origin is list:
        return f"list[{_pretty_type(args[0])}]"
    if origin is dict:
        return f"dict[{_pretty_type(args[0])}, {_pretty_type(args[1])}]"

    if origin is typing.Literal:
        # Render as ``Literal['a', 'b']`` with values sorted so a reorder
        # in the source doesn't trip the test.
        return "Literal[" + ", ".join(repr(v) for v in sorted(args, key=str)) + "]"

    # Fallback: best-effort string. Should never hit on the contract
    # fields below.
    return str(annotation)


# --------------------------------------------------------------------------- #
# The contract.                                                              #
#                                                                            #
# These dicts MUST stay in lockstep with                                     #
# ``apps/web/app/report/[id]/report-view.tsx`` (`AnalysisResult` +           #
# `LlmVerdict` interfaces) and                                               #
# ``apps/web/app/report/[id]/iocs-table.tsx`` (`Ioc` shape).                 #
#                                                                            #
# If a test below fails, the failure message will tell you the field that   #
# drifted. Steps to fix are in the module docstring above.                  #
# --------------------------------------------------------------------------- #


EXPECTED_LLM_VERDICT_FIELDS: dict[str, str] = {
    # Discriminated label — the frontend uses this to colour the verdict
    # pill. If the literal values change, the colour switch in
    # `verdictColor()` in report-view.tsx also needs updating.
    "label": "Literal['clean', 'likely_malicious', 'suspicious', 'unknown']",
    # Confidence 0..1 float. Rendered as a percentage by `getConfidence()`.
    "confidence": "float",
    # One-paragraph TL;DR. Falls through to report_markdown if missing.
    "summary": "str",
    # Long-form Sonnet output. Rendered with `react-markdown` + sanitiser.
    "report_markdown": "str | None",
    "model_commentary": "str | None",
    "evidence_found": "bool | None",
    # Sonnet model id — surfaced in the cost/latency footer.
    "model": "str | None",
    "latency_ms": "int | None",
    "cost_usd": "float | None",
    # Signals the model says drove the verdict (P2, 2026-06-26). Audit /
    # presentational; rendered as a "why this verdict" chip list in
    # `report-view.tsx`. Never gates anything.
    "decisive_signals": "list[str]",
}


EXPECTED_IOC_BUNDLE_FIELDS: dict[str, str] = {
    # Each bucket is rendered as its own group in `flattenIocs()`. Adding
    # a new bucket here without updating that function silently drops
    # those IOCs from the table for every user.
    "ipv4": "list[str]",
    "ipv6": "list[str]",
    "domains": "list[str]",
    "urls": "list[str]",
    "hashes": "list[str]",
    "emails": "list[str]",
}


EXPECTED_CVE_FINDING_FIELDS: dict[str, str] = {
    # Canonical CVE id, e.g. CVE-2026-43284.
    "cve_id": "str",
    # Load-bearing flag. The frontend renders found=true as a grounded record
    # and found=false as "unverified" — NOT "fabricated" (OSV ingestion lags).
    "found": "bool",
    # Which DB confirmed the id. The report view renders "verified · OSV/NVD"
    # off this and picks the deep-link target (osv.dev vs nvd.nist.gov).
    "source": "Literal['nvd', 'osv'] | None",
    # OSV/NVD summary / details (capped). Rendered inline under the id.
    "summary": "str | None",
    # CVSS vector string when the source publishes one.
    "severity": "str | None",
    "published": "datetime | None",
    # GHSA / other ids OSV lists as aliases.
    "aliases": "list[str]",
    # Advisory URLs (https-only, capped).
    "references": "list[str]",
    # The OSV record id (may differ from cve_id when resolved via alias).
    "osv_id": "str | None",
}


EXPECTED_ANALYSIS_RESULT_FIELDS: dict[str, str] = {
    # Identity block — the frontend keys session-storage off `sha256` and
    # surfaces filename + size in the header. Changing any of these names
    # breaks `useEffect(() => sessionStorage.getItem(…))`.
    "sha256": "str",
    # Names this one analysis; the report and detection routes are keyed on it.
    "analysis_id": "str | None",
    "size_bytes": "int",
    "file_md5": "str | None",
    "file_sha1": "str | None",
    "filename": "str | None",
    "content_type": "str | None",
    "received_at": "datetime",
    # Detection + per-type blocks. The frontend doesn't render these
    # explicitly today (M2 envelope viewer is text-only), but the names
    # are pinned because a future viewer pass will read them.
    "file_type": "FileType",
    "pe": "PeInfo | None",
    "ole": "OleInfo | None",
    "pdf": "PdfInfo | None",
    # Cross-cutting extraction.
    "strings": "list[StringHit]",
    "iocs": "IocBundle",
    "credential_only": "list[str] | None",
    "yara_hits": "list[YaraHit]",
    "coverage": "Coverage",
    "cti_hits": "list[CtiHit]",
    "threat_feed_checked": "bool",
    "behavior_markers": "list[str]",
    "matched_rules": "list[str] | None",
    # Per-IOC descriptors keyed by lowercased value. Mirrored in
    # `report-view.tsx::AnalysisResult.ioc_descriptors` + threaded through
    # `flattenIocs` into the `Ioc.description` column in `iocs-table.tsx`.
    "ioc_descriptors": "dict[str, str]",
    # Known-good OS-binary trust anchor. ``trusted_os_binary=True`` means the
    # sha256 matched the verified known-good allowlist (unforgeable exact-hash
    # match) and the chain short-circuited to a deterministic clean verdict;
    # ``trust_reason`` is the human-readable basis. Mirrored in
    # `report-view.tsx::AnalysisResult.{trusted_os_binary,trust_reason}`.
    "trusted_os_binary": "bool",
    "trust_reason": "str | None",
    # The field that broke on 2026-05-21. DO NOT change this type without
    # updating `report-view.tsx::AnalysisResult.verdict` + the
    # `getVerdictLabel()` / `getReportMarkdown()` / `getConfidence()`
    # helpers in the same PR.
    "verdict": "LlmVerdict | None",
    # CVEs cited in the verdict narrative, grounded against OSV. Mirrored in
    # `report-view.tsx::AnalysisResult.cve_findings` + rendered by the CVE
    # grounding section. `found=false` must render as "unverified", not "fake".
    "cve_findings": "list[CveFinding]",
    # External IOC reputation hits (AbuseIPDB / OTX / abuse.ch ThreatFox +
    # URLhaus), flag-gated + fail-open. Advisory only — never drives the
    # verdict alone. Mirrored in `report-view.tsx::AnalysisResult.ioc_reputation`
    # + rendered in `iocs-table.tsx` alongside the CTI/descriptor columns.
    "ioc_reputation": "list[IocReputation]",
    # IOC values reputation enrichment actually queried (gated + budget-capped).
    # Lets the report tell "queried, no records" apart from "never queried".
    # Mirrored in `report-view.tsx::AnalysisResult.reputation_checked` + consumed
    # by `flattenIocs` to drive the "no result" / "not checked" IOC tags.
    "reputation_checked": "list[str]",
    # Enrichment-derived indicators NOT extracted from the sample's own bytes
    # (P1, 2026-06-26) — reconciled from cti_hits + ioc_reputation so the report's
    # IOC section can't disagree with its prose. Mirrored in
    # `report-view.tsx::AnalysisResult.related_indicators` + rendered as the
    # "Related threat-intel indicators" section. Advisory only.
    "related_indicators": "list[RelatedIndicator]",
    # LOLBAS binary references mapped to MITRE ATT&CK, detected deterministically
    # over strings/imports/filename. Advisory only — corroborating signal, never
    # a verdict alone. Mirrored in `report-view.tsx::AnalysisResult.lolbas_hits`
    # + rendered in the detection/TTP section.
    "lolbas_hits": "list[LolbasHit]",
    # Operational.
    "latency_ms": "int",
    "errors": "list[str]",
}


# --------------------------------------------------------------------------- #
# Tests                                                                       #
# --------------------------------------------------------------------------- #


def _drift_message(model_name: str, ts_file: str) -> str:
    return (
        f"\n\n  Pydantic model `{model_name}` drifted from the contract.\n"
        f"  If this is an intentional API change, you MUST also update\n"
        f"    apps/web/app/report/[id]/{ts_file}\n"
        f"  in the same PR, then update EXPECTED_*_FIELDS in this file\n"
        f"  to the new contract. See module docstring for the full sequence."
    )


def test_llm_verdict_contract_pinned():
    """``LlmVerdict`` — the field whose drift caused 2026-05-21."""
    actual = _field_signature(LlmVerdict)
    assert actual == EXPECTED_LLM_VERDICT_FIELDS, _drift_message(
        "LlmVerdict", "report-view.tsx"
    ) + f"\n\n  Expected: {EXPECTED_LLM_VERDICT_FIELDS}\n  Actual:   {actual}"


def test_cve_finding_contract_pinned():
    """``CveFinding`` — OSV-grounded CVE record surfaced in the report.

    ``found=false`` is rendered as "unverified", not "fake"; a rename of
    ``found`` or its sibling fields must update the report view in lockstep.
    """
    actual = _field_signature(CveFinding)
    assert actual == EXPECTED_CVE_FINDING_FIELDS, _drift_message(
        "CveFinding", "report-view.tsx"
    ) + f"\n\n  Expected: {EXPECTED_CVE_FINDING_FIELDS}\n  Actual:   {actual}"


def test_ioc_bundle_contract_pinned():
    """``IocBundle`` — bucket dict, NOT a flat ``Ioc[]``.

    The frontend's `flattenIocs()` walks every key here. A new bucket
    added to pydantic without an entry in that walk silently drops
    those IOCs from every user's report.
    """
    actual = _field_signature(IocBundle)
    assert actual == EXPECTED_IOC_BUNDLE_FIELDS, _drift_message(
        "IocBundle", "report-view.tsx (flattenIocs) + iocs-table.tsx"
    ) + f"\n\n  Expected: {EXPECTED_IOC_BUNDLE_FIELDS}\n  Actual:   {actual}"


def test_analysis_result_contract_pinned():
    """``AnalysisResult`` — the top-level envelope.

    Pins the field NAMES and TYPES. Adding a new field to pydantic
    that the frontend doesn't know about will fail this test —
    intentional: every new field deserves an explicit "does the
    frontend need to render this?" decision before it ships.
    """
    actual = _field_signature(AnalysisResult)
    assert actual == EXPECTED_ANALYSIS_RESULT_FIELDS, _drift_message(
        "AnalysisResult", "report-view.tsx"
    ) + f"\n\n  Expected: {EXPECTED_ANALYSIS_RESULT_FIELDS}\n  Actual:   {actual}"


# --------------------------------------------------------------------------- #
# Self-test for the helper. Keeps this file's own pinning honest.            #
# --------------------------------------------------------------------------- #


def test_pretty_type_helper_handles_contract_shapes():
    """If `_pretty_type` ever drifts the contract tests above silently
    pass even when the model changed. Pin the rendering invariants.
    """
    import typing
    from datetime import datetime

    assert _pretty_type(str) == "str"
    assert _pretty_type(int) == "int"
    assert _pretty_type(datetime) == "datetime"
    assert _pretty_type(str | None) == "str | None"
    assert _pretty_type(int | None) == "int | None"
    assert _pretty_type(list[str]) == "list[str]"
    assert _pretty_type(list[int]) == "list[int]"
    assert _pretty_type(dict[str, int]) == "dict[str, int]"
    assert _pretty_type(typing.Literal["a", "b"]) == "Literal['a', 'b']"
    # Order-stable Literal: reversing the source order doesn't drift.
    assert _pretty_type(typing.Literal["b", "a"]) == "Literal['a', 'b']"


@pytest.mark.parametrize(
    "model_cls,expected_min_fields",
    [
        (LlmVerdict, {"label", "confidence", "summary", "report_markdown"}),
        (IocBundle, {"ipv4", "domains", "urls", "hashes"}),
        (
            AnalysisResult,
            {"sha256", "verdict", "iocs", "errors", "received_at"},
        ),
    ],
)
def test_models_define_required_frontend_fields(model_cls, expected_min_fields):
    """Belt-and-braces: even if the contract dict above is updated to
    REMOVE one of these field names, this test still fails — the named
    fields are load-bearing for the frontend and removing them must be
    a deliberate, multi-step change that touches both stacks AND this
    test in the same PR.
    """
    actual_fields = set(model_cls.model_fields.keys())
    missing = expected_min_fields - actual_fields
    assert not missing, (
        f"{model_cls.__name__} dropped frontend-required field(s) {missing}. "
        f"Update apps/web/app/report/[id]/report-view.tsx to handle the new "
        f"shape, then update this test."
    )
