"""Deterministic, OFFLINE shadow-eval harness (P2 #11).

Purpose: evaluate a prompt / scoring / hard-rule change *before shipping it* by
replaying the golden set through a candidate verdict source and diffing the
result against a baseline. "Shadow" because it runs the candidate alongside the
current behaviour without touching production, and reports the **regression
delta** — which anchors newly pass, which newly fail — so a reviewer sees the
blast radius of a change at a glance.

Why a separate module from ``harness.py``: ``harness.py`` owns the *live*
pipeline replay (it imports ``run_analyze_chain`` and will call a real model).
This module is the offline scorer. It never imports the chain and never calls a
model — it takes verdicts as *data* (a label per sha256, or a callable that
returns one) and does pure arithmetic. That keeps ``pytest tests/eval -q`` fast
and hermetic by default, and lets a live-LLM driver (gated behind
``RUN_EVAL_TESTS``) feed real verdicts in only when explicitly asked.

# The two inputs

1. **The golden set** — ``golden_set.GOLDEN_SET`` (or any ``Iterable[GoldenCase]``).
2. **A verdict source** — one of:
   * a ``dict[sha256 -> label]`` of stored/observed verdicts (the offline,
     default path: pre-recorded ``AnalysisResult.verdict.label`` facts), or
   * a ``Callable[[GoldenCase], str | None]`` that returns a label per case
     (a live driver wraps the real pipeline here, gated by the caller).

Both are normalised to a ``LabelLookup`` callable internally, so the scorer has
one code path.

# Output

* :class:`ShadowCaseResult` per case — pass/fail against ``acceptable_labels``,
  plus the false-clean / false-alarm flags.
* :class:`ShadowReport` — counts + the lists that matter for a gate.
* :func:`regression_delta` — given a *baseline* report and a *candidate* report
  over the same cases, the set of anchors that newly broke (``regressed``) and
  newly recovered (``fixed``). ``regressed`` being non-empty is the ship-blocker.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from .golden_set import GOLDEN_SET, GoldenCase

# A label source: given a case, return the produced label (or None if the
# source has no verdict for that sha256).
LabelLookup = Callable[[GoldenCase], "str | None"]

_FLAGGED_LABELS = frozenset({"likely_malicious", "suspicious"})


@dataclass(frozen=True)
class ShadowCaseResult:
    """Outcome of scoring one golden anchor against a verdict source."""

    name: str
    sha256: str
    disposition: str
    expected_label: str
    acceptable_labels: frozenset[str]
    produced_label: str | None
    why: str = ""

    @property
    def passed(self) -> bool:
        return self.produced_label in self.acceptable_labels

    @property
    def missing(self) -> bool:
        """The source had no verdict for this sha256 at all."""
        return self.produced_label is None

    @property
    def false_clean(self) -> bool:
        """Malicious anchor labeled ``clean`` — the cardinal error."""
        return self.disposition == "malicious" and self.produced_label == "clean"

    @property
    def false_alarm(self) -> bool:
        """Benign anchor labeled ``likely_malicious`` — high-confidence wrong."""
        return self.disposition == "benign" and self.produced_label == "likely_malicious"


@dataclass
class ShadowReport:
    """Aggregate over a batch of :class:`ShadowCaseResult`."""

    results: list[ShadowCaseResult] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def scored(self) -> int:
        """Cases the source actually produced a verdict for (non-missing)."""
        return sum(1 for r in self.results if not r.missing)

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed_names(self) -> list[str]:
        return [r.name for r in self.results if not r.passed]

    @property
    def false_cleans(self) -> list[str]:
        return [r.name for r in self.results if r.false_clean]

    @property
    def false_alarms(self) -> list[str]:
        return [r.name for r in self.results if r.false_alarm]

    @property
    def missing_names(self) -> list[str]:
        return [r.name for r in self.results if r.missing]

    @property
    def pass_rate(self) -> float:
        return self.passed / self.total if self.total else 0.0

    def by_name(self) -> dict[str, ShadowCaseResult]:
        return {r.name: r for r in self.results}


def _as_lookup(source: LabelLookup | Mapping[str, str | None]) -> LabelLookup:
    """Normalise a dict-of-verdicts OR a callable into a single lookup callable.

    A ``Mapping`` is treated as ``sha256 -> label`` (the offline, stored-facts
    path). A callable is used as-is (a live driver). This is the only place the
    two input shapes diverge; everything downstream sees one ``LabelLookup``.
    """
    if isinstance(source, Mapping):
        verdicts = dict(source)  # snapshot — don't hold a live reference

        def _lookup(case: GoldenCase) -> str | None:
            return verdicts.get(case.sha256)

        return _lookup
    return source


def run_shadow_eval(
    source: LabelLookup | Mapping[str, str | None],
    cases: Iterable[GoldenCase] = GOLDEN_SET,
    *,
    skip_placeholders: bool = True,
) -> ShadowReport:
    """Score ``cases`` against a verdict ``source``. Pure, deterministic, offline.

    ``source`` is either a ``{sha256: label}`` mapping (stored facts) or a
    ``Callable[[GoldenCase], str | None]`` (a driver). When ``skip_placeholders``
    is True (the default), anchors whose hash is a TODO placeholder are excluded
    — they have no real bytes so no real verdict could exist for them, and
    scoring them would manufacture spurious misses. Set it False to include them
    (e.g. a driver that synthesises a verdict for a placeholder in a unit test).
    """
    lookup = _as_lookup(source)
    results: list[ShadowCaseResult] = []
    for case in cases:
        if skip_placeholders and case.is_placeholder:
            continue
        produced = lookup(case)
        results.append(
            ShadowCaseResult(
                name=case.name,
                sha256=case.sha256,
                disposition=case.disposition,
                expected_label=case.expected_label,
                acceptable_labels=case.acceptable_labels,
                produced_label=produced,
                why=case.why,
            )
        )
    return ShadowReport(results=results)


@dataclass(frozen=True)
class RegressionDelta:
    """The diff between a baseline run and a candidate run over the same cases.

    ``regressed`` = anchors that passed under baseline but FAIL under candidate
    (the ship-blocker). ``fixed`` = anchors that failed under baseline but pass
    under candidate (the win you're shipping). ``new_false_cleans`` is broken
    out separately because a freshly-introduced false-clean is the single worst
    regression a verdict change can cause.
    """

    regressed: tuple[str, ...]
    fixed: tuple[str, ...]
    new_false_cleans: tuple[str, ...]
    new_false_alarms: tuple[str, ...]
    baseline_pass_rate: float
    candidate_pass_rate: float

    @property
    def pass_rate_delta(self) -> float:
        return self.candidate_pass_rate - self.baseline_pass_rate

    @property
    def is_safe(self) -> bool:
        """True iff the candidate introduces no regressions at all.

        Conservative on purpose: any newly-failing anchor (and a fortiori any
        new false-clean / false-alarm) makes a candidate unsafe to ship, even
        if the aggregate pass rate went up — a single new false-clean is not
        offset by recovering three boundary wobbles.
        """
        return not (self.regressed or self.new_false_cleans or self.new_false_alarms)


def regression_delta(baseline: ShadowReport, candidate: ShadowReport) -> RegressionDelta:
    """Compute the baseline→candidate regression delta over shared anchors.

    Only anchors present in BOTH reports are compared (a fair diff needs the
    same case in both). ``regressed`` / ``fixed`` are derived from each anchor's
    pass/fail flip; ``new_false_cleans`` / ``new_false_alarms`` from a flag that
    was absent in baseline and present in candidate.
    """
    base_by = baseline.by_name()
    cand_by = candidate.by_name()
    shared = base_by.keys() & cand_by.keys()

    regressed: list[str] = []
    fixed: list[str] = []
    new_fc: list[str] = []
    new_fa: list[str] = []
    for name in sorted(shared):
        b = base_by[name]
        c = cand_by[name]
        if b.passed and not c.passed:
            regressed.append(name)
        elif not b.passed and c.passed:
            fixed.append(name)
        if c.false_clean and not b.false_clean:
            new_fc.append(name)
        if c.false_alarm and not b.false_alarm:
            new_fa.append(name)

    return RegressionDelta(
        regressed=tuple(regressed),
        fixed=tuple(fixed),
        new_false_cleans=tuple(new_fc),
        new_false_alarms=tuple(new_fa),
        baseline_pass_rate=baseline.pass_rate,
        candidate_pass_rate=candidate.pass_rate,
    )


def format_shadow_report(report: ShadowReport) -> str:
    """Render a human-readable shadow-eval report for CLI / pytest output."""
    lines: list[str] = []
    lines.append("=" * 72)
    lines.append("GOLDEN-SET SHADOW EVAL (offline)")
    lines.append("=" * 72)
    lines.append(
        f"cases: {report.total}   scored: {report.scored}   "
        f"passed: {report.passed}/{report.total} ({report.pass_rate:.0%})"
    )
    if report.false_cleans:
        lines.append(f"  FALSE-CLEAN  : {report.false_cleans}   <- cardinal error, must be empty")
    if report.false_alarms:
        lines.append(f"  false alarms : {report.false_alarms}")
    if report.missing_names:
        lines.append(f"  no verdict   : {report.missing_names}")
    lines.append("")
    for r in sorted(report.results, key=lambda x: (x.passed, x.name)):
        mark = "PASS" if r.passed else "FAIL"
        got = r.produced_label if r.produced_label is not None else "(none)"
        lines.append(
            f"  [{mark}] {r.name:<34} truth={r.disposition:<9} "
            f"got={got:<16} expected={r.expected_label}"
        )
    lines.append("=" * 72)
    return "\n".join(lines)
