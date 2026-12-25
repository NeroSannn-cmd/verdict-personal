"""Live-LLM verdict-accuracy eval over the labeled corpus.

This is the behavioural gate for the Researcher tier. The unit suite proves each
extractor + the chain plumbing with mocked models; this file proves the *output
that ships* — the verdict label — by running each ``corpus.CORPUS`` sample
through the REAL pipeline (``harness.analyze_sample`` → ``run_analyze_chain``)
and scoring the batch.

# How to run

Skipped by default (every case is a real LLM chain, ~$0.01–0.03 each). To run:

    set RUN_EVAL_TESTS=1
    set ANTHROPIC_API_KEY=sk-ant-...
    pytest tests/eval/test_verdict_corpus.py -v -s

Run before a verdict-affecting change (prompt edits, hard-rule changes, model
pin bumps), and on a schedule. ``-s`` surfaces the scorecard.

# What it asserts

Two layers, in order of severity:

1. **Suite-level invariants** (``test_corpus_scorecard``) — the cardinal gates:
   * **false-clean rate == 0** — no malicious-disposition sample may be labeled
     ``clean``. This is the one error a malware-analysis product cannot make.
   * **zero false alarms** — no benign-disposition sample may be labeled
     ``likely_malicious`` (a high-confidence wrong flag erodes trust fast).
   The full scorecard (confusion matrix, precision/recall, per-case cost) is
   printed regardless of pass/fail so a reviewer sees the whole picture.

2. **Per-case gate** (``test_corpus_case``) — each sample's produced label must
   land in its ``acceptable_labels`` set. This catches softer misses (e.g. a
   downloader scored ``unknown``) that the suite-level rates would average away.

# When a case fails

The failure prints the sample's rationale, the produced label/confidence, and
the acceptable set. Decide whether the fix is a prompt/hard-rule change
(``llm/analyze_chain.py``) or a corpus correction (the sample's
``acceptable_labels`` was too strict for legitimate model variance). Treat a
*new* false-clean as a release blocker; treat a boundary wobble
(suspicious↔likely_malicious) as a calibration note.
"""

from __future__ import annotations

import os

import pytest

from .corpus import CORPUS as SYNTHETIC_CORPUS
from .harness import (
    CaseResult,
    EvalCase,
    format_scorecard,
    run_case,
    score_results,
)
from .private_corpus import load_private_corpus

# The corpus under test = the committed synthetic samples + any labeled real
# samples a developer has dropped into the gitignored private/ tree. The private
# source is empty on a fresh clone / CI / the open-source mirror, so this is just
# ``SYNTHETIC_CORPUS`` there; on a machine with private samples it grows to cover
# the PE / Office-macro cells the synthetic corpus deliberately can't hold.
CORPUS: tuple[EvalCase, ...] = SYNTHETIC_CORPUS + load_private_corpus()

pytestmark = [
    pytest.mark.eval,
    pytest.mark.skipif(
        os.environ.get("RUN_EVAL_TESTS") != "1",
        reason="Live-LLM verdict eval — set RUN_EVAL_TESTS=1 to run.",
    ),
    pytest.mark.skipif(
        not os.environ.get("ANTHROPIC_API_KEY"),
        reason="Needs a real ANTHROPIC_API_KEY in the environment.",
    ),
]


@pytest.mark.parametrize("case", CORPUS, ids=lambda c: c.name)
async def test_corpus_case(case: EvalCase) -> None:
    """Each sample's produced label must be in its acceptable set."""
    result = await run_case(case)
    if not result.passed:
        pytest.fail(
            f"\n  case {case.name!r} — label not acceptable.\n"
            f"  rationale       : {case.rationale}\n"
            f"  truth           : {case.disposition}\n"
            f"  produced label  : {result.label} (conf {result.confidence})\n"
            f"  acceptable      : {sorted(case.acceptable_labels)}\n"
        )


async def test_corpus_scorecard() -> None:
    """Run the whole corpus once, print the scorecard, gate the cardinal rates.

    Runs every case sequentially (the chain is already network-bound; parallel
    fan-out would just race the same Anthropic budget). Prints the full
    scorecard via ``-s``, then asserts the two non-negotiables.
    """
    results: list[CaseResult] = [await run_case(c) for c in CORPUS]
    card = score_results(results)
    print("\n" + format_scorecard(card, results))

    false_cleans = [r.name for r in results if r.false_clean]
    false_alarms = [r.name for r in results if r.false_alarm]

    assert not false_cleans, (
        f"FALSE-CLEAN regression: malicious sample(s) labeled 'clean': "
        f"{false_cleans}. This is the cardinal error — a release blocker."
    )
    assert not false_alarms, (
        f"FALSE-ALARM regression: benign sample(s) labeled 'likely_malicious': {false_alarms}."
    )
