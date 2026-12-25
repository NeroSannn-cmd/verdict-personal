"""Offline unit tests for the golden set + shadow-eval harness (P2 #10, #11).

These run in the *normal* suite — no ``RUN_EVAL_TESTS`` gate, no LLM, no network.
They prove the shadow-eval *mechanism* (per-case pass/fail, false-clean /
false-alarm detection, the baseline→candidate regression delta) using stored
verdict facts, so a prompt/scoring change can be evaluated before shipping
without spending a model call. The live-LLM path that would feed real verdicts
in is gated by the caller (see ``test_verdict_corpus.py`` for that pattern); it
is deliberately NOT exercised here so this file stays fast and hermetic.
"""

from __future__ import annotations

from .golden_set import (
    EICAR_SHA256,
    GOLDEN_SET,
    OS_BINARY_SHA256,
    STEAM_SETUP_SHA256,
    GoldenCase,
    real_golden_cases,
)
from .shadow_eval import (
    format_shadow_report,
    regression_delta,
    run_shadow_eval,
)

# --------------------------------------------------------------------------- #
# Golden-set integrity
# --------------------------------------------------------------------------- #

def test_golden_set_has_the_three_required_anchors() -> None:
    """The set must carry the SteamSetup false-alarm anchor, a clearly-malicious
    anchor (EICAR), and a known-good OS binary — the three the spec requires."""
    by_name = {c.name: c for c in GOLDEN_SET}
    steam = by_name["steamsetup_signed_installer"]
    eicar = by_name["eicar_test_file"]
    osbin = by_name["known_good_os_binary"]

    # (a) SteamSetup must NOT be allowed to be likely_malicious.
    assert "likely_malicious" not in steam.acceptable_labels
    assert steam.disposition == "benign"
    # (b) EICAR must flag (and a 'clean' must be unacceptable = a false-clean).
    assert eicar.disposition == "malicious"
    assert "clean" not in eicar.acceptable_labels
    # (c) OS binary must be clean.
    assert osbin.disposition == "benign"
    assert osbin.expected_label == "clean"


def test_eicar_hash_is_the_published_value() -> None:
    """Pin the public EICAR sha256 so a typo can't silently de-anchor it."""
    assert EICAR_SHA256 == (
        "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    )
    assert len(EICAR_SHA256) == 64


def test_placeholders_are_flagged_not_invented() -> None:
    """SteamSetup + OS-binary hashes are explicit TODO placeholders, not
    invented real-looking hashes presented as authentic."""
    steam = next(c for c in GOLDEN_SET if c.name == "steamsetup_signed_installer")
    osbin = next(c for c in GOLDEN_SET if c.name == "known_good_os_binary")
    assert steam.is_placeholder
    assert osbin.is_placeholder
    assert STEAM_SETUP_SHA256 == "f" * 64
    assert OS_BINARY_SHA256 == "0" * 64
    # EICAR is real, not a placeholder.
    eicar = next(c for c in GOLDEN_SET if c.name == "eicar_test_file")
    assert not eicar.is_placeholder
    assert real_golden_cases() == (eicar,)


def test_golden_case_rejects_bad_hash() -> None:
    """Construction validates the hash shape so a corpus typo fails at import."""
    import pytest

    with pytest.raises(ValueError, match="64 lower-hex"):
        GoldenCase(
            name="bad",
            sha256="not-a-hash",
            disposition="benign",
            expected_label="clean",
            acceptable_labels=frozenset({"clean"}),
        )


def test_golden_case_rejects_expected_not_in_acceptable() -> None:
    import pytest

    with pytest.raises(ValueError, match="not in acceptable_labels"):
        GoldenCase(
            name="bad",
            sha256="a" * 64,
            disposition="benign",
            expected_label="clean",
            acceptable_labels=frozenset({"suspicious"}),
        )


# --------------------------------------------------------------------------- #
# Shadow eval — scoring stored facts
# --------------------------------------------------------------------------- #

def _all_correct_verdicts() -> dict[str, str]:
    """A stored-facts dict where every (real) anchor gets an ideal label."""
    return {c.sha256: c.expected_label for c in real_golden_cases()}


def test_shadow_eval_all_pass_on_ideal_verdicts() -> None:
    report = run_shadow_eval(_all_correct_verdicts())
    # Only the real (non-placeholder) anchors are scored by default.
    assert report.total == len(real_golden_cases())
    assert report.passed == report.total
    assert report.false_cleans == []
    assert report.false_alarms == []
    assert report.missing_names == []


def test_shadow_eval_detects_false_clean() -> None:
    """EICAR (malicious) labeled clean must register as a false-clean + fail."""
    verdicts = {EICAR_SHA256: "clean"}
    report = run_shadow_eval(verdicts)
    eicar = report.by_name()["eicar_test_file"]
    assert not eicar.passed
    assert eicar.false_clean
    assert "eicar_test_file" in report.false_cleans


def test_shadow_eval_detects_false_alarm_via_callable_with_placeholders() -> None:
    """A driver callable can score placeholder anchors too (skip_placeholders
    off). SteamSetup labeled likely_malicious is the exact regression we guard:
    a false alarm + a fail."""

    def driver(case: GoldenCase) -> str | None:
        if case.name == "steamsetup_signed_installer":
            return "likely_malicious"  # the bug
        return case.expected_label

    report = run_shadow_eval(driver, skip_placeholders=False)
    steam = report.by_name()["steamsetup_signed_installer"]
    assert not steam.passed
    assert steam.false_alarm
    assert "steamsetup_signed_installer" in report.false_alarms


def test_shadow_eval_marks_missing_verdicts() -> None:
    """An anchor with no stored verdict is 'missing', not a silent pass/fail."""
    report = run_shadow_eval({})  # empty source: nothing has a verdict
    assert report.scored == 0
    assert set(report.missing_names) == {c.name for c in real_golden_cases()}
    # A missing verdict is not a pass.
    assert report.passed == 0


def test_steam_suspicious_is_acceptable_but_likely_malicious_is_not() -> None:
    """The SteamSetup tolerance: clean/suspicious pass, likely_malicious fails."""
    def driver_suspicious(case: GoldenCase) -> str | None:
        return "suspicious" if case.name == "steamsetup_signed_installer" else case.expected_label

    r_ok = run_shadow_eval(driver_suspicious, skip_placeholders=False)
    assert r_ok.by_name()["steamsetup_signed_installer"].passed

    def driver_bad(case: GoldenCase) -> str | None:
        if case.name == "steamsetup_signed_installer":
            return "likely_malicious"
        return case.expected_label

    r_bad = run_shadow_eval(driver_bad, skip_placeholders=False)
    assert not r_bad.by_name()["steamsetup_signed_installer"].passed


# --------------------------------------------------------------------------- #
# Regression delta — the ship/no-ship gate
# --------------------------------------------------------------------------- #

def test_regression_delta_flags_new_failure() -> None:
    """A candidate that breaks an anchor the baseline passed is 'regressed' +
    unsafe to ship — even if other anchors improved."""
    baseline = run_shadow_eval(_all_correct_verdicts())

    # Candidate regresses EICAR to clean (a new false-clean).
    cand_verdicts = _all_correct_verdicts()
    cand_verdicts[EICAR_SHA256] = "clean"
    candidate = run_shadow_eval(cand_verdicts)

    delta = regression_delta(baseline, candidate)
    assert "eicar_test_file" in delta.regressed
    assert "eicar_test_file" in delta.new_false_cleans
    assert not delta.is_safe
    assert delta.pass_rate_delta < 0


def test_regression_delta_safe_when_a_failure_is_fixed() -> None:
    """A candidate that recovers a previously-failing anchor and breaks nothing
    is safe to ship; the fixed anchor shows up in 'fixed'."""
    # Baseline: EICAR wrongly clean (failing). Candidate: EICAR correct.
    base_verdicts = _all_correct_verdicts()
    base_verdicts[EICAR_SHA256] = "clean"
    baseline = run_shadow_eval(base_verdicts)

    candidate = run_shadow_eval(_all_correct_verdicts())
    delta = regression_delta(baseline, candidate)

    assert "eicar_test_file" in delta.fixed
    assert delta.regressed == ()
    assert delta.is_safe
    assert delta.pass_rate_delta > 0


def test_format_shadow_report_runs() -> None:
    """The renderer must not raise on a mixed pass/fail batch."""
    verdicts = _all_correct_verdicts()
    verdicts[EICAR_SHA256] = "clean"
    text = format_shadow_report(run_shadow_eval(verdicts))
    assert "GOLDEN-SET SHADOW EVAL" in text
    assert "FALSE-CLEAN" in text
