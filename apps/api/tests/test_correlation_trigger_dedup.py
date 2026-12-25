"""Coverage for the fingerprint-based trigger dedup in correlation.pipeline.

Lands the TODO #15 fix: replace the old OpenSearch
`must_not: {term: timestamp == trigger_ts}` clause (which over-excluded
same-second siblings like rule-5710 events that caused a rule-5712
correlation firing) with a Python-side fingerprint filter.

Fingerprint = (timestamp, rule.id, full_log[:200]) — reliably unique for
a Wazuh alert even when two alerts share a second.
"""

from __future__ import annotations

from verdict_api.correlation.pipeline import (
    _dedupe_trigger,
    _trigger_fingerprint,
)

# --------------------------------------------------------------------------- #
# _trigger_fingerprint
# --------------------------------------------------------------------------- #

def test_fingerprint_returns_none_for_non_dict():
    assert _trigger_fingerprint("not a dict") is None  # type: ignore[arg-type]
    assert _trigger_fingerprint(None) is None  # type: ignore[arg-type]


def test_fingerprint_returns_none_when_no_timestamp_and_no_rule_id():
    # Degenerate doc — must return None so the caller keeps the list intact
    # rather than risk dropping legitimate events on a false empty-tuple match.
    assert _trigger_fingerprint({}) is None
    assert _trigger_fingerprint({"data": {"srcip": "203.0.113.1"}}) is None


def test_fingerprint_uses_timestamp_rule_id_and_full_log_head():
    fp = _trigger_fingerprint(
        {
            "timestamp": "2026-04-22T10:00:00.000Z",
            "rule": {"id": "5712", "level": 10},
            "full_log": "Aug 22 10:00:00 victim-01 sshd[123]: brute force 203.0.113.77",
        }
    )
    assert fp == (
        "2026-04-22T10:00:00.000Z",
        "5712",
        "Aug 22 10:00:00 victim-01 sshd[123]: brute force 203.0.113.77",
    )


def test_fingerprint_truncates_full_log_at_200_chars():
    long_log = "a" * 500
    fp = _trigger_fingerprint(
        {"timestamp": "t", "rule": {"id": "r"}, "full_log": long_log}
    )
    assert fp is not None
    assert fp[2] == "a" * 200


def test_fingerprint_tolerates_missing_full_log():
    # Some Wazuh rules (decoders that strip body for PII) emit alerts without
    # full_log. Fingerprint must still be computable from ts + rule.id.
    fp = _trigger_fingerprint({"timestamp": "t", "rule": {"id": "5712"}})
    assert fp == ("t", "5712", "")


def test_fingerprint_tolerates_non_dict_rule():
    # Defensive against malformed input — rule should be a dict; don't crash
    # on a string/None.
    assert _trigger_fingerprint({"timestamp": "t", "rule": "bad"}) == ("t", None, "")
    assert _trigger_fingerprint({"timestamp": "t", "rule": None}) == ("t", None, "")


# --------------------------------------------------------------------------- #
# _dedupe_trigger — positive case
# --------------------------------------------------------------------------- #

def _mk(ts: str, rid: str, full_log: str = "", level: int = 5) -> dict:
    return {
        "timestamp": ts,
        "rule": {"id": rid, "level": level, "description": f"rule {rid}"},
        "full_log": full_log,
    }


def test_dedupe_removes_exact_trigger_match():
    trigger = _mk("2026-04-22T10:00:00Z", "5712", "brute force from 203.0.113.77", 10)
    related = [
        trigger,  # the trigger itself shows up — must be removed
        _mk("2026-04-22T09:59:59Z", "5710", "authentication failed 1"),
        _mk("2026-04-22T09:59:58Z", "5710", "authentication failed 2"),
    ]
    out = _dedupe_trigger(related, trigger)
    assert len(out) == 2
    assert all(d["rule"]["id"] == "5710" for d in out)


# --------------------------------------------------------------------------- #
# _dedupe_trigger — negative cases (must NOT drop)
# --------------------------------------------------------------------------- #

def test_dedupe_keeps_same_timestamp_but_different_rule():
    """Same second as trigger, different rule id — MUST be kept.
    This is the exact scenario TODO #15 was about: rule-5712 fires in the
    same timestamp bucket as the rule-5710s it correlates, and we want the
    5710s in the Evidence section, not dropped.
    """
    trigger = _mk("2026-04-22T10:00:00Z", "5712", "brute force")
    sibling_5710 = _mk("2026-04-22T10:00:00Z", "5710", "authentication failed")
    out = _dedupe_trigger([sibling_5710], trigger)
    assert out == [sibling_5710]  # kept — different rule.id


def test_dedupe_keeps_same_rule_id_but_different_timestamp():
    # Another rule-5712 from yesterday — different incident, must not be
    # mistaken for the trigger.
    trigger = _mk("2026-04-22T10:00:00Z", "5712", "brute force")
    prior_incident = _mk("2026-04-21T10:00:00Z", "5712", "brute force")
    out = _dedupe_trigger([prior_incident], trigger)
    assert out == [prior_incident]


def test_dedupe_keeps_same_ts_and_rule_but_different_full_log():
    # Rare but possible: two rule-5712 fires in the same second from two
    # different attackers, distinguishable only by full_log body.
    trigger = _mk("2026-04-22T10:00:00Z", "5712", "brute from 203.0.113.77")
    other = _mk("2026-04-22T10:00:00Z", "5712", "brute from 198.51.100.7")
    out = _dedupe_trigger([other], trigger)
    assert out == [other]


# --------------------------------------------------------------------------- #
# _dedupe_trigger — boundaries
# --------------------------------------------------------------------------- #

def test_dedupe_empty_related_list_is_empty():
    trigger = _mk("2026-04-22T10:00:00Z", "5712", "x")
    assert _dedupe_trigger([], trigger) == []


def test_dedupe_when_trigger_has_no_fingerprintable_fields_returns_list_unchanged():
    # If we can't fingerprint the trigger, we MUST NOT drop anything — better
    # to over-include than to drop real Evidence on a false-positive match.
    trigger = {"data": {"srcip": "203.0.113.1"}}  # no timestamp, no rule.id
    related = [
        _mk("2026-04-22T10:00:00Z", "5712", "x"),
        _mk("2026-04-22T09:59:59Z", "5710", "y"),
    ]
    out = _dedupe_trigger(related, trigger)
    assert out == related


def test_dedupe_removes_trigger_exactly_once_even_if_duplicated_in_result():
    # Indexer under rare conditions can return duplicate hits. Fingerprint
    # is a set-member check → all copies get dropped. Correct behaviour.
    trigger = _mk("2026-04-22T10:00:00Z", "5712", "brute")
    related = [trigger, trigger.copy(), _mk("2026-04-22T09:59:59Z", "5710", "failed")]
    out = _dedupe_trigger(related, trigger)
    assert len(out) == 1
    assert out[0]["rule"]["id"] == "5710"


def test_dedupe_matches_even_when_full_log_is_longer_than_200_chars():
    # Both trigger and hit have >200 char logs identical for the first 200.
    # Fingerprint truncates → they match, so hit drops. Regression case for
    # the truncation decision.
    head = "the trigger and the echoed hit share these first 200 chars" + ("x" * 150)
    assert len(head) >= 200
    trigger = _mk("t", "r", head + "-unique-trigger-tail")
    hit = _mk("t", "r", head + "-unique-hit-tail")
    # Only the first 200 chars are compared, and those match → hit is dropped.
    assert _dedupe_trigger([hit], trigger) == []
