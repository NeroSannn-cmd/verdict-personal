"""Checks for score.py with made-up results. Needs no VM: ``pytest lab/measured``."""

from score import interval, score_test

PLAN = {"suffix": ".bat", "offered": ["r1"]}
RAN = {
    "processes": [
        {"ProcessGuid": "{L}", "ParentProcessGuid": "{0}"},  # the lab's own launch of the file
        {"ProcessGuid": "{A}", "ParentProcessGuid": "{l}"},
    ],
    "script_blocks": [], "not_found": False,
}
HELD = {"{l}", "{a}"}


def test_alert_needs_the_tests_own_event():
    assert score_test(PLAN, RAN, [{"rule": "r1", "ProcessGuid": "{a}"}], HELD)["alert"]
    assert not score_test(PLAN, RAN, [{"rule": "r1", "ProcessGuid": "{B}"}], HELD)["alert"]


def test_a_rule_that_was_not_offered_is_kept_apart():
    s = score_test(PLAN, RAN, [{"rule": "r2", "ProcessGuid": "{A}"}], HELD)
    assert not s["alert"] and s["other"] == ["r2"]


def test_the_labs_own_launch_is_ignored():
    s = score_test(PLAN, RAN, [{"rule": "r1", "ProcessGuid": "{L}"}], HELD)
    assert not s["alert"] and s["fired"] == [] and s["launch_only"] == ["r1"]
    both = [{"rule": "r1", "ProcessGuid": "{L}"}, {"rule": "r1", "ProcessGuid": "{A}"}]
    assert score_test(PLAN, RAN, both, HELD)["alert"]


def test_script_blocks_count_for_scripts():
    plan = {"suffix": ".ps1", "offered": ["r1"]}
    ran = {**RAN, "script_blocks": ["b-1"]}
    s = score_test(plan, ran, [{"rule": "r1", "ScriptBlockId": "B-1"}], HELD | {"b-1"})
    assert s["alert"] and s["problem"] is None


def test_what_makes_a_test_invalid():
    held = HELD
    assert score_test(PLAN, RAN, [], held)["problem"] is None
    assert "start" in score_test(PLAN, {**RAN, "processes": []}, [], held)["problem"]
    assert "script" in score_test({**PLAN, "suffix": ".ps1"}, RAN, [], held)["problem"]
    assert "missing" in score_test(PLAN, {**RAN, "not_found": True}, [], held)["problem"]
    assert "Splunk" in score_test(PLAN, RAN, [], set())["problem"]


def test_a_row_without_an_id_matches_nothing():
    assert score_test(PLAN, RAN, [{"rule": "r1"}], HELD)["fired"] == []


def test_interval():
    low, high = interval(31, 47)
    assert 0.5 < low < 31 / 47 < high < 0.8
    assert interval(0, 0) == (0.0, 1.0)
    assert interval(5, 5)[1] == 1.0
