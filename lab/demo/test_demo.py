"""What Verdict offers for the demo samples. Needs no VM and runs no sample:
``uv run --directory apps/api --extra dev pytest ../../lab/demo``."""

import json

import pytest
from prepare_demo import HERE, confirmed_rules, sample

from verdict_api.detections.rule_match import load_library, match_rules

EXPECTED = json.loads((HERE / "expected.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["simple", "chain", "harmless"])
def test_the_rules_for_each_sample_are_the_committed_ones(name):
    found = match_rules(sample(name), f"{name}.bat")
    assert sorted(load_library()[i].title for i in found) == EXPECTED[name]


def test_only_rules_met_by_the_file_are_taken():
    met = {"format": "sigma", "coverage": "matches something in this file", "references": [1]}
    others = [{**met, "format": "yara"}, {**met, "coverage": None}, {**met, "references": []}]
    assert confirmed_rules({"rules": [met, *others]}) == [met]


def test_samples_use_windows_line_ends():
    assert sample("chain").count("\r\n") == sample("chain").count("\n")
