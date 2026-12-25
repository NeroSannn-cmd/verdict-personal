"""Coverage for the MITRE ATT&CK support in the correlation pipeline.

We don't talk to Sonnet here — pure unit tests on the pure-Python helpers:
  - `_format_mitre` (shape + edge cases)
  - `_format_trigger` surfaces the MITRE line
  - `_format_related` shows MITRE when present, hides it when absent
  - `_build_user_prompt` lists `### MITRE ATT&CK` in the required headings
  - `_parse_sections` round-trips a report that includes the MITRE section
    (the `&` in the heading is the interesting bit — make sure the regex
    doesn't choke on it).
"""
from __future__ import annotations

from verdict_api.correlation.pipeline import (
    _SECTION_HEADINGS,
    _build_user_prompt,
    _format_mitre,
    _format_related,
    _format_trigger,
    _parse_sections,
)

# --------------------------------------------------------------------------- #
# _format_mitre
# --------------------------------------------------------------------------- #

def test_mitre_none_when_rule_has_no_mitre_key():
    assert _format_mitre({"id": "5712"}) == "(none)"


def test_mitre_none_when_rule_is_not_a_dict():
    # Defensive — callers pass `rule or {}` but be explicit.
    assert _format_mitre("oops") == "(none)"  # type: ignore[arg-type]


def test_mitre_none_when_all_arrays_empty():
    assert _format_mitre({"mitre": {"id": [], "tactic": [], "technique": []}}) == "(none)"


def test_mitre_single_technique():
    rule = {
        "mitre": {
            "id": ["T1110.001"],
            "tactic": ["Credential Access"],
            "technique": ["Password Guessing"],
        }
    }
    assert _format_mitre(rule) == "T1110.001 (Credential Access / Password Guessing)"


def test_mitre_multiple_techniques():
    rule = {
        "mitre": {
            "id": ["T1110.001", "T1021.004"],
            "tactic": ["Credential Access", "Lateral Movement"],
            "technique": ["Password Guessing", "SSH"],
        }
    }
    out = _format_mitre(rule)
    assert "T1110.001 (Credential Access / Password Guessing)" in out
    assert "T1021.004 (Lateral Movement / SSH)" in out
    assert "; " in out


def test_mitre_arrays_drifted_length_does_not_crash():
    # Not in spec, but ruleset edits or corrupt feeds can produce mismatched
    # arrays. Must not raise.
    rule = {"mitre": {"id": ["T1110.001"], "tactic": [], "technique": ["X"]}}
    out = _format_mitre(rule)
    assert "T1110.001" in out
    assert "?" in out  # placeholder for missing tactic


# --------------------------------------------------------------------------- #
# _format_trigger + _format_related
# --------------------------------------------------------------------------- #

def test_format_trigger_includes_mitre_line():
    alert = {
        "timestamp": "2026-04-21T01:00:00Z",
        "rule": {
            "id": "5712",
            "level": 10,
            "description": "SSH brute force",
            "mitre": {
                "id": ["T1110.001"],
                "tactic": ["Credential Access"],
                "technique": ["Password Guessing"],
            },
        },
        "agent": {"name": "victim-01"},
        "data": {"srcip": "203.0.113.10"},
    }
    out = _format_trigger(alert, {"ipv4": [], "urls": [], "hashes": [], "domains": []})
    assert "rule.mitre: T1110.001 (Credential Access / Password Guessing)" in out


def test_format_related_shows_mitre_when_present():
    docs = [
        {
            "timestamp": "t1",
            "rule": {
                "id": "5710",
                "level": 5,
                "description": "failed login",
                "mitre": {
                    "id": ["T1110.001"],
                    "tactic": ["Credential Access"],
                    "technique": ["Password Guessing"],
                },
            },
            "agent": {"name": "a"},
            "data": {"srcip": "203.0.113.10"},
        }
    ]
    out = _format_related(docs)
    assert "mitre=T1110.001" in out


def test_format_related_omits_mitre_when_absent():
    docs = [
        {
            "timestamp": "t1",
            "rule": {"id": "5710", "level": 5, "description": "failed login"},
            "agent": {"name": "a"},
            "data": {"srcip": "203.0.113.10"},
        }
    ]
    out = _format_related(docs)
    assert "mitre=" not in out


# --------------------------------------------------------------------------- #
# _build_user_prompt
# --------------------------------------------------------------------------- #

def test_prompt_requires_mitre_section_in_order():
    alert = {"rule": {"id": "5712", "level": 10}, "agent": {"name": "a"}, "data": {}}
    # cti_matches is the 4th arg, added when Threat Intel enrichment landed;
    # the MITRE ordering invariant is preserved even with Threat Intel
    # sitting between Evidence and MITRE ATT&CK.
    prompt = _build_user_prompt(
        alert, {"ipv4": [], "urls": [], "hashes": [], "domains": []}, [], [], []
    )
    assert "### MITRE ATT&CK" in prompt
    # Ordering: MITRE sits after Evidence (via Threat Intel) and before Recommended Actions
    ev = prompt.index("### Evidence")
    mitre = prompt.index("### MITRE ATT&CK")
    rec = prompt.index("### Recommended Actions")
    assert ev < mitre < rec


def test_prompt_mentions_no_mitre_fallback():
    alert = {"rule": {"id": "5712", "level": 10}, "agent": {}, "data": {}}
    prompt = _build_user_prompt(
        alert, {"ipv4": [], "urls": [], "hashes": [], "domains": []}, [], [], []
    )
    # The model should be told what to write when no rule has MITRE attached.
    assert "No MITRE ATT&CK mappings attached to these rules." in prompt


# --------------------------------------------------------------------------- #
# _parse_sections — the '&' in the heading is the tricky bit.
# --------------------------------------------------------------------------- #

def test_parse_sections_captures_mitre_heading_with_ampersand():
    markdown = """### Summary
SSH brute force

### Attack Pattern
Repeated failed logins.

### Affected Assets
victim-01

### Evidence
- 01:00 — rule 5710
- 01:01 — rule 5712

### MITRE ATT&CK
- T1110.001 — Password Guessing (Credential Access). 12 rapid login failures.

### Recommended Actions
- Block the IP.

### Confidence
HIGH — consistent pattern.
"""
    parsed = _parse_sections(markdown)
    assert "MITRE ATT&CK" in parsed
    assert "T1110.001" in parsed["MITRE ATT&CK"]
    # Sanity: the other sections still parse.
    assert "Summary" in parsed and "brute force" in parsed["Summary"]
    assert "Recommended Actions" in parsed


def test_section_headings_list_contains_mitre():
    # Guard against accidental removal.
    assert "MITRE ATT&CK" in _SECTION_HEADINGS
    # MITRE stays downstream of Evidence (Threat Intel sat between them
    # when CTI enrichment landed). Invariant preserved as ordering, not index.
    assert _SECTION_HEADINGS.index("MITRE ATT&CK") > _SECTION_HEADINGS.index("Evidence")
    assert _SECTION_HEADINGS.index("MITRE ATT&CK") < _SECTION_HEADINGS.index(
        "Recommended Actions"
    )
