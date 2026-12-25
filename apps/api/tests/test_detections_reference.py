"""Guards for the vendored detection-reference corpus and the reference-grounded
generator (v3).

The corpus is a redistribution of real community detection rules under three
permissive licences (DRL-1.1 / Apache-2.0 / MIT). Two things must hold for every
shipped build, and a release must fail loudly if either breaks:

1. **Licence safety** — nothing outside ``ALLOWED_LICENSES`` may ever load. A
   non-permissive rule reaching a release build is a redistribution violation.
2. **Integrity / provenance** — the loader refuses any vendored file whose
   content drifts from the SHA-256 pinned in ``index.json`` (tamper, bad merge,
   un-reviewed upstream pull).

Plus the generator contract: deterministic technique→rule selection (no LLM),
attribution propagated onto every emitted rule, and the Elastic-from-Sigma
translator that must be *faithful or absent* — never a guessed, possibly-inverted
detection.
"""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from verdict_api.detections.reference import (
    _INDEX_PATH,
    _REFERENCE_DIR,
    _VALID_CONFIDENCE,
    _VENDORED_FORMATS,
    ALLOWED_LICENSES,
    load_references,
    references_for,
)
from verdict_api.detections.reference_rules import (
    behavioral_reference_rules,
    sigma_to_kql,
)
from verdict_api.detections.validate import validate_sigma

# --------------------------------------------------------------------------- #
# Corpus integrity + licence safety                                           #
# --------------------------------------------------------------------------- #


def _raw_index() -> list[dict]:
    data = json.loads(_INDEX_PATH.read_text(encoding="utf-8"))
    return data["references"]


def test_corpus_loads_and_is_non_empty():
    refs = load_references()
    assert refs, "the vendored corpus must load at least one reference"


def test_every_loaded_reference_has_permissive_licence():
    """The keystone licence-safety invariant: nothing outside the allowlist
    ever reaches a consumer. (Elastic License v2 is deliberately absent.)"""
    for r in load_references():
        assert r.license in ALLOWED_LICENSES, f"{r.title}: {r.license} not permitted"


def test_index_entries_are_all_allowed_licences():
    """Belt-and-suspenders: even the on-disk index must not name a licence we
    don't permit — a reviewer adding a non-permissive entry fails the build."""
    for raw in _raw_index():
        if raw.get("quarantined"):
            continue
        assert raw["license"] in ALLOWED_LICENSES, raw.get("file")


def test_every_reference_field_is_well_formed():
    for r in load_references():
        assert r.technique.startswith("T")
        assert r.format in _VENDORED_FORMATS
        assert r.confidence in _VALID_CONFIDENCE
        assert r.source and r.title and r.content.strip()


def test_vendored_files_match_their_pinned_hash():
    """Integrity: every pinned file on disk hashes to the index pin (the loader
    enforces this at runtime; this asserts it independently)."""
    for raw in _raw_index():
        if raw.get("quarantined"):
            continue
        expected = raw.get("content_sha256")
        if not expected:
            continue  # unpinned bootstrap entry — sync --apply will pin it
        path = (_REFERENCE_DIR / raw["file"]).resolve()
        content = path.read_text(encoding="utf-8")
        actual = hashlib.sha256(content.encode("utf-8")).hexdigest()
        assert actual == expected, f"{raw['file']} drifted from its index pin"


def test_loader_refuses_non_permissive_licence(monkeypatch, tmp_path):
    """A non-permissive entry (e.g. Elastic License v2) must be REFUSED by the
    loader, not silently shipped."""
    import verdict_api.detections.reference as refmod

    bad_index = tmp_path / "index.json"
    rule = tmp_path / "rule.yml"
    rule.write_text("title: x\n", encoding="utf-8")
    bad_index.write_text(
        json.dumps(
            {
                "references": [
                    {
                        "technique": "T1059.001",
                        "format": "sigma",
                        "confidence": "high",
                        "license": "Elastic-2.0",  # NOT in allowlist
                        "file": "rule.yml",
                        "source": "Elastic",
                        "title": "should be refused",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(refmod, "_INDEX_PATH", bad_index)
    monkeypatch.setattr(refmod, "_REFERENCE_DIR", tmp_path)
    load_references.cache_clear()
    try:
        assert load_references() == ()  # refused → nothing loaded
    finally:
        load_references.cache_clear()  # don't poison the cache for other tests


def test_loader_refuses_hash_mismatch(monkeypatch, tmp_path):
    """A vendored file that drifts from its pinned hash is refused (tamper / bad
    merge / un-reviewed upstream pull)."""
    import verdict_api.detections.reference as refmod

    rule = tmp_path / "rule.yml"
    rule.write_text("title: drifted content\n", encoding="utf-8")
    index = tmp_path / "index.json"
    index.write_text(
        json.dumps(
            {
                "references": [
                    {
                        "technique": "T1059.001",
                        "format": "sigma",
                        "confidence": "high",
                        "license": "DRL-1.1",
                        "file": "rule.yml",
                        "source": "SigmaHQ",
                        "title": "x",
                        "content_sha256": "0" * 64,  # wrong on purpose
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(refmod, "_INDEX_PATH", index)
    monkeypatch.setattr(refmod, "_REFERENCE_DIR", tmp_path)
    load_references.cache_clear()
    try:
        assert load_references() == ()
    finally:
        load_references.cache_clear()


# --------------------------------------------------------------------------- #
# Path-traversal guard — loader twin of sync_references._safe_ref_path         #
# --------------------------------------------------------------------------- #


def _write_index(tmp_path, file_value: str):
    index = tmp_path / "index.json"
    index.write_text(
        json.dumps(
            {
                "references": [
                    {
                        "technique": "T1059.001",
                        "format": "sigma",
                        "confidence": "high",
                        "license": "DRL-1.1",
                        "file": file_value,
                        "source": "SigmaHQ",
                        "title": "should escape the corpus dir",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return index


@pytest.mark.parametrize(
    "rel",
    [
        "../../../../etc/passwd",
        "sigma/../../../../../../etc/shadow",
        "..\\..\\..\\windows\\win.ini",
        "/etc/passwd",
    ],
)
def test_loader_skips_path_traversal_entries(monkeypatch, tmp_path, rel):
    """Mirror of ``test_sync_references.test_safe_ref_path_rejects_escapes``: a
    tampered index.json ``file`` value that escapes the corpus dir must be
    skipped, never loaded. Defence-in-depth against a poisoned vendored tree."""
    import verdict_api.detections.reference as refmod

    index = _write_index(tmp_path, rel)
    monkeypatch.setattr(refmod, "_INDEX_PATH", index)
    monkeypatch.setattr(refmod, "_REFERENCE_DIR", tmp_path)
    load_references.cache_clear()
    try:
        assert load_references() == ()  # escaping entry → nothing loaded
    finally:
        load_references.cache_clear()


@pytest.mark.skipif(
    os.sep == "\\",
    reason="backslash is a path separator on Windows, so a file literally named "
    "'..\\..\\..\\x' can't exist there — the bug only manifests on POSIX, which "
    "is exactly why it slipped past local Windows verification (CI is Linux).",
)
def test_loader_rejects_backslash_traversal_under_posix_semantics(monkeypatch, tmp_path):
    """The exact asymmetry fixed in commit ae29210 for the sync tool, applied to
    the loader. On POSIX a backslash is a literal filename char, so *before* the
    ``\\`` → ``/`` fold an index ``file`` value of ``..\\..\\..\\x`` resolved to a
    single in-corpus component and passed the containment guard — meaning a file
    literally named ``..\\..\\..\\<x>`` planted in a poisoned corpus would load.
    This plants exactly that file and asserts the fold now rejects it, proving
    the guard is no longer platform-dependent."""
    import verdict_api.detections.reference as refmod

    evil_rel = "..\\..\\..\\windows\\win.ini"
    # On POSIX this is one in-corpus child whose *name* contains backslashes,
    # not a traversal — so without the fold the loader would happily read it.
    sentinel = tmp_path / evil_rel
    sentinel.write_text("title: should-not-load\n", encoding="utf-8")
    assert sentinel.parent == tmp_path  # sanity: a single in-corpus component

    index = _write_index(tmp_path, evil_rel)
    monkeypatch.setattr(refmod, "_INDEX_PATH", index)
    monkeypatch.setattr(refmod, "_REFERENCE_DIR", tmp_path)
    load_references.cache_clear()
    try:
        # Rejected by the fold despite the file existing + being valid.
        assert load_references() == ()
    finally:
        load_references.cache_clear()


# --------------------------------------------------------------------------- #
# Deterministic selection                                                     #
# --------------------------------------------------------------------------- #


def test_references_for_is_pure_lookup():
    """A reference can only attach to a technique it is actually filed under —
    no fuzzy matching, no LLM."""
    hits = references_for({"T1059.001"})
    assert hits
    assert all(r.technique == "T1059.001" for r in hits)
    # an unobserved technique yields nothing
    assert references_for({"T9999"}) == []


def test_references_for_filters_by_format():
    sigma_only = references_for({"T1105"}, fmt="sigma")
    assert sigma_only and all(r.format == "sigma" for r in sigma_only)


def test_references_for_is_deterministically_ordered():
    a = references_for({"T1055", "T1059.001"})
    b = references_for({"T1059.001", "T1055"})
    assert [r.title for r in a] == [r.title for r in b]


# --------------------------------------------------------------------------- #
# behavioral_reference_rules — attribution, tiering, validation               #
# --------------------------------------------------------------------------- #


def test_behavioral_reference_rules_are_attributed_and_tiered():
    techs = frozenset(r.technique for r in load_references())
    rules = behavioral_reference_rules(techs, sha8="deadbeef")
    assert rules
    for r in rules:
        assert r.kind == "behavioral"
        assert r.generation_method in ("reference", "reference-adapted")
        assert r.references, "attribution dropped"
        assert r.references[0].license in ALLOWED_LICENSES
        assert r.confidence in ("high", "hunt")
        assert r.techniques


def test_behavioral_reference_rules_respect_cap():
    techs = frozenset(r.technique for r in load_references())
    rules = behavioral_reference_rules(techs, sha8="deadbeef", max_rules=3)
    assert len(rules) <= 3


def test_emitted_sigma_references_validate():
    techs = frozenset(r.technique for r in load_references())
    rules = behavioral_reference_rules(techs, sha8="deadbeef")
    for r in rules:
        if r.format == "sigma":
            assert validate_sigma(r.content) is True


def test_emitted_yara_references_compile():
    pytest.importorskip("yara")
    techs = frozenset(r.technique for r in load_references())
    rules = behavioral_reference_rules(techs, sha8="deadbeef")
    import yara

    for r in rules:
        if r.format == "yara":
            yara.compile(source=r.content)  # raises on failure


def test_emitted_verbatim_rules_embed_attribution_in_content():
    """Licence compliance must travel with the downloaded *file*, not just the
    UI: every verbatim reference rule body carries an attribution comment naming
    its source + licence. (Derived KQL is excluded — it isn't verbatim upstream
    text and KQL has no comment syntax.)"""
    techs = frozenset(r.technique for r in load_references())
    rules = behavioral_reference_rules(techs, sha8="deadbeef")
    verbatim = [r for r in rules if r.generation_method == "reference"]
    assert verbatim
    for r in verbatim:
        ref = r.references[0]
        assert ref.source in r.content, f"{r.filename}: source not embedded"
        assert ref.license in r.content, f"{r.filename}: licence not embedded"
        # The header must use that format's real comment syntax, so it can't
        # break the rule (YAML '#', YARA '/* */').
        first = r.content.splitlines()[0]
        assert first.startswith("#") or first.startswith("/*")


def test_filenames_are_unique_within_a_pack():
    techs = frozenset(r.technique for r in load_references())
    rules = behavioral_reference_rules(techs, sha8="deadbeef")
    names = [r.filename for r in rules]
    assert len(names) == len(set(names)), "duplicate download filenames"


# --------------------------------------------------------------------------- #
# Elastic-from-Sigma translator — faithful or absent (fail-closed)            #
# --------------------------------------------------------------------------- #


def test_sigma_to_kql_translates_safe_subset():
    """A single-selection, simple-modifier rule translates faithfully to KQL."""
    sigma = (
        "title: t\n"
        "logsource:\n  category: process_creation\n  product: windows\n"
        "detection:\n"
        "  selection:\n"
        "    CommandLine|contains:\n"
        "      - certutil\n"
        "      - urlcache\n"
        "  condition: selection\n"
    )
    kql = sigma_to_kql(sigma)
    assert kql is not None
    assert "process.command_line:" in kql
    assert "*certutil*" in kql and "*urlcache*" in kql


def test_sigma_to_kql_all_modifier_is_conjunction():
    sigma = (
        "title: t\nlogsource:\n  category: process_creation\n"
        "detection:\n"
        "  selection:\n"
        "    CommandLine|contains|all:\n"
        "      - foo\n"
        "      - bar\n"
        "  condition: selection\n"
    )
    kql = sigma_to_kql(sigma)
    assert kql is not None
    assert " and " in kql  # |all → AND, not OR


@pytest.mark.parametrize(
    "detection",
    [
        # boolean condition (a NOT would invert detection if mistranslated)
        "  selection:\n    CommandLine|contains: x\n  filter:\n    Image|endswith: y\n"
        "  condition: selection and not filter\n",
        # quantifier condition
        "  selection_a:\n    CommandLine|contains: a\n"
        "  selection_b:\n    CommandLine|contains: b\n  condition: all of selection_*\n",
        # unsupported modifier (base64offset needs 3-variant expansion)
        "  selection:\n    CommandLine|base64offset|contains: x\n  condition: selection\n",
        # unknown field
        "  selection:\n    NopeField|contains: x\n  condition: selection\n",
        # value with a space under a wildcard modifier (ambiguous in KQL)
        "  selection:\n    CommandLine|contains: 'foo bar'\n  condition: selection\n",
        # value with KQL-breaking characters
        "  selection:\n    CommandLine|contains: '::FromBase64String('\n  condition: selection\n",
    ],
)
def test_sigma_to_kql_bails_on_unsupported_shapes(detection):
    """Fail-closed: anything we can't translate faithfully returns None, so we
    never emit a guessed (possibly inverted) detection."""
    sigma = "title: t\nlogsource:\n  category: process_creation\ndetection:\n" + detection
    assert sigma_to_kql(sigma) is None


def test_sigma_to_kql_never_raises_on_garbage():
    for junk in ["", "not yaml: : :", "[]", "title: x\n", "{}"]:
        assert sigma_to_kql(junk) is None


def test_current_corpus_kql_is_faithful_or_absent():
    """Every Sigma reference in the live corpus either yields valid KQL or is
    cleanly skipped — never a malformed/guessed rule. (Today's corpus uses
    combination logic throughout, so all are skipped; this guards the mechanism
    as the corpus grows toward simpler rules.)"""
    for entry in references_for(
        frozenset(r.technique for r in load_references()), fmt="sigma"
    ):
        kql = sigma_to_kql(entry.content)
        assert kql is None or ("process." in kql or "registry." in kql or "file." in kql)
