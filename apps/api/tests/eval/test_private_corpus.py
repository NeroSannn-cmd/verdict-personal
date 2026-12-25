"""Unit tests for the private real-sample corpus loader.

These run in the *normal* suite (no live LLM, no ``RUN_EVAL_TESTS`` gate): they
prove the loader's mechanism — discovery, validation, lazy capped reads, and the
loud-on-malformed contract — using a temp fixture, so no real malware is needed
to test the thing that *will* carry real malware. The behavioural contract this
pins: a missing corpus is silent, a malformed corpus is loud (the one failure
mode a measurement tool must never have is a silently shrunk sample set).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from .private_corpus import (
    PrivateCorpusError,
    load_private_corpus,
)

_ENV = "VERDICT_EVAL_PRIVATE_DIR"


def _write_corpus(root: Path, manifest: dict, files: dict[str, bytes]) -> Path:
    """Write a manifest.json + sample files into ``root`` and return it."""
    (root / "samples").mkdir(parents=True, exist_ok=True)
    for rel, data in files.items():
        (root / rel).write_bytes(data)
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return root


def test_absent_dir_is_silent(monkeypatch, tmp_path):
    """No corpus dir -> empty tuple, never an error (the common case)."""
    monkeypatch.setenv(_ENV, str(tmp_path / "does-not-exist"))
    assert load_private_corpus() == ()


def test_valid_manifest_loads_lazily(monkeypatch, tmp_path):
    """A well-formed manifest yields EvalCases whose bytes read on demand."""
    _write_corpus(
        tmp_path,
        {
            "samples": [
                {
                    "name": "real_maldoc",
                    "disposition": "malicious",
                    "acceptable_labels": ["likely_malicious", "suspicious"],
                    "path": "samples/maldoc.bin",
                    "filename": "invoice.doc",
                    "content_type": "application/msword",
                    "rationale": "fixture",
                },
                {
                    "name": "real_benign",
                    "disposition": "benign",
                    "acceptable_labels": ["clean", "unknown"],
                    "path": "samples/clean.bin",
                },
            ]
        },
        {"samples/maldoc.bin": b"PK\x03\x04 inert", "samples/clean.bin": b"hello"},
    )
    monkeypatch.setenv(_ENV, str(tmp_path))

    cases = load_private_corpus()
    assert [c.name for c in cases] == ["real_maldoc", "real_benign"]

    mal = cases[0]
    assert mal.disposition == "malicious"
    assert mal.acceptable_labels == frozenset({"likely_malicious", "suspicious"})
    assert mal.filename == "invoice.doc"
    assert mal.content_type == "application/msword"
    # build_sample is lazy and reads the actual file bytes.
    assert mal.build_sample() == b"PK\x03\x04 inert"

    benign = cases[1]
    # Missing optional fields default sensibly.
    assert benign.filename is None
    assert benign.content_type is None
    assert benign.rationale  # auto-filled, non-empty


def test_dir_without_manifest_is_loud(monkeypatch, tmp_path):
    """A corpus dir with no manifest.json is a misconfig, not a silent skip."""
    (tmp_path / "samples").mkdir()
    monkeypatch.setenv(_ENV, str(tmp_path))
    with pytest.raises(PrivateCorpusError, match="no manifest.json"):
        load_private_corpus()


def _entry(**overrides) -> dict:
    """A valid manifest entry, mutated by ``overrides`` (None drops the key)."""
    base = {
        "name": "x",
        "disposition": "benign",
        "acceptable_labels": ["clean"],
        "path": "samples/x.bin",
    }
    base.update(overrides)
    return {k: v for k, v in base.items() if v is not None}


@pytest.mark.parametrize(
    ("entry", "match"),
    [
        (_entry(name=None), "missing a string 'name'"),
        (_entry(disposition="evil"), "disposition must be"),
        (_entry(acceptable_labels=[]), "non-empty list"),
        (_entry(acceptable_labels=["nope"]), "unknown acceptable_labels"),
        (_entry(path="samples/missing.bin"), "file not found"),
        (_entry(path="../escape.bin"), "escapes the corpus"),
    ],
)
def test_malformed_entry_is_loud(monkeypatch, tmp_path, entry, match):
    """Every shape of bad entry raises rather than dropping the sample."""
    _write_corpus(tmp_path, {"samples": [entry]}, {"samples/x.bin": b"data"})
    monkeypatch.setenv(_ENV, str(tmp_path))
    with pytest.raises(PrivateCorpusError, match=match):
        load_private_corpus()


def test_duplicate_names_are_loud(monkeypatch, tmp_path):
    """Two samples sharing a name would shadow in the scorecard — refuse it."""
    dup = {
        "name": "dup",
        "disposition": "benign",
        "acceptable_labels": ["clean"],
        "path": "samples/x.bin",
    }
    _write_corpus(tmp_path, {"samples": [dup, dict(dup)]}, {"samples/x.bin": b"d"})
    monkeypatch.setenv(_ENV, str(tmp_path))
    with pytest.raises(PrivateCorpusError, match="duplicate"):
        load_private_corpus()


def test_oversized_sample_is_loud(monkeypatch, tmp_path):
    """A file over the size cap fails at read time, not silently truncated."""
    from . import private_corpus as pc

    monkeypatch.setattr(pc, "_MAX_SAMPLE_BYTES", 8)
    _write_corpus(
        tmp_path,
        {
            "samples": [
                {
                    "name": "big",
                    "disposition": "malicious",
                    "acceptable_labels": ["suspicious"],
                    "path": "samples/big.bin",
                }
            ]
        },
        {"samples/big.bin": b"x" * 64},
    )
    monkeypatch.setenv(_ENV, str(tmp_path))
    cases = pc.load_private_corpus()  # validates path; size checked on read
    with pytest.raises(PrivateCorpusError, match="over the"):
        cases[0].build_sample()


def test_bad_json_is_loud(monkeypatch, tmp_path):
    """A corrupt manifest.json surfaces a clear parse error."""
    (tmp_path / "manifest.json").write_text("{not valid", encoding="utf-8")
    monkeypatch.setenv(_ENV, str(tmp_path))
    with pytest.raises(PrivateCorpusError, match="cannot parse"):
        load_private_corpus()
