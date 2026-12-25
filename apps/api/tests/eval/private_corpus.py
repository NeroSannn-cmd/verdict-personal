"""Optional second corpus source: labeled REAL samples from ``private/``.

The synthetic corpus (``corpus.py``) is safe-to-commit but, by design, holds no
real PE / Office / malware binaries — those would be either a hand-rolled fake
(which tests the harness, not the product) or, far worse, live malware in git.
This loader closes that gap *without committing a single malicious byte*: a
developer drops real, labeled samples into the gitignored ``private/`` tree and
they join the eval automatically. A clone without those files (CI, a fresh
checkout, the open-source mirror) simply runs the synthetic corpus alone.

# Layout (all under the gitignored ``private/`` tree — NEVER committed)

    private/eval-corpus/
      manifest.json
      samples/<whatever>.bin
      ...

# manifest.json schema

    {
      "samples": [
        {
          "name": "emotet_maldoc_2024",            # unique, [a-z0-9_-]
          "disposition": "malicious",               # "malicious" | "benign"
          "acceptable_labels": ["likely_malicious", "suspicious"],
          "path": "samples/emotet_maldoc_2024.bin", # relative to manifest dir
          "filename": "invoice.doc",                # optional, shown to pipeline
          "content_type": "application/msword",     # optional
          "rationale": "Real Emotet maldoc, AutoOpen macro -> PowerShell."
        }
      ]
    }

# Behaviour contract

* **Absent dir or manifest -> ``()``.** The common case (no private samples on
  this machine) is silent and non-fatal, so the synthetic suite always runs.
* **Present but malformed -> raises ``PrivateCorpusError``.** A silently dropped
  sample is a silently *shrunk* corpus — the one failure mode a measurement tool
  must never have. Bad JSON, an unknown disposition, a missing file, a sample
  over the size cap, or a duplicate name all fail loudly.
* **Sample bytes are read lazily** (at ``build_sample()`` time, like the
  synthetic builders) and **capped** at ``_MAX_SAMPLE_BYTES`` so a stray large
  file can't blow up an eval run.

The directory is resolved from (in order): the ``VERDICT_EVAL_PRIVATE_DIR`` env
var (used by the unit test to point at a temp fixture), else ``private/eval-corpus``
under the repo root (located by walking up for the dir that holds both
``CLAUDE.md`` and ``private/``).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .harness import EvalCase

# Per-sample hard cap. Real maldocs/PEs are KB–low-MB; anything larger is almost
# certainly a mistake (a disk image, a corpus tarball) and would distort cost.
_MAX_SAMPLE_BYTES = 25 * 1024 * 1024  # 25 MiB

_VALID_DISPOSITIONS = frozenset({"malicious", "benign"})
_VALID_LABELS = frozenset({"likely_malicious", "suspicious", "clean", "unknown"})

_ENV_DIR = "VERDICT_EVAL_PRIVATE_DIR"
_DEFAULT_SUBDIR = ("private", "eval-corpus")


class PrivateCorpusError(RuntimeError):
    """A private-corpus directory exists but its manifest is invalid.

    Raised rather than swallowed so a misconfigured private corpus fails the
    eval loudly instead of silently shrinking the measured sample set.
    """


def _repo_root() -> Path | None:
    """Walk up from this file for the dir holding both CLAUDE.md and private/."""
    for parent in Path(__file__).resolve().parents:
        if (parent / "CLAUDE.md").is_file() and (parent / "private").is_dir():
            return parent
    return None


def _corpus_dir() -> Path | None:
    """Resolve the private-corpus dir, or ``None`` if it isn't present."""
    override = os.environ.get(_ENV_DIR)
    if override:
        d = Path(override)
        return d if d.is_dir() else None
    root = _repo_root()
    if root is None:
        return None
    d = root.joinpath(*_DEFAULT_SUBDIR)
    return d if d.is_dir() else None


def _read_capped(path: Path) -> bytes:
    """Read a sample file, refusing anything over the size cap."""
    size = path.stat().st_size
    if size > _MAX_SAMPLE_BYTES:
        raise PrivateCorpusError(
            f"private sample {path} is {size} bytes, over the {_MAX_SAMPLE_BYTES}-byte cap"
        )
    return path.read_bytes()


def _case_from_entry(entry: dict, manifest_dir: Path, seen: set[str]) -> EvalCase:
    """Validate one manifest entry and turn it into an EvalCase."""
    if not isinstance(entry, dict):
        raise PrivateCorpusError(f"manifest entry is not an object: {entry!r}")

    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise PrivateCorpusError(f"manifest entry missing a string 'name': {entry!r}")
    if name in seen:
        raise PrivateCorpusError(f"duplicate private-corpus sample name: {name!r}")
    seen.add(name)

    disposition = entry.get("disposition")
    if disposition not in _VALID_DISPOSITIONS:
        raise PrivateCorpusError(
            f"sample {name!r}: disposition must be one of "
            f"{sorted(_VALID_DISPOSITIONS)}, got {disposition!r}"
        )

    raw_labels = entry.get("acceptable_labels")
    if not isinstance(raw_labels, list) or not raw_labels:
        raise PrivateCorpusError(f"sample {name!r}: 'acceptable_labels' must be a non-empty list")
    bad = [label for label in raw_labels if label not in _VALID_LABELS]
    if bad:
        raise PrivateCorpusError(
            f"sample {name!r}: unknown acceptable_labels {bad} (valid: {sorted(_VALID_LABELS)})"
        )
    acceptable_labels = frozenset(raw_labels)

    rel = entry.get("path")
    if not isinstance(rel, str) or not rel:
        raise PrivateCorpusError(f"sample {name!r}: missing a string 'path'")
    # Resolve under the manifest dir and refuse escapes (no ../ traversal out).
    sample_path = (manifest_dir / rel).resolve()
    if manifest_dir.resolve() not in sample_path.parents:
        raise PrivateCorpusError(f"sample {name!r}: path {rel!r} escapes the corpus directory")
    if not sample_path.is_file():
        raise PrivateCorpusError(f"sample {name!r}: file not found at {sample_path}")

    filename = entry.get("filename")
    content_type = entry.get("content_type")
    rationale = entry.get("rationale", "")
    if filename is not None and not isinstance(filename, str):
        raise PrivateCorpusError(f"sample {name!r}: 'filename' must be a string")
    if content_type is not None and not isinstance(content_type, str):
        raise PrivateCorpusError(f"sample {name!r}: 'content_type' must be a string")

    # Bind the path now (default arg) so each builder reads its OWN file lazily.
    def _build(_p: Path = sample_path) -> bytes:
        return _read_capped(_p)

    return EvalCase(
        name=name,
        disposition=disposition,
        acceptable_labels=acceptable_labels,
        build_sample=_build,
        filename=filename,
        content_type=content_type,
        rationale=rationale or f"private real sample ({disposition}).",
    )


def load_private_corpus() -> tuple[EvalCase, ...]:
    """Load labeled real samples from the gitignored private corpus, if any.

    Returns ``()`` when no private corpus is present (the default everywhere
    except a developer machine that has dropped samples in). Raises
    :class:`PrivateCorpusError` when a corpus *is* present but malformed.
    """
    corpus_dir = _corpus_dir()
    if corpus_dir is None:
        return ()

    manifest_path = corpus_dir / "manifest.json"
    if not manifest_path.is_file():
        raise PrivateCorpusError(f"private corpus dir {corpus_dir} exists but has no manifest.json")

    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PrivateCorpusError(f"cannot parse {manifest_path}: {exc}") from exc

    samples = raw.get("samples") if isinstance(raw, dict) else None
    if not isinstance(samples, list):
        raise PrivateCorpusError(f"{manifest_path}: top-level object must have a 'samples' list")

    seen: set[str] = set()
    return tuple(_case_from_entry(entry, corpus_dir, seen) for entry in samples)
