"""Vendored, license-clean detection-rule reference corpus + its loader.

Verdict's detection-pack generator does **not** author behavioral rules from
nothing — an LLM can't be trusted to produce a deployable SIEM rule unaided.
Instead it grounds every behavioral rule on a real, battle-tested community
rule selected by MITRE ATT&CK technique. This package holds that curated
corpus (one file per upstream rule, verbatim) plus the loader that maps a
detected technique to its references.

Licensing — this is load-bearing, not decoration
-------------------------------------------------
Every rule we vendor is redistributed under a permissive licence that allows
commercial redistribution **with author attribution**:

* ``DRL-1.1``   — SigmaHQ rules (Detection Rule License 1.1) and Neo23x0's
                  signature-base YARA rules (also DRL-1.1).
* ``Apache-2.0``— Splunk Security Content (ESCU).
* ``MIT``       — Microsoft Sentinel (Azure/Azure-Sentinel) and ReversingLabs
                  YARA rules (reversinglabs/reversinglabs-yara-rules).

YARA references are sourced from ReversingLabs' MIT-licensed rule set and
Neo23x0/signature-base's DRL-1.1 rule set (malware-family signatures). Elastic's
``detection-rules`` repo is
**Elastic License v2**, whose managed-service restriction does not fit
redistribution under this project's terms — so we vendor **no** Elastic content and derive
Elastic KQL/EQL output from the matched Sigma reference instead.

``ALLOWED_LICENSES`` is the allowlist. ``load_references`` refuses any index
entry outside it (fail-loud), and ``tests/test_detections_reference.py``
asserts the same so a non-permissive rule can never reach a release build.
The author/source/url/licence of every entry is propagated onto the emitted
:class:`~verdict_api.schemas.detections.DetectionRule` as a
:class:`~verdict_api.schemas.detections.RuleReference` — dropping attribution
would breach the very licences that let us ship the rule.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

logger = logging.getLogger("verdict.detections.reference")

_REFERENCE_DIR = Path(__file__).resolve().parent
_INDEX_PATH = _REFERENCE_DIR / "index.json"

# Permissive licences that allow commercial redistribution with attribution.
# NOTHING outside this set may ship. (Elastic License v2 is deliberately absent.)
ALLOWED_LICENSES: frozenset[str] = frozenset({"DRL-1.1", "Apache-2.0", "MIT"})

# Formats we vendor references for. Elastic ("kql") is intentionally excluded —
# its output is derived from the Sigma reference, never vendored.
_VENDORED_FORMATS: frozenset[str] = frozenset({"sigma", "spl", "sentinel", "yara"})

# Confidence tiers a reference may declare (mirrors schemas.detections).
_VALID_CONFIDENCE: frozenset[str] = frozenset({"high", "hunt"})


@dataclass(frozen=True)
class ReferenceEntry:
    """One vendored upstream rule, with its attribution + verbatim content."""

    technique: str          # MITRE ATT&CK id, e.g. "T1059.001"
    technique_name: str     # human name, e.g. "PowerShell"
    format: str             # one of _VENDORED_FORMATS
    confidence: str         # "high" | "hunt"
    source: str             # corpus, e.g. "SigmaHQ", "Splunk ESCU", "Sentinel"
    title: str              # upstream rule title
    author: str | None      # upstream author(s) — attribution
    url: str | None         # canonical (human) source URL — attribution
    license: str            # SPDX id in ALLOWED_LICENSES
    content: str            # the rule text, verbatim
    upstream_id: str = ""   # the rule's own id, where the source has one


def _load_raw() -> list[dict[str, object]]:
    try:
        data = json.loads(_INDEX_PATH.read_text(encoding="utf-8"))
    except FileNotFoundError:
        logger.error("detections.reference: index.json missing at %s", _INDEX_PATH)
        return []
    except json.JSONDecodeError as e:
        logger.error("detections.reference: index.json is not valid JSON (%s)", e)
        return []
    refs = data.get("references", [])
    return refs if isinstance(refs, list) else []


@lru_cache(maxsize=1)
def load_references() -> tuple[ReferenceEntry, ...]:
    """Load + validate the vendored corpus once.

    Every entry is checked: licence in ``ALLOWED_LICENSES``, format vendored,
    confidence valid, and the referenced file present + non-empty. An entry
    failing ANY check is skipped with an error log — never silently shipped,
    never fatal to the whole pack. Cached for the process lifetime.
    """
    out: list[ReferenceEntry] = []
    for raw in _load_raw():
        if not isinstance(raw, dict):
            continue
        # Quarantined entries (upstream gone / relicensed, flagged by the sync
        # tool) are kept in the index for the audit trail but never shipped.
        if raw.get("quarantined"):
            logger.info(
                "detections.reference: skip %r — quarantined (%s)",
                raw.get("file"), raw.get("quarantined"),
            )
            continue
        lic = str(raw.get("license", ""))
        fmt = str(raw.get("format", ""))
        conf = str(raw.get("confidence", "high"))
        rel = str(raw.get("file", ""))
        tech = str(raw.get("technique", ""))
        if lic not in ALLOWED_LICENSES:
            logger.error(
                "detections.reference: REFUSING %r — licence %r not in allowlist",
                rel, lic,
            )
            continue
        if fmt not in _VENDORED_FORMATS:
            logger.error("detections.reference: skip %r — bad format %r", rel, fmt)
            continue
        if conf not in _VALID_CONFIDENCE:
            logger.error("detections.reference: skip %r — bad confidence %r", rel, conf)
            continue
        if not tech.startswith("T"):
            logger.error("detections.reference: skip %r — bad technique %r", rel, tech)
            continue
        # Normalise Windows-style separators before resolving so the guard is
        # platform-independent. On Linux a backslash is a literal filename char,
        # so a value like ``..\..\..\x`` would otherwise resolve to one in-corpus
        # component and slip past containment — yet the same index.json traverses
        # on Windows. Fold ``\`` to ``/`` so such a value is rejected everywhere.
        rel = rel.replace("\\", "/")
        path = (_REFERENCE_DIR / rel).resolve()
        # Path-traversal guard: vendored files must live under the corpus dir.
        if _REFERENCE_DIR not in path.parents:
            logger.error("detections.reference: skip %r — escapes corpus dir", rel)
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except OSError as e:
            logger.error("detections.reference: skip %r — unreadable (%s)", rel, e)
            continue
        if not content.strip():
            logger.error("detections.reference: skip %r — empty file", rel)
            continue
        # Integrity / provenance: if the index pins a content hash, the vendored
        # file MUST match it. A mismatch means the file drifted from what was
        # reviewed + pinned (tamper, bad merge, or an un-reviewed upstream pull)
        # — refuse it rather than ship unverified detection logic. Unpinned
        # entries load (bootstrap), and `sync_references.py --verify` flags them.
        expected_hash = str(raw.get("content_sha256", ""))
        if expected_hash:
            actual_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
            if actual_hash != expected_hash:
                logger.error(
                    "detections.reference: REFUSING %r — content hash mismatch "
                    "(vendored file drifted from index pin)", rel,
                )
                continue
        out.append(
            ReferenceEntry(
                technique=tech,
                technique_name=str(raw.get("technique_name", "")),
                format=fmt,
                confidence=conf,
                source=str(raw.get("source", "")),
                title=str(raw.get("title", "")),
                author=(str(raw["author"]) if raw.get("author") else None),
                url=(str(raw["url"]) if raw.get("url") else None),
                license=lic,
                content=content,
                upstream_id=str(raw.get("upstream_id", "")),
            )
        )
    return tuple(out)


def references_for(
    technique_ids: frozenset[str] | set[str],
    *,
    fmt: str | None = None,
) -> list[ReferenceEntry]:
    """All vendored references whose technique is in ``technique_ids``.

    Pure lookup — no LLM, no fuzzy matching, so a reference can only attach to
    a technique the analyser actually observed. Optionally filter to one
    ``fmt``. Deterministic order: technique id, then source.
    """
    wanted = {t.upper() for t in technique_ids}
    hits = [
        r
        for r in load_references()
        if r.technique.upper() in wanted and (fmt is None or r.format == fmt)
    ]
    return sorted(hits, key=lambda r: (r.technique, r.source, r.title))
