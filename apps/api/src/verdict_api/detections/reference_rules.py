"""Reference-grounded behavioral detection rules (v3).

v2 behavioral rules were flat single-token ``any of them`` matches over a fixed
catalogue: broad coverage, but noisy — a rule that fires on *any one* of
``certutil`` / ``rundll32`` / ``schtasks`` produces more false positives than
true ones. v3 replaces that with REAL, battle-tested community rules selected
**deterministically** by the MITRE ATT&CK technique the sample actually
exhibits (the marker scan in :mod:`~verdict_api.detections.build` decides which
techniques; this module turns those into rules). Every emitted rule is:

* **verbatim** from the vendored, license-clean corpus — no LLM authoring, so a
  rule can only ever be a real one a human reviewed and pinned (content hash in
  ``index.json``; the loader refuses drift);
* **attributed** to its upstream author / source / licence — the DRL-1.1 /
  Apache-2.0 / MIT licences we redistribute under *require* this, so a missing
  attribution on a non-``pinned`` rule is treated as a bug, never shipped;
* **confidence-tiered** — ``high`` (combination logic, deploy-grade after schema
  mapping) vs ``hunt`` (a single weak signal: a labelled threat-hunting lead,
  emitted but never dressed up as an alerting rule). The tier is inherited from
  the upstream rule's own severity, decided at curation time;
* **validated** to its per-format assurance level before inclusion (Sigma must
  parse + be structurally valid; YARA must compile; SPL/Sentinel are vendored,
  hash-pinned community rules carried as ``constructed``).

Elastic is the one derived format. We vendor **no** Elastic content (its
detection-rules repo is Elastic License v2, whose managed-service restriction is
a condition this project does not take on), so an Elastic KQL rule is *derived* from a
matched Sigma reference — but **only** for the subset we can translate
faithfully (a single ``selection`` with simple field modifiers). Anything with
boolean ``condition`` logic (``not``/``all of``/``1 of``), ``base64offset``,
regex, CIDR, or values needing fragile escaping is **skipped** (fail-closed) —
we never emit a possibly-inverted detection. This is the ``reference-adapted``
generation method: it carries the Sigma rule's attribution and, by construction,
can only be a faithful narrowing of it.
"""

from __future__ import annotations

import logging

from verdict_api.detections.reference import ReferenceEntry, references_for
from verdict_api.detections.validate import validate_sigma, validate_yara
from verdict_api.schemas.detections import DetectionRule, RuleReference

logger = logging.getLogger("verdict.detections.reference_rules")

# Bound the behavioral section: a sample touching many techniques must not
# balloon the pack. Sorted-deterministic truncation (references_for is ordered).
_MAX_REFERENCE_RULES = 48

# Per-format emission metadata: (DetectionFormat, ValidationLevel, ext, label).
_FORMAT_META: dict[str, tuple[str, str, str, str]] = {
    "sigma": ("sigma", "parsed", ".sigma.yml", "Sigma"),
    "spl": ("spl", "constructed", ".spl", "Splunk SPL"),
    "sentinel": ("sentinel", "constructed", ".sentinel.kql", "Sentinel KQL"),
    "yara": ("yara", "compiled", ".yar", "YARA"),
}

_SCHEMA_NOTE = (
    "Field/schema names are a starting point, not gospel — map them to your "
    "own SIEM/SOAR data model (Splunk CIM, Elastic ECS, Microsoft Sentinel "
    "ASIM, or a custom schema) before you deploy this rule."
)


def _note_for(entry: ReferenceEntry) -> str:
    """Confidence-appropriate caveat + attribution line for a reference rule."""
    attrib = f"{entry.source} community rule ({entry.license})"
    if entry.confidence == "hunt":
        return (
            f"Threat-HUNTING lead from a vetted {attrib}: a single weak signal, "
            f"not an alerting rule — benign software also trips it. Use it as a "
            f"hunt starting point and corroborate before escalating. " + _SCHEMA_NOTE
        )
    return (
        f"Vetted {attrib} with combination logic — deploy-grade after you map "
        f"its fields to your schema, but tune to your environment first: benign "
        f"software can share the behaviour. " + _SCHEMA_NOTE
    )


def _slug(entry: ReferenceEntry) -> str:
    """Filename-safe stem derived from the rule title, e.g.
    ``PowerShell Base64 Encoded IEX Cmdlet`` -> ``powershell_base64_encoded_iex_cmdlet``."""
    stem = "".join(c if c.isalnum() else "_" for c in entry.title.lower())
    stem = "_".join(p for p in stem.split("_") if p)  # collapse runs of separators
    return stem[:60] or entry.format


def _unique_name(
    sha8: str, stem: str, technique: str, ext: str, seen: set[str]
) -> str:
    """A download filename unique within one pack, disambiguating by technique
    if two references share a title-derived stem + extension."""
    name = f"verdict-{sha8}-{stem}{ext}"
    if name in seen:
        tech_slug = technique.lower().replace(".", "_")
        name = f"verdict-{sha8}-{tech_slug}-{stem}{ext}"
    seen.add(name)
    return name


def _rule_reference(entry: ReferenceEntry) -> RuleReference:
    return RuleReference(
        source=entry.source,
        title=entry.title,
        author=entry.author,
        url=entry.url,
        license=entry.license,
    )


def _coverage(entry: ReferenceEntry) -> str:
    name = entry.technique_name or entry.technique
    return f"{entry.technique} {name} — {entry.source} reference ({entry.license})"


# Comment syntax per VERBATIM format, so attribution can be embedded into the
# downloaded file itself (not just the UI). The four verbatim formats we ship
# are all comment-tolerant: Sigma / SPL-detection / Sentinel are YAML (``#``);
# YARA takes a ``/* */`` block. (Derived Elastic KQL is deliberately excluded —
# KQL has no comment syntax and must stay copy-pasteable, and a derived query
# isn't a verbatim redistribution of upstream text anyway.)
_COMMENT_STYLE: dict[str, str] = {
    "sigma": "#",
    "spl": "#",  # our SPL corpus is security_content YAML — '#' is a YAML comment
    "sentinel": "#",
    "yara": "block",
}


def _with_attribution(entry: ReferenceEntry) -> str:
    """The vendored rule body prefixed with a format-appropriate attribution
    comment, so the licence's attribution requirement travels with every
    downloaded file. Validation-safe: YAML formats use ``#``, YARA a ``/* */``
    block — neither changes the rule's parsed/compiled meaning."""
    lines = [f'Source: {entry.source} — "{entry.title}"']
    if entry.author:
        lines.append(f"Author: {entry.author}")
    lines.append(f"License: {entry.license}")
    if entry.url:
        lines.append(f"Upstream: {entry.url}")
    lines.append(
        "Redistributed by Verdict under the licence above; "
        "keep this attribution."
    )
    style = _COMMENT_STYLE.get(entry.format, "#")
    if style == "block":
        body = "\n".join(f" * {ln}" for ln in lines)
        header = f"/*\n{body}\n */\n\n"
    else:
        header = "\n".join(f"{style} {ln}" for ln in lines) + "\n\n"
    return header + entry.content


# --------------------------------------------------------------------------- #
# Elastic-from-Sigma: faithful, fail-closed translation of the safe subset     #
# --------------------------------------------------------------------------- #
#
# We translate ONLY a single-``selection`` Sigma rule whose ``condition`` is
# exactly that selection's name. Field-map keys we don't know, modifiers we
# can't express exactly, and values that would need fragile KQL escaping all
# cause the whole translation to bail (return None) — a partial or guessed
# translation is worse than none, so we never ship one.

# Sigma field -> Elastic Common Schema (ECS) field.
_ECS_FIELD_MAP: dict[str, str] = {
    "CommandLine": "process.command_line",
    "Image": "process.executable",
    "OriginalFileName": "process.pe.original_file_name",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "ProcessName": "process.name",
    "TargetFilename": "file.path",
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
}

# Modifiers we can translate exactly. Anything else (base64offset, re, cidr,
# windash, expand, all-but-the-trailing-`all`, ...) bails the whole rule.
_SUPPORTED_MODS: frozenset[str] = frozenset({"contains", "startswith", "endswith"})

# Characters that would change KQL parse meaning if they appeared raw in a
# value. We escape backslash (paths need it); anything else here bails the rule
# rather than risk a malformed or semantically-shifted query.
_KQL_FORBIDDEN: frozenset[str] = frozenset('"(){}[]:<>~^*?')


def _kql_term(value: object, mod: str | None) -> str | None:
    """One KQL value term for a Sigma value under modifier ``mod``.

    Returns the term (e.g. ``*certutil*``) or ``None`` if the value can't be
    expressed faithfully — in which case the caller bails the whole rule.
    """
    if isinstance(value, bool):  # bool is an int subclass — reject explicitly
        return None
    if isinstance(value, (int, float)):
        value = str(value)
    if not isinstance(value, str):
        return None
    if not value:
        return None
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        return None
    if any(c in _KQL_FORBIDDEN for c in value):
        return None
    esc = value.replace("\\", "\\\\")
    if mod in ("contains", "startswith", "endswith"):
        # A wildcard term containing a space is ambiguous in KQL — bail.
        if " " in value:
            return None
        if mod == "contains":
            return f"*{esc}*"
        if mod == "startswith":
            return f"{esc}*"
        return f"*{esc}"  # endswith
    # Exact match: quote when it contains a space.
    return f'"{esc}"' if " " in value else esc


def _kql_field_clause(field_spec: str, value: object) -> str | None:
    """Translate one ``Field|mod...: value`` entry to a KQL clause, or None."""
    parts = field_spec.split("|")
    field = parts[0]
    mods = parts[1:]
    ecs = _ECS_FIELD_MAP.get(field)
    if ecs is None:
        return None

    # `|all` (AND across a value list) may appear only as the trailing modifier.
    conj = " or "
    if mods and mods[-1] == "all":
        conj = " and "
        mods = mods[:-1]
    if len(mods) > 1:
        return None  # we only support a single value-modifier
    mod = mods[0] if mods else None
    if mod is not None and mod not in _SUPPORTED_MODS:
        return None

    values = value if isinstance(value, list) else [value]
    if not values:
        return None
    terms: list[str] = []
    for v in values:
        t = _kql_term(v, mod)
        if t is None:
            return None
        terms.append(t)
    if len(terms) == 1:
        return f"{ecs}:{terms[0]}"
    return f"{ecs}:({conj.join(terms)})"


def sigma_to_kql(sigma_yaml: str) -> str | None:
    """Faithfully translate a single-``selection`` Sigma rule to Elastic KQL.

    Returns the KQL query, or ``None`` for any rule outside the safe subset
    (multiple selections, boolean ``condition`` logic, unknown fields,
    unsupported modifiers, or values needing fragile escaping). Never raises.
    """
    try:
        import yaml  # type: ignore[import-untyped]
    except Exception:  # noqa: BLE001
        return None
    try:
        docs = [d for d in yaml.safe_load_all(sigma_yaml) if isinstance(d, dict)]
    except Exception:  # noqa: BLE001 — yaml.YAMLError
        return None
    if len(docs) != 1:
        return None  # rule collections aren't a single translatable rule
    detection = docs[0].get("detection")
    if not isinstance(detection, dict):
        return None

    condition = detection.get("condition")
    sel_keys = [k for k in detection if k != "condition"]
    if len(sel_keys) != 1 or not isinstance(condition, str):
        return None
    sel_name = sel_keys[0]
    if condition.strip() != sel_name:
        return None  # any boolean/quantifier condition -> bail

    selection = detection[sel_name]
    if not isinstance(selection, dict) or not selection:
        # A list-form selection ("keywords") or empty selection -> bail.
        return None

    clauses: list[str] = []
    for field_spec, value in selection.items():
        if not isinstance(field_spec, str):
            return None
        clause = _kql_field_clause(field_spec, value)
        if clause is None:
            return None
        clauses.append(clause)
    if not clauses:
        return None
    # Map semantics: every key in a selection is AND-ed together.
    return " and ".join(clauses) + "\n"


# --------------------------------------------------------------------------- #
# Top-level: technique ids -> attributed, tiered DetectionRules                #
# --------------------------------------------------------------------------- #


def techniques_with_reference_rules(
    technique_ids: frozenset[str] | set[str],
) -> frozenset[str]:
    """Subset of ``technique_ids`` that have at least one vendored reference rule.

    Pure corpus lookup (no LLM, no I/O beyond the cached load). Used to tell an
    *observed* technique apart from one we can actually emit a deployable rule
    for, so the detection pack can flag the gap honestly. Returned ids are
    upper-cased to match the corpus' canonical form.
    """
    return frozenset(e.technique.upper() for e in references_for(technique_ids))


def behavioral_reference_rules(
    technique_ids: frozenset[str] | set[str],
    *,
    sha8: str,
    max_rules: int = _MAX_REFERENCE_RULES,
) -> list[DetectionRule]:
    """All vendored reference rules for ``technique_ids``, as DetectionRules.

    Deterministic: pure corpus lookup (no LLM), validated per format, attributed
    + confidence-tiered. For each Sigma reference we additionally try to derive
    an Elastic KQL rule (fail-closed). Bounded by ``max_rules``.
    """
    out: list[DetectionRule] = []
    seen_filenames: set[str] = set()

    for entry in references_for(technique_ids):
        if len(out) >= max_rules:
            break
        meta = _FORMAT_META.get(entry.format)
        if meta is None:
            logger.error(
                "detections.reference_rules: unknown format %r for %r — skipping",
                entry.format, entry.title,
            )
            continue
        fmt, validation, ext, label = meta

        # Per-format validation gate — never offer a rule we couldn't verify.
        if entry.format == "sigma":
            if not validate_sigma(entry.content):
                logger.error(
                    "detections.reference_rules: vendored Sigma failed validation "
                    "(%r) — skipping", entry.title,
                )
                continue
        elif entry.format == "yara":
            ok = validate_yara(entry.content)
            if ok is not True:
                # None = engine absent (can't validate -> don't offer);
                # False = corrupt vendored rule. Either way, skip.
                logger.info(
                    "detections.reference_rules: YARA reference not offered (%r, "
                    "validate=%s)", entry.title, ok,
                )
                continue

        stem = _slug(entry)
        filename = _unique_name(sha8, stem, entry.technique, ext, seen_filenames)

        ref = _rule_reference(entry)
        out.append(
            DetectionRule(
                format=fmt,  # type: ignore[arg-type]
                kind="behavioral",
                label=f"{label} ({entry.confidence})",
                filename=filename,
                content=_with_attribution(entry),
                validation=validation,  # type: ignore[arg-type]
                ioc_count=1,
                coverage=_coverage(entry),
                techniques=[entry.technique],
                schema_note=_note_for(entry),
                confidence=entry.confidence,  # type: ignore[arg-type]
                generation_method="reference",
                references=[ref],
            )
        )

        # Elastic-from-Sigma: derive a KQL rule from a Sigma reference, fail-closed.
        if entry.format == "sigma" and len(out) < max_rules:
            kql = sigma_to_kql(entry.content)
            if kql:
                kql_name = _unique_name(sha8, stem, entry.technique, ".kql", seen_filenames)
                out.append(
                    DetectionRule(
                        format="kql",
                        kind="behavioral",
                        label=f"Elastic KQL ({entry.confidence})",
                        filename=kql_name,
                        content=kql,
                        validation="constructed",
                        ioc_count=1,
                        coverage=_coverage(entry) + " — derived (Elastic KQL)",
                        techniques=[entry.technique],
                        schema_note=(
                            "Elastic KQL derived from the matched Sigma reference "
                            "(we vendor no Elastic-licensed content). " + _note_for(entry)
                        ),
                        confidence=entry.confidence,  # type: ignore[arg-type]
                        generation_method="reference-adapted",
                        references=[ref],
                    )
                )

    return out
