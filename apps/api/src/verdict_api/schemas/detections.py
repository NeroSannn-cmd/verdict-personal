"""Response envelope for ``GET /v1/detections/{sha256}`` — the IOC-pinned
detection-pack export (Fix #3 / report-page "Detection pack").

Design philosophy — two honest rule kinds
------------------------------------------
We emit two *kinds* of rule, and we are explicit about what each one is and
how far we validated it. No rule is promised to be false-positive-free — IOCs
retire, infrastructure gets re-used by benign services, and legitimate tools
use the same techniques malware does. A rule's job is to surface a candidate
for the analyst to triage, not to be an oracle.

* ``kind="ioc"`` — pinned to *concrete facts* the analysis established about
  the sample: its SHA-256 and the network indicators (URLs / domains / IPs /
  hashes) the extractor pulled out. These are EXACT-match detections, so they
  carry a **low** false-positive rate — but "low" is not "zero" (a domain on a
  shared host, a hash collision in someone's allowlist, an indicator that has
  since been sinkholed). Treat them as high-confidence, not infallible.

* ``kind="behavioral"`` — technique detections derived from what the sample
  *does* / *contains* (suspicious imports, command-line cradles, macro
  autoexec, embedded JS), mapped to MITRE ATT&CK technique IDs. These match a
  *behaviour*, so they WILL fire on the legitimate software that shares it
  (admins run PowerShell; installers schedule tasks). They are shipped to be
  **tuned**, not enforced blind — every behavioral rule says so.

Assurance level of each artifact (orthogonal to kind):

* ``compiled``    — YARA: compiled with the live ``yara-python`` engine
                    before it is offered. A rule that does not compile is
                    never returned.
* ``parsed``      — Sigma: emitted via PyYAML and round-trip-parsed +
                    structurally validated (title/logsource/detection/
                    condition + at least one selection) before return.
* ``constructed`` — Splunk SPL / Elastic KQL / Sentinel KQL: there is no
                    local compiler for these query languages, so they are
                    produced from a fixed template with every value escaped
                    for that language. **The field/schema names are a
                    starting point** — Splunk CIM, Elastic ECS, Sentinel ASIM
                    and custom data models all differ, so every constructed
                    rule carries a ``schema_note`` telling the analyst to map
                    the fields to their own stack.

Gating: this endpoint is Researcher+ only (see ``routes/detections.py``).
Rules are emitted ONLY for ``suspicious`` / ``likely_malicious`` verdicts —
a clean/unknown file has nothing to block, and emitting "block these"
artifacts for a clean file would be the trust-killer we are avoiding.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

DetectionFormat = Literal["yara", "sigma", "spl", "kql", "sentinel"]

# Assurance level of an emitted artifact — see module docstring.
ValidationLevel = Literal["compiled", "parsed", "constructed"]

# Whether a rule pins concrete IOCs or detects a behaviour/technique.
RuleKind = Literal["ioc", "behavioral"]

# Fidelity tier of a behavioral rule (IOC rules are always exact-match "high").
#   ``high`` — a combination/correlation detection (an anchor plus >=1
#              independent amplifier from the analyser's signals): deploy-grade
#              after schema mapping, low enough FP to alert on.
#   ``hunt`` — a single weak signal: a labelled THREAT-HUNTING starting point,
#              not an alerting rule. Emitted (the analyst's call) but never
#              dressed up as a high-fidelity detection.
RuleConfidence = Literal["high", "hunt"]

# Provenance of a rule's *logic* (not its IOC values):
#   ``pinned``            — our own exact-match rule built from the sample's
#                           concrete facts (the IOC rules). No external source.
#   ``reference``         — a curated, license-clean community reference rule
#                           shipped verbatim (the guaranteed floor: if anything
#                           fancier fails validation, the analyst still gets a
#                           real, vetted rule).
#   ``reference-adapted`` — the generator adapted a reference rule to this
#                           sample / target schema; it passed the same hard
#                           validator the verbatim rule would, else we fell
#                           back to ``reference``.
GenerationMethod = Literal["pinned", "reference", "reference-adapted"]


class RuleReference(BaseModel):
    """Attribution for a vendored community rule a detection derives from.

    Required wherever ``generation_method`` is ``reference`` or
    ``reference-adapted`` — the DRL-1.1 / Apache-2.0 / MIT licences we vendor
    under all mandate author + source attribution when the rule (or a match
    against it) is reproduced. Dropping this is a licence violation, so the
    builder treats a missing reference on a non-``pinned`` rule as a bug.
    """

    # Human-readable corpus the rule came from, e.g. "SigmaHQ", "Splunk ESCU",
    # "Microsoft Sentinel", "reversinglabs/reversinglabs-yara-rules".
    source: str
    # The upstream rule's title / id, preserved verbatim for traceability.
    title: str
    # Rule author(s) as named upstream (attribution requirement).
    author: str | None = None
    # Canonical URL of the source rule / rule set.
    url: str | None = None
    # SPDX licence identifier of the source rule: "DRL-1.1", "Apache-2.0", "MIT".
    license: str


class DetectionRule(BaseModel):
    """One emitted detection artifact in a single format."""

    format: DetectionFormat
    # IOC-pinned (exact-match, low-FP) vs behavioral (technique, expect tuning).
    kind: RuleKind = "ioc"
    # Human label for the UI chip / download button (e.g. "YARA").
    label: str
    # Suggested download filename, e.g. ``verdict-<sha8>.yar``.
    filename: str
    # The rule text itself.
    content: str
    # How strongly we validated this artifact before offering it.
    validation: ValidationLevel
    # How many distinct indicators/patterns this rule matches (UI subtitle).
    ioc_count: int = Field(ge=0)
    # Human breakdown of exactly what this rule covers, so the per-rule count
    # can never silently disagree with the report's IOC table. E.g.
    # "file SHA-256 + 4 URLs + 4 domains + 2 IPv4 + 3 hashes".
    coverage: str | None = None
    # MITRE ATT&CK technique IDs (behavioral rules only).
    techniques: list[str] = Field(default_factory=list)
    # Caveat that the field/schema names must be adapted to the analyst's own
    # SIEM/SOAR data model (constructed + behavioral rules).
    schema_note: str | None = None
    # Fidelity tier — "high" (alerting detection) vs "hunt" (labelled
    # threat-hunting starting point). IOC rules are always "high".
    confidence: RuleConfidence = "high"
    # Where this rule's *logic* came from (its IOC values are always the
    # sample's own facts). See ``GenerationMethod``.
    generation_method: GenerationMethod = "pinned"
    # Attribution for any community reference rule this derives from. MUST be
    # non-empty when ``generation_method`` is "reference"/"reference-adapted".
    references: list[RuleReference] = Field(default_factory=list)


class ObservedTechnique(BaseModel):
    """One MITRE ATT&CK technique the marker scan observed in the sample.

    Distinct from :class:`DetectionRule`: an observed technique is the *finding*
    ("this sample exhibits LD_PRELOAD hijacking"), whereas a behavioral rule is a
    deployable artifact we could only emit if a vetted community rule for that
    technique exists in the vendored corpus. We surface every observed technique
    — even those with ``has_reference_rule=False`` — so the analyst sees the full
    behavioural picture and an honest indicator of where no turnkey SIEM rule is
    available yet (rather than the technique silently vanishing).
    """

    technique: str = Field(pattern=r"^T1\d{3}(?:\.\d{3})?$")
    name: str
    # The catalogue literals (never the file's bytes) that matched — provenance.
    markers: list[str] = Field(default_factory=list)
    # True when at least one vendored, attributed reference rule was emitted for
    # this technique; False = observed-only advisory (no community rule vendored).
    has_reference_rule: bool = False


class DetectionPack(BaseModel):
    """Top-level response for ``GET /v1/detections/{sha256}``.

    ``available=False`` with an empty ``rules`` list is a legitimate 200
    response — it means "we have this analysis, but its verdict doesn't
    warrant detection rules" (clean/unknown), with ``reason`` explaining.
    The web layer renders that as an informational panel, not an error.
    """

    sha256: str = Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")
    verdict: str | None = None
    available: bool = False
    reason: str | None = None
    generated_utc: datetime
    # Per-bucket IOC counts that fed the pack (for transparency in the UI).
    ioc_counts: dict[str, int] = Field(default_factory=dict)
    rules: list[DetectionRule] = Field(default_factory=list)
    # Every ATT&CK technique the marker scan observed, each flagged with whether
    # a deployable reference rule was emitted. Lets the UI always render the
    # behavioural section with an honest "no rule vendored yet" indicator.
    observed_techniques: list[ObservedTechnique] = Field(default_factory=list)
