"""Reconcile enrichment-derived indicators into a single structured list.

Closes the report/IOC-section inconsistency QA caught 2026-06-26: the LLM
narrative could cite "related hashes / C2 domains" pulled from reputation + CTI
*pivots*, while the structured "Indicators of compromise" section
(:class:`IocBundle`) only listed IOCs extracted from the sample's OWN bytes. Two
pipelines that never reconciled — a reader saw indicators in prose with no
structured home, and the IOC section appeared to disagree with the report.

This module is the reconciliation step. It walks the enrichment outputs
(``cti_hits`` from the curated CTI feed + ``ioc_reputation`` from the
community free-tier feeds) and emits one :class:`RelatedIndicator` per distinct
enrichment-derived indicator that is NOT already in the sample's own
``extracted`` :class:`IocBundle`. After this runs, every indicator the narrative
could cite has a structured home: either in ``iocs`` (sample-extracted) or in
``related_indicators`` (enrichment-derived). The report layer renders the two in
clearly-separated sections.

Design — pure, deterministic, advisory:

- **No external calls, never raises.** Operates only on already-built models.
  Empty inputs → empty list. A presentational reconciliation miss must never
  500 a scan.
- **Deduped by (value, indicator_type).** The same indicator can surface from
  several feeds (a ThreatFox CTI hit + an OTX reputation pulse on one hash). We
  keep the FIRST occurrence; CTI is iterated first so a curated provenance wins
  over a community one for the same indicator.
- **Excludes the sample's own bytes.** Anything already in ``extracted`` is a
  file IOC, not a "related" one — it has a home in ``iocs`` already.
- **Excludes the sample's own sha256.** A reputation/CTI hit on the file's OWN
  hash IS the file, not a related indicator. This was the SteamSetup.exe
  false-positive shape (an OTX pulse on Steam's legit installer hash); surfacing
  it as a "related malicious hash" would re-create that confusion. Caller passes
  ``self_sha256`` so we can drop it.

Provenance mapping:

- ``origin``       — ``"cti"`` for a :class:`CtiHit`, ``"reputation"`` for an
  :class:`IocReputation`.
- ``source_trust`` — CTI is the curated first-party feed → always ``"curated"``;
  a reputation hit carries its own ``source_trust`` (``"community"`` for all
  current OSINT feeds), passed through verbatim.
- ``label``        — a short human-readable provenance string, e.g.
  ``"ThreatFox: Emotet C2 (curated)"`` or ``"OTX: community pulse (advisory)"``.
- ``malware_family`` — carried through from whichever feed named it, where
  available.
"""

from __future__ import annotations

from verdict_api.schemas.analysis import (
    CtiHit,
    IocBundle,
    IocReputation,
    RelatedIndicator,
)

# Defence-in-depth bound on the emitted list. The same protection the rest of
# the envelope carries: a sample whose enrichment fans out into hundreds of
# pivoted indicators can't bloat the JSON response or the report render. The
# real feeds are already bounded upstream; this is belt-and-braces.
_MAX_RELATED = 128


def _bundle_values(extracted: IocBundle) -> set[str]:
    """Every IOC value the sample's own bytes produced, lowercased.

    Matching is case-insensitive so a CTI hit on ``EVIL.COM`` is recognised as
    "already extracted" even if the sample emitted ``evil.com``. Hashes and IPs
    are already canonical-cased upstream; lowercasing is a no-op for them and
    the right call for domains/URLs/emails.
    """
    values: set[str] = set()
    for bucket in (
        extracted.ipv4,
        extracted.ipv6,
        extracted.domains,
        extracted.urls,
        extracted.hashes,
        extracted.emails,
    ):
        for v in bucket:
            if v:
                values.add(v.lower())
    return values


def build_related_indicators(
    cti_hits: list[CtiHit],
    ioc_reputation: list[IocReputation],
    extracted: IocBundle,
    self_sha256: str | None = None,
) -> list[RelatedIndicator]:
    """Collect enrichment-derived indicators not in the sample's own bytes.

    Pure + deterministic. Walks ``cti_hits`` (curated) then ``ioc_reputation``
    (community), emitting one :class:`RelatedIndicator` per distinct indicator
    that is NOT already in ``extracted`` and is NOT the sample's own
    ``self_sha256``. Deduped by ``(value, indicator_type)``, first occurrence
    wins (CTI iterated first so curated provenance beats community for the same
    indicator). Never raises; empty inputs → empty list.

    Args:
        cti_hits: Curated curated CTI feed matches (``AnalysisResult.cti_hits``).
        ioc_reputation: Community free-tier reputation hits
            (``AnalysisResult.ioc_reputation``).
        extracted: The sample's OWN extracted IOCs (``AnalysisResult.iocs``).
        self_sha256: The sample's own sha256, excluded as "the file itself".

    Returns:
        Deduped list of enrichment-derived indicators, capped at ``_MAX_RELATED``.
    """
    already = _bundle_values(extracted)
    self_hash = self_sha256.lower() if self_sha256 else None

    out: list[RelatedIndicator] = []
    # (lowercased value, indicator_type) → already emitted. Type is part of the
    # key so e.g. a value that is both a domain and a URL substring isn't
    # collapsed; in practice (value, type) is the natural identity of an IOC.
    seen: set[tuple[str, str]] = set()

    def _consider(
        value: str | None,
        indicator_type: str | None,
        origin: str,
        source_trust: str,
        label: str | None,
        malware_family: str | None,
    ) -> None:
        if not value or not indicator_type:
            return
        vlow = value.lower()
        # The file itself is not a "related" indicator.
        if self_hash is not None and vlow == self_hash:
            return
        # Already has a structured home in the sample's own IOC bundle.
        if vlow in already:
            return
        key = (vlow, indicator_type)
        if key in seen:
            return
        if len(out) >= _MAX_RELATED:
            return
        seen.add(key)
        out.append(
            RelatedIndicator(
                value=value,
                indicator_type=indicator_type,
                origin=origin,  # type: ignore[arg-type]  # Literal-checked by pydantic
                source_trust=source_trust,  # type: ignore[arg-type]
                label=label,
                malware_family=malware_family,
            )
        )

    # CTI first — curated provenance wins on a (value, type) collision.
    for hit in cti_hits:
        bits: list[str] = []
        if hit.source:
            bits.append(str(hit.source))
        if hit.malware_family:
            bits.append(hit.malware_family)
        elif hit.attack_type:
            bits.append(hit.attack_type)
        detail = ": ".join(bits) if bits else "CTI feed match"
        label = f"{detail} (curated)"
        _consider(
            value=hit.value,
            indicator_type=hit.ioc_type,
            origin="cti",
            source_trust="curated",
            label=label[:200],
            malware_family=hit.malware_family,
        )

    # Reputation second — community provenance, only when the feed actually had
    # a record (``found``). A "no record" reputation entry is not an indicator.
    for rep in ioc_reputation:
        if not rep.found:
            continue
        family = rep.malware[0] if rep.malware else None
        detail = rep.label or f"{rep.source} reputation hit"
        label = f"{detail} (advisory)"
        _consider(
            value=rep.value,
            indicator_type=rep.ioc_type,
            origin="reputation",
            source_trust=rep.source_trust,
            label=label[:200],
            malware_family=family,
        )

    return out
