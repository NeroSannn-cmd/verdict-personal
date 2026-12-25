"""Per-IOC descriptors — the "what it is / what it's used for" surface.

This is the product's core value-add: every extracted indicator is *classified
and explained*, not just listed. An analyst should never have to ask "what is
``198.51.100.5`` and why is it here" — the descriptor answers that inline.

Design: **deterministic-first, near-zero cost.** Every IOC gets a descriptor
with no LLM call, built from four signal sources in priority order:

1. **Known OS artifact** (:func:`os_artifact_description`) — a recognised
   library / loader / system process gets its precise descriptor
   (``libc.so`` → "GNU/Linux C standard library …"). This mostly catches the
   rare *bare* ``foo.so`` that is genuinely ambiguous with a Somali domain and
   survives the IOC-extraction filter, plus any artifact name that legitimately
   reaches the IOC soup.
2. **CTI feed context** — if the value matched the local CTI feed, fold the
   malware family / attack type / tags into the descriptor so the indicator is
   explained by *threat* context ("IPv4 address — CTI-linked to Emotet C2").
3. **Self-evaluated context** — the same per-IOC context the triage layer
   computes (:func:`enrichment.ioc_extract.classify_ioc_contexts`:
   ``malware`` / ``contact`` / ``neutral``) reconciled back into the descriptor
   so the analyst sees *why* the system weighted an indicator. A bare IP that
   sat next to "beacon"/"exfil" in the sample's strings reads "IPv4 network
   address — observed in malware-operational context", not just "IPv4 network
   address". This is the structured judgment the LLM prompt used but that the
   dashboard previously never saw. Only ``malware``/``contact`` add text;
   ``neutral`` falls through to the plain baseline.
4. **Type-generic baseline** — every remaining IOC still gets a plain-language
   descriptor of its *kind* (IPv4 address, domain name, SHA-256 file hash, …),
   so the contract "every IOC is classified" holds with no gaps.

The output is a flat ``{value: descriptor}`` map keyed by the *lowercased* IOC
value (extraction already lowercases every category except URLs; we lowercase
the key here too so lookups are case-insensitive and stable). It is advisory /
presentational only — it never changes a verdict and never gates anything.
"""

from __future__ import annotations

from verdict_api.enrichment._os_artifacts import os_artifact_description
from verdict_api.schemas.analysis import CtiHit, IocBundle

# Type-generic baselines. Plain language, analyst-facing, no jargon the UI would
# have to footnote. Kept short — the descriptor sits inline next to the value.
_TYPE_BASELINE: dict[str, str] = {
    "ipv4": "IPv4 network address",
    "ipv6": "IPv6 network address",
    "domain": "Domain name (DNS)",
    "url": "URL / web request target",
    "email": "Email address",
}

# Hash kind by hex length — MD5/SHA-1/SHA-256 are the three the extractor emits.
_HASH_BY_LEN: dict[int, str] = {
    32: "MD5 file hash",
    40: "SHA-1 file hash",
    64: "SHA-256 file hash",
}


def _hash_descriptor(value: str) -> str:
    """Descriptor for a hash IOC, naming the algorithm by digest length."""
    return _HASH_BY_LEN.get(len(value), "File hash")


# Self-evaluated context → descriptor suffix. Keys mirror
# ``classify_ioc_contexts`` output. ``neutral`` is intentionally absent — it
# carries no signal worth surfacing, so those IOCs keep the plain baseline.
_CONTEXT_SUFFIX: dict[str, str] = {
    "malware": " — observed in malware-operational context (C2/beacon/exfil terms nearby)",
    "contact": " — observed in contact-information context",
}


def _context_descriptor(base: str, context: str) -> str:
    """Augment a baseline descriptor with the self-evaluated IOC context.

    ``context`` is one of ``malware``/``contact``/``neutral`` (anything else is
    treated as no-signal). Only ``malware``/``contact`` append text; everything
    else returns ``base`` unchanged so the plain baseline holds.
    """
    suffix = _CONTEXT_SUFFIX.get(context)
    return f"{base}{suffix}" if suffix else base


def _cti_descriptor(base: str, hit: CtiHit) -> str:
    """Augment a baseline descriptor with CTI threat context.

    ``base`` is the type-generic phrase ("IPv4 network address"); we append the
    threat framing the feed gives us. Confidence is included so the analyst can
    weight it. Example output:
    ``IPv4 network address — CTI-linked to Emotet (C2), high confidence``.
    """
    bits: list[str] = []
    if hit.malware_family:
        fam = hit.malware_family.strip()
        if hit.attack_type:
            bits.append(f"{fam} ({hit.attack_type.strip()})")
        else:
            bits.append(fam)
    elif hit.attack_type:
        bits.append(hit.attack_type.strip())
    elif hit.tags:
        bits.append(", ".join(t.strip() for t in hit.tags[:3] if t.strip()))

    # A bare CTI hit with no family/type/tags still means "known-bad".
    link = f"CTI-linked to {bits[0]}" if bits else "matched the threat-intel feed"

    conf = (hit.confidence or "").strip().lower()
    suffix = f", {conf} confidence" if conf else ""
    return f"{base} — {link}{suffix}"


def describe_iocs(
    bundle: IocBundle,
    cti_hits: list[CtiHit] | None = None,
    contexts: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a ``{value: descriptor}`` map covering every IOC in ``bundle``.

    Deterministic and side-effect-free. Every value in the bundle appears in the
    returned map exactly once, keyed lowercased (URLs keep their case in the
    value list but are keyed lowercased here for stable lookup). Priority per
    value: known-OS-artifact > CTI-context > self-evaluated-context >
    type-generic baseline.

    ``contexts`` is the ``{value: "malware"|"contact"|"neutral"}`` map produced
    by :func:`enrichment.ioc_extract.classify_ioc_contexts`. It is optional and
    keyed by the raw IOC value; we look it up case-insensitively. When absent or
    ``neutral``, descriptors fall through to the plain baseline — so a caller
    that doesn't compute contexts gets the exact pre-reconciliation behaviour.
    """
    # Index CTI hits by lowercased value for O(1) lookup. Last write wins; a
    # value rarely has two hits and either is an acceptable descriptor source.
    cti_by_value: dict[str, CtiHit] = {}
    for hit in cti_hits or []:
        if hit.value:
            cti_by_value[hit.value.lower()] = hit

    # Index contexts by lowercased value too, so the lookup is case-insensitive
    # and stable regardless of how the classifier keyed them.
    ctx_by_value: dict[str, str] = {}
    for raw_value, ctx in (contexts or {}).items():
        if raw_value:
            ctx_by_value[raw_value.lower()] = ctx

    out: dict[str, str] = {}

    def _assign(value: str, ioc_type: str, baseline: str) -> None:
        key = value.lower()
        if key in out:
            return
        # 1. Known OS artifact — most specific, wins outright.
        artifact = os_artifact_description(value)
        if artifact is not None:
            out[key] = artifact
            return
        # 2. CTI threat context — ground truth, beats the heuristic context.
        hit = cti_by_value.get(key)
        if hit is not None:
            out[key] = _cti_descriptor(baseline, hit)
            return
        # 3. Self-evaluated context (malware/contact) reconciled into the
        #    descriptor. neutral / absent falls through to the baseline.
        out[key] = _context_descriptor(baseline, ctx_by_value.get(key, "neutral"))

    for v in bundle.ipv4:
        _assign(v, "ipv4", _TYPE_BASELINE["ipv4"])
    for v in bundle.ipv6:
        _assign(v, "ipv6", _TYPE_BASELINE["ipv6"])
    for v in bundle.domains:
        _assign(v, "domain", _TYPE_BASELINE["domain"])
    for v in bundle.urls:
        _assign(v, "url", _TYPE_BASELINE["url"])
    for v in bundle.emails:
        _assign(v, "email", _TYPE_BASELINE["email"])
    for v in bundle.hashes:
        _assign(v, "hash", _hash_descriptor(v))

    return out


__all__ = ["describe_iocs"]
