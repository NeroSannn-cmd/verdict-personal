"""Golden-set validation for the per-IOC self-evaluation surface.

This is the regression spine for "reconcile the system's own per-IOC judgment
back into the structured IOC data" (handover item 7). Each case is a frozen,
realistic sample scenario — an ``IocBundle`` + the extracted ``StringHit``
corpus + any CTI hits — run through the FULL deterministic pipeline:

    classify_ioc_contexts(bundle, strings)   # the self-evaluation
        -> describe_iocs(bundle, cti, contexts)  # reconciled descriptor

and asserted with **full-dict equality** against a hand-verified golden map. A
substring assert would let a phrasing regression slip; exact equality means any
drift in the classifier OR the descriptor layer — a moved priority tier, a
reworded suffix, a dropped IOC — fails loudly here.

Why golden-set and not just unit tests: the unit tests in
``test_ioc_describe.py`` pin each tier in isolation with hand-fed contexts. This
suite pins the *composition* — the real classifier feeding the real descriptor
builder over a whole sample — which is what an analyst actually sees in a
report. CI runs ``pytest -q`` on every push, so this is the CI gate the
handover asked for; no separate workflow is needed.

Maintenance: when a descriptor's wording legitimately changes, update the
golden map here in the same commit. A failing golden assert is either a real
regression or an intended wording change — never noise to silence.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest

from verdict_api.enrichment.ioc_describe import describe_iocs
from verdict_api.enrichment.ioc_extract import classify_ioc_contexts
from verdict_api.schemas.analysis import CtiHit, IocBundle, StringHit


def _strings(*values: str) -> list[StringHit]:
    return [StringHit(value=v, offset=i) for i, v in enumerate(values)]


@dataclass(frozen=True)
class GoldenCase:
    name: str
    bundle: IocBundle
    strings: list[StringHit]
    cti: list[CtiHit] = field(default_factory=list)
    expected: dict[str, str] = field(default_factory=dict)


# RFC-5737 / RFC-2606 placeholders throughout — never a real third party.
GOLDEN_CASES: list[GoldenCase] = [
    GoldenCase(
        name="linux-dropper-mixed-signals",
        bundle=IocBundle(
            ipv4=["198.51.100.42", "203.0.113.10"],
            emails=["team@example.com"],
            domains=["ld-linux-x86-64.so", "evil-c2.example"],
            hashes=[
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ],
        ),
        strings=_strings(
            "beacon callback to 203.0.113.10 every 60 seconds",
            "Contact us at team@example.com for support",
            "health endpoint 198.51.100.42 returned 200",
        ),
        cti=[
            CtiHit(
                ioc_type="domain",
                value="evil-c2.example",
                confidence="high",
                malware_family="TrickBot",
                attack_type="C2",
            ),
        ],
        expected={
            # neutral context -> plain baseline
            "198.51.100.42": "IPv4 network address",
            # malware context reconciled into the descriptor
            "203.0.113.10": (
                "IPv4 network address — observed in malware-operational "
                "context (C2/beacon/exfil terms nearby)"
            ),
            # contact context reconciled into the descriptor
            "team@example.com": (
                "Email address — observed in contact-information context"
            ),
            # OS artifact wins outright over everything
            "ld-linux-x86-64.so": "Linux dynamic loader/linker (x86-64)",
            # CTI ground truth wins over the (absent) heuristic context
            "evil-c2.example": (
                "Domain name (DNS) — CTI-linked to TrickBot (C2), high confidence"
            ),
            # hash kind by digest length, neutral
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": (
                "SHA-256 file hash"
            ),
        },
    ),
    GoldenCase(
        name="malware-token-beats-contact-in-same-window",
        bundle=IocBundle(emails=["admin@example.org"]),
        # Both a contact token ("contact") and a malware token ("beacon") sit in
        # the same ±64 window — malware must win per classify_ioc_contexts.
        strings=_strings("Contact admin@example.org then beacon to it"),
        expected={
            "admin@example.org": (
                "Email address — observed in malware-operational "
                "context (C2/beacon/exfil terms nearby)"
            ),
        },
    ),
    GoldenCase(
        name="cti-outranks-malware-context",
        bundle=IocBundle(ipv4=["203.0.113.55"]),
        strings=_strings("exfil staged to 203.0.113.55 over dns"),
        cti=[
            CtiHit(
                ioc_type="ipv4",
                value="203.0.113.55",
                confidence="medium",
                malware_family="Emotet",
                attack_type="C2",
            ),
        ],
        # Even though the string context is malware, CTI is ground truth and
        # terminates the lookup first — the context suffix must NOT appear.
        expected={
            "203.0.113.55": (
                "IPv4 network address — CTI-linked to Emotet (C2), medium confidence"
            ),
        },
    ),
    GoldenCase(
        name="no-strings-all-neutral-baselines",
        bundle=IocBundle(
            ipv4=["203.0.113.7"],
            domains=["host.example.net"],
            urls=["https://host.example.net/a"],
        ),
        # No corpus -> classify returns {} -> every IOC keeps its plain baseline.
        strings=[],
        expected={
            "203.0.113.7": "IPv4 network address",
            "host.example.net": "Domain name (DNS)",
            "https://host.example.net/a": "URL / web request target",
        },
    ),
]


@pytest.mark.parametrize("case", GOLDEN_CASES, ids=lambda c: c.name)
def test_golden_self_evaluation_descriptors(case: GoldenCase):
    contexts = classify_ioc_contexts(case.bundle, case.strings)
    actual = describe_iocs(case.bundle, case.cti, contexts)
    assert actual == case.expected


def test_golden_set_is_nonempty_and_unique():
    # Guard against an accidental empty/duplicate golden set masking regressions.
    assert GOLDEN_CASES
    names = [c.name for c in GOLDEN_CASES]
    assert len(names) == len(set(names))
