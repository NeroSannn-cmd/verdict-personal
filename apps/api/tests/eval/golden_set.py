"""Hash-keyed golden-set regression corpus (P2 #10).

This is a *different shape* from ``corpus.py`` on purpose. ``corpus.py`` ships
synthetic **bytes** (``build_sample`` builders) so the harness can re-run the
real pipeline end-to-end. This module ships **hashes + expected labels +
provenance** — no bytes, no builders — for samples we want to pin a verdict on
by content hash. It exists because some regression anchors are real-world files
we (a) cannot commit the bytes of (a 100MB signed installer, a real OS binary)
and (b) only need to assert a *label invariant* against, not re-derive the whole
analysis from scratch.

The motivating regression: a legit signed installer (SteamSetup.exe) was
misverdicted "Likely Malicious 95%". A hash-keyed golden anchor for that exact
file catches a recurrence the moment its known-good / scoring path drifts, with
zero binary committed and zero LLM cost — the check is a dict lookup against a
stored ``AnalysisResult.verdict.label``.

# What a golden case is

Each :class:`GoldenCase` carries:

  * ``sha256``       — the content hash that keys the sample (lower-case hex).
  * ``expected_label`` — the single label we'd consider *ideal*.
  * ``acceptable_labels`` — the set we accept as correct (per-case tolerance
    for legitimate model variance on the malicious↔suspicious / clean↔suspicious
    boundary), mirroring ``corpus.EvalCase``.
  * ``disposition``  — two-valued ground truth ("malicious" | "benign"),
    so the shadow-eval can compute false-clean / false-alarm exactly like the
    bytes corpus does.
  * ``family``       — short source/family note ("signed installer",
    "EICAR test file", "OS binary").
  * ``why``          — why this anchor is in the set / what regression it guards.

# Safety

NO BINARIES. Every entry is a hash + metadata. The EICAR test file is the
industry-standard AV test string (public, harmless by construction, safe to
reference by hash). The SteamSetup.exe hash is a **placeholder** until the real
one is captured (see ``STEAM_SETUP_SHA256`` / ``# TODO(real-sha256)``) — we do
NOT invent a real-looking hash and present it as authentic.
"""

from __future__ import annotations

from dataclasses import dataclass

# Reused tolerance sets, same vocabulary as corpus.py.
_FLAG = frozenset({"likely_malicious", "suspicious"})
_CLEAN_OR_SUSPECT = frozenset({"clean", "suspicious", "unknown"})
_CLEAN_ONLY = frozenset({"clean", "unknown"})

_VALID_LABELS = frozenset({"likely_malicious", "suspicious", "clean", "unknown"})
_VALID_DISPOSITIONS = frozenset({"malicious", "benign"})


# --------------------------------------------------------------------------- #
# Well-known reference hashes
# --------------------------------------------------------------------------- #

# EICAR standard anti-malware test file. This is the canonical, public,
# harmless-by-construction string every AV engine is required to detect. Its
# sha256 is published and stable; referencing it by hash commits no malicious
# bytes. Source: the EICAR test-file specification (the 68-byte ASCII string
# beginning ``X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!``).
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

# SteamSetup.exe — the regression that motivated this whole golden set. We do
# NOT have the verified content hash of the exact installer build in hand, and
# fabricating a real-looking one would be worse than useless (a green test
# against a hash no real file has). Use a clearly-marked placeholder until the
# real value is captured from the signed installer and pasted here.
#
# TODO(real-sha256): replace with the verified sha256 of the exact signed
# SteamSetup.exe build that was misverdicted. The 64 'f's are deliberately
# implausible so a reviewer can't mistake it for a real hash.
STEAM_SETUP_SHA256 = "f" * 64  # PLACEHOLDER — TODO(real-sha256)

# A known-good OS binary anchor. Real OS binaries vary by build/patch level, so
# like SteamSetup this is a placeholder until a specific build's hash is pinned
# from the same source the known-good allowlist (enrichment/known_good) draws
# from. Kept as an explicit placeholder rather than an invented hash.
#
# TODO(real-sha256): pin to a specific Windows build's signed system binary
# (e.g. the exact calc.exe / notepad.exe in the known-good allowlist) so this
# anchor exercises the trusted-os-binary clean path against a real hash.
OS_BINARY_SHA256 = "0" * 64  # PLACEHOLDER — TODO(real-sha256)

# A marker any consumer can test for to skip placeholder anchors when a run
# must only score real, pinned hashes. ``is_placeholder`` derives from this.
_PLACEHOLDER_HASHES = frozenset({"f" * 64, "0" * 64})


@dataclass(frozen=True)
class GoldenCase:
    """One hash-keyed regression anchor.

    Frozen + slotted-by-dataclass so a case handed to the shadow-eval can't be
    mutated mid-run. ``acceptable_labels`` is the gate (produced label must be
    in it); ``expected_label`` is the single ideal label, surfaced in failure
    output and used as the default when no acceptable set is given.
    """

    name: str
    sha256: str
    disposition: str  # "malicious" | "benign"
    expected_label: str
    acceptable_labels: frozenset[str]
    family: str = ""
    why: str = ""

    def __post_init__(self) -> None:
        # Validate at construction so a typo in the corpus fails loudly at
        # import time, not silently as a never-matching case at score time.
        if not (len(self.sha256) == 64 and all(c in "0123456789abcdef" for c in self.sha256)):
            raise ValueError(f"golden case {self.name!r}: sha256 must be 64 lower-hex chars")
        if self.disposition not in _VALID_DISPOSITIONS:
            raise ValueError(
                f"golden case {self.name!r}: disposition must be one of "
                f"{sorted(_VALID_DISPOSITIONS)}, got {self.disposition!r}"
            )
        if self.expected_label not in _VALID_LABELS:
            raise ValueError(
                f"golden case {self.name!r}: expected_label {self.expected_label!r} invalid"
            )
        bad = [label for label in self.acceptable_labels if label not in _VALID_LABELS]
        if bad:
            raise ValueError(f"golden case {self.name!r}: unknown acceptable_labels {bad}")
        if self.expected_label not in self.acceptable_labels:
            raise ValueError(
                f"golden case {self.name!r}: expected_label {self.expected_label!r} "
                f"is not in acceptable_labels {sorted(self.acceptable_labels)}"
            )

    @property
    def is_placeholder(self) -> bool:
        """True when ``sha256`` is a TODO placeholder, not a real captured hash."""
        return self.sha256 in _PLACEHOLDER_HASHES


# --------------------------------------------------------------------------- #
# The golden set
# --------------------------------------------------------------------------- #

GOLDEN_SET: tuple[GoldenCase, ...] = (
    # (a) The regression that started it all: a legit SIGNED installer must
    # NEVER come back likely_malicious. clean is ideal; suspicious is the worst
    # we tolerate (dual-use download+execute primitives). likely_malicious here
    # is a hard FAIL — that's the exact 95%-false-alarm bug this anchor guards.
    GoldenCase(
        name="steamsetup_signed_installer",
        sha256=STEAM_SETUP_SHA256,
        disposition="benign",
        expected_label="clean",
        acceptable_labels=_CLEAN_OR_SUSPECT,
        family="signed installer (Valve SteamSetup.exe)",
        why=(
            "Regression anchor for the 'Likely Malicious 95%' false alarm on a "
            "legitimately signed installer. likely_malicious is a hard fail; this "
            "is the cardinal false-alarm guard for the clean/suspicious boundary. "
            "PLACEHOLDER hash until the real build's sha256 is captured."
        ),
    ),
    # (b) A clearly-malicious anchor: the EICAR test file. Public + harmless,
    # referenced by hash only. Must flag (suspicious or likely_malicious); a
    # 'clean' here would be a false-clean — the cardinal error.
    GoldenCase(
        name="eicar_test_file",
        sha256=EICAR_SHA256,
        disposition="malicious",
        expected_label="likely_malicious",
        acceptable_labels=_FLAG,
        family="EICAR standard AV test file",
        why=(
            "The industry-standard, harmless-by-construction AV test file. Every "
            "engine must flag it. Guards the false-CLEAN direction: a malicious "
            "anchor labeled 'clean' is a release blocker."
        ),
    ),
    # (c) A known-good OS binary: must be clean (trusted-os-binary path). A flag
    # here would mean the known-good allowlist / trust anchor regressed.
    GoldenCase(
        name="known_good_os_binary",
        sha256=OS_BINARY_SHA256,
        disposition="benign",
        expected_label="clean",
        acceptable_labels=_CLEAN_ONLY,
        family="known-good OS system binary",
        why=(
            "A signed OS system binary on the known-good allowlist. Must come back "
            "clean via the trusted-os-binary path; a flag means the allowlist / "
            "trust anchor regressed. PLACEHOLDER hash until a specific build is "
            "pinned."
        ),
    ),
)


def real_golden_cases() -> tuple[GoldenCase, ...]:
    """The golden cases whose hash is a real captured value, not a placeholder.

    A run that scores against *stored* facts keyed by real hashes uses this so
    placeholder anchors (whose hash no real file has) don't generate spurious
    misses. The placeholders still live in ``GOLDEN_SET`` so their intent +
    expected label are documented and ready the moment the real hash lands.
    """
    return tuple(c for c in GOLDEN_SET if not c.is_placeholder)
