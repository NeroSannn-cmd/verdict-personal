"""Tests for the cert-thumbprint-keyed trusted-publisher allowlist.

Core contracts under test:
  * lookup keys STRICTLY on the thumbprint, never the publisher name;
  * an unknown / malformed thumbprint is never trusted (fail-closed);
  * thumbprint normalisation (case / colons / 0x / whitespace) is consistent;
  * if/when the seed is populated, a real entry resolves to its name — and a
    name string can never be used as a key.
"""

from __future__ import annotations

from verdict_api.enrichment import trusted_publishers
from verdict_api.enrichment.trusted_publishers import (
    TrustedPublisher,
    is_trusted_publisher,
    prevalence_lookup,
)

# A syntactically-valid-but-not-real SHA-256 thumbprint (64 hex chars). Used to
# exercise the lookup mechanics WITHOUT asserting it is or isn't seeded — we never
# fabricate a "real" thumbprint in a test fixture.
_FAKE_TP = "A" * 64


def test_unknown_thumbprint_is_not_trusted() -> None:
    trusted, name = is_trusted_publisher(_FAKE_TP)
    assert trusted is False
    assert name is None


def test_none_and_empty_are_not_trusted() -> None:
    assert is_trusted_publisher(None) == (False, None)
    assert is_trusted_publisher("") == (False, None)
    assert is_trusted_publisher("   ") == (False, None)


def test_non_hex_is_rejected_not_trusted() -> None:
    # A claimed publisher NAME must never be usable as a key.
    assert is_trusted_publisher("Microsoft Corporation") == (False, None)
    assert is_trusted_publisher("Valve Corp.") == (False, None)
    # Hex-looking but with an illegal char.
    assert is_trusted_publisher("Z" * 64) == (False, None)


def test_lookup_keys_on_thumbprint_not_name(monkeypatch) -> None:
    """Seed one entry and prove matching is by thumbprint, not by name."""
    tp = "DEADBEEF" * 8  # 64 hex chars
    monkeypatch.setitem(
        trusted_publishers._TRUSTED,
        tp,
        TrustedPublisher(name="Acme Signing Co.", note="test-only fixture"),
    )

    # The real thumbprint resolves to the name.
    trusted, name = is_trusted_publisher(tp)
    assert trusted is True
    assert name == "Acme Signing Co."

    # The NAME is not a valid key — passing the publisher name must NOT match.
    assert is_trusted_publisher("Acme Signing Co.") == (False, None)

    # A different (unknown) thumbprint must not match the seeded entry.
    assert is_trusted_publisher("F" * 64) == (False, None)


def test_normalisation_case_colons_and_prefix(monkeypatch) -> None:
    """Lookup canonicalises input to uppercase-hex no-colons before matching."""
    tp = "ABCDEF01" * 8  # canonical stored form (uppercase, no colons)
    monkeypatch.setitem(
        trusted_publishers._TRUSTED,
        tp,
        TrustedPublisher(name="Norm Test", note="test"),
    )

    # lowercase
    assert is_trusted_publisher(tp.lower()) == (True, "Norm Test")
    # colon-separated (Windows certmgr style)
    colon_form = ":".join(tp[i : i + 2] for i in range(0, len(tp), 2))
    assert is_trusted_publisher(colon_form) == (True, "Norm Test")
    # 0x prefix + surrounding whitespace
    assert is_trusted_publisher("  0x" + tp.lower() + "  ") == (True, "Norm Test")


def test_seed_is_empty_or_only_real_entries() -> None:
    """Guard the seeding policy: the shipped seed must be empty (no fabricated
    thumbprints). If a real, audited entry is ever added, update this test and
    document the source in the entry's ``note``.
    """
    assert trusted_publishers.entry_count() == 0, (
        "trusted-publisher seed is non-empty: every entry MUST be a real, "
        "audited cert thumbprint with provenance in `note` — never fabricated. "
        "If you intentionally seeded a verified entry, update this assertion."
    )


def test_prevalence_hook_is_noop_and_never_raises() -> None:
    # The stretch hook is a documented no-op today: always None, never raises.
    assert prevalence_lookup(_FAKE_TP) is None
    assert prevalence_lookup(None) is None
    assert prevalence_lookup("") is None
