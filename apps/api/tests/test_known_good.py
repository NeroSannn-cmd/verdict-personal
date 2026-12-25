"""Tests for the known-good OS-binary trust anchor — A+B trust layer.

Covers ``verdict_api.enrichment.known_good``: the unforgeable exact-hash
allowlist that is the ONLY signal granting a clean trust verdict, plus the
names-only impersonation detector (which never grants trust). See the module
docstring for why trust is keyed on the content hash, not the signature.
"""
from __future__ import annotations

from verdict_api.enrichment import known_good

# A real seeded entry: cmd.exe from Windows 11 26200 (catalog-signed, no
# embedded signer). Lowercase hex, as stored.
_CMD_SHA = "75320a519959cc6d089ea3eba33c38caccb7f138a025ea439bc9686cdb79ded4"


# --------------------------------------------------------------------------- #
# Positive: an exact known-good hash is recognised (the trust anchor)
# --------------------------------------------------------------------------- #


def test_lookup_returns_entry_for_known_good_hash():
    entry = known_good.lookup(_CMD_SHA)
    assert entry is not None
    assert entry.name == "cmd.exe"
    assert entry.os_build == "Windows 11 26200"


def test_lookup_is_case_insensitive():
    """An uploader-supplied hash may arrive upper-cased; trust must not hinge
    on casing. Whitespace is also tolerated."""
    assert known_good.lookup(_CMD_SHA.upper()) is not None
    assert known_good.lookup(f"  {_CMD_SHA}  ") is not None


def test_is_known_good_boolean():
    assert known_good.is_known_good(_CMD_SHA) is True
    assert known_good.is_known_good("0" * 64) is False


def test_entry_count_matches_seed():
    """All seeded entries are present (guards an accidental truncation of the
    seed block). The seed run catalogued 22 System32 binaries."""
    assert known_good.entry_count() == 22


# --------------------------------------------------------------------------- #
# Negative: anything not byte-for-byte identical falls through (no false trust)
# --------------------------------------------------------------------------- #


def test_lookup_unknown_hash_returns_none():
    # A fake cmd.exe has a DIFFERENT hash → not in the map → no trust.
    assert known_good.lookup("deadbeef" * 8) is None


def test_lookup_rejects_non_string_and_malformed():
    assert known_good.lookup(None) is None
    assert known_good.lookup("") is None
    assert known_good.lookup(123) is None  # type: ignore[arg-type]
    # never raises on a wrong-length input
    assert known_good.lookup("abc") is None


# --------------------------------------------------------------------------- #
# Impersonation (names-only) — a NEGATIVE signal, never trust-granting
# --------------------------------------------------------------------------- #


def test_matches_system_binary_name_for_seeded_name():
    assert known_good.matches_system_binary_name("cmd.exe") == "cmd.exe"


def test_matches_system_binary_name_high_value_uncatalogued():
    """Names we DON'T ship a hash for but are high-value spoof targets are
    still flagged as impersonation candidates (superset of the seed table)."""
    assert known_good.matches_system_binary_name("lsass.exe") == "lsass.exe"
    assert known_good.matches_system_binary_name("svchost.exe") == "svchost.exe"


def test_matches_system_binary_name_handles_paths_and_case():
    assert known_good.matches_system_binary_name(r"C:\Temp\CMD.EXE") == "cmd.exe"
    assert known_good.matches_system_binary_name("/tmp/Lsass.exe") == "lsass.exe"


def test_matches_system_binary_name_none_for_ordinary_file():
    assert known_good.matches_system_binary_name("invoice.exe") is None
    assert known_good.matches_system_binary_name("report.pdf") is None
    assert known_good.matches_system_binary_name(None) is None
    assert known_good.matches_system_binary_name("   ") is None


def test_impersonation_name_match_is_not_trust():
    """Boundary / the whole point: a file NAMED like an OS binary but whose
    hash is unknown matches the name set (impersonation candidate) yet is NOT
    known-good. Name-match and trust are orthogonal — only the hash grants
    trust. This is exactly the fake-cmd.exe masquerade case.
    """
    fake_hash = "1" * 64
    assert known_good.matches_system_binary_name("cmd.exe") == "cmd.exe"
    assert known_good.is_known_good(fake_hash) is False
