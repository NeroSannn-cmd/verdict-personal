"""PE kernel-mode suspicious-import coverage — analyzers.pe.

Regression pin for the 2026-06-18 accuracy bug: a malicious kernel driver
(.sys) imports ntoskrnl/hal routines (Zw*/Ps*/Ob*/Mm*), but the original
``_SUSPICIOUS_IMPORTS`` set was entirely userland Win32. A ring-0 driver
therefore reported ``suspicious_imports=[]`` and triaged 'clean'. These tests
pin that the combined membership set the scanner checks (``_ALL_SUSPICIOUS_
IMPORTS``) now recognises the abused kernel routines, without losing the
userland coverage.
"""

from __future__ import annotations

from verdict_api.analyzers import pe as pe_mod


def test_combined_set_is_userland_union_kernel():
    assert (
        pe_mod._ALL_SUSPICIOUS_IMPORTS
        == pe_mod._SUSPICIOUS_IMPORTS | pe_mod._SUSPICIOUS_KERNEL_IMPORTS
    )


def test_kernel_routines_are_recognised():
    """The routines a process-kill driver / BYOVD payload / rootkit reaches for
    must all be in the scanner's membership set (lowercased)."""
    must_flag = {
        "zwopenprocess",
        "zwterminateprocess",
        "obregistercallbacks",
        "pssetcreateprocessnotifyroutine",
        "pssetloadimagenotifyroutine",
        "mmmapiospace",
        "zwmapviewofsection",
        "ntquerysysteminformation",
    }
    missing = must_flag - pe_mod._ALL_SUSPICIOUS_IMPORTS
    assert not missing, f"kernel routines not flagged: {missing}"


def test_userland_coverage_preserved():
    """Adding the kernel set must not have dropped any userland API."""
    for api in ("virtualalloc", "createremotethread", "writeprocessmemory"):
        assert api in pe_mod._ALL_SUSPICIOUS_IMPORTS


def test_all_kernel_entries_are_lowercase():
    """Matching lowercases the import name, so every set entry must be
    lowercase or it can never match."""
    for entry in pe_mod._SUSPICIOUS_KERNEL_IMPORTS:
        assert entry == entry.lower(), entry
