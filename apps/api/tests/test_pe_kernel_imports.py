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

import pytest

from verdict_api.analyzers import pe as pe_mod

from ._pe import build_import_pe, filler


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


# -- the display caps must not hide an import from the scan ------------------- #

TRIO = ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]


def _names(info) -> list[str]:
    return [imp.split("!")[1] for imp in info.suspicious_imports]


@pytest.mark.parametrize("before", [0, 63, 64, 70, 3000])
def test_an_import_far_down_a_dll_is_seen(before: int):
    data = build_import_pe([("kernel32.dll", filler(before) + TRIO)])
    info, errors = pe_mod.analyze(data)
    assert _names(info) == TRIO
    assert errors == []


@pytest.mark.parametrize("before", [63, 64, 200])
def test_an_import_in_a_late_dll_is_seen(before: int):
    dlls = [(f"d{i}.dll", filler(1, f"D{i}")) for i in range(before)]
    info, errors = pe_mod.analyze(build_import_pe([*dlls, ("kernel32.dll", TRIO)]))
    assert _names(info) == TRIO
    assert len(info.imports) == min(before + 1, 64)  # the listing stays capped
    assert errors == []


def test_each_suspicious_name_is_listed_once():
    dlls = [(f"d{i}.dll", ["VirtualAlloc", "virtualalloc"]) for i in range(300)]
    info, _ = pe_mod.analyze(build_import_pe([*dlls, ("kernel32.dll", TRIO)]))
    assert info.suspicious_imports == [
        "d0.dll!VirtualAlloc", *(f"kernel32.dll!{name}" for name in TRIO)
    ]


def test_ordinary_imports_are_not_flagged():
    info, errors = pe_mod.analyze(build_import_pe([("kernel32.dll", filler(200))]))
    assert (info.suspicious_imports, errors) == ([], [])
