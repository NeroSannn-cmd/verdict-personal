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


# -- what could not be read is reported, never taken as absent ---------------- #

ONE = [("kernel32.dll", ["Sleep"])]
_IMPORTS_GAP = "pe.imports: the import tables were not read in full"
_SECTIONS_GAP = "pe.sections: the section table was not read in full"


@pytest.mark.parametrize("data,expected", [
    (build_import_pe(import_rva=0x00F00000), _IMPORTS_GAP),
    (build_import_pe(import_rva=0x1100), _IMPORTS_GAP),  # declared, but empty
    # One DLL whose names are unreadable is dropped by pefile without an error.
    (build_import_pe([*ONE, ("x.dll", ["bad name!"])]), _IMPORTS_GAP),
    # More than pefile will read.
    (build_import_pe([("kernel32.dll", filler(9000))]), _IMPORTS_GAP),
    (build_import_pe(declared_sections=0) + b"\x5a" * 65536, _SECTIONS_GAP),
    (build_import_pe(ONE, declared_sections=3), _SECTIONS_GAP),
    (build_import_pe()[:0x200], "pe.sections: a section lies outside the file"),
], ids=[
    "bad-rva", "empty-table", "dropped-dll", "too-many", "no-sections",
    "short-table", "section-outside",
])
def test_a_partly_read_file_is_reported(data: bytes, expected: str):
    _, errors = pe_mod.analyze(data)
    assert expected in errors


@pytest.mark.parametrize("data", [
    build_import_pe(),  # declares no import table at all
    build_import_pe(ONE),
    build_import_pe([("kernel32.dll", filler(4000))]),
    build_import_pe([(f"d{i}.dll", filler(1, f"D{i}")) for i in range(100)]),
], ids=["no-imports", "one", "many-names", "many-dlls"])
def test_a_fully_read_file_reports_nothing(data: bytes):
    _, errors = pe_mod.analyze(data)
    assert errors == []


# -- delay-load imports ------------------------------------------------------- #


def test_delay_loaded_imports_are_scanned():
    data = build_import_pe(ONE, [("late.dll", TRIO)])
    info, errors = pe_mod.analyze(data)
    assert info.suspicious_imports == [f"late.dll!{name}" for name in TRIO]
    assert info.imports == ["kernel32.dll", "late.dll"]
    assert errors == []


def test_a_delay_table_alone_is_read():
    info, errors = pe_mod.analyze(build_import_pe(delayed=[("ntoskrnl.exe", ["MmMapIoSpace"])]))
    assert info.suspicious_imports == ["ntoskrnl.exe!MmMapIoSpace"]
    assert errors == []


def test_a_name_imported_both_ways_is_listed_once():
    data = build_import_pe([("kernel32.dll", TRIO)], [("kernel32.dll", TRIO)])
    info, _ = pe_mod.analyze(data)
    assert _names(info) == TRIO
    assert info.imports == ["kernel32.dll"]


def test_ordinary_delay_imports_are_not_flagged():
    info, errors = pe_mod.analyze(build_import_pe(ONE, [("user32.dll", filler(100))]))
    assert (info.suspicious_imports, errors) == ([], [])


@pytest.mark.parametrize("data", [
    build_import_pe(ONE, delay_rva=0x00F00000),
    build_import_pe(ONE, [("late.dll", ["bad name!"])]),
], ids=["bad-rva", "dropped-dll"])
def test_a_partly_read_delay_table_is_reported(data: bytes):
    _, errors = pe_mod.analyze(data)
    assert _IMPORTS_GAP in errors
