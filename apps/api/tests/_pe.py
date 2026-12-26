"""Builds harmless PE32 files with real import and delay-import tables. Nothing
in them can run: there is no code, only headers and tables."""

from __future__ import annotations

import struct

_SECTION_RVA = 0x1000
_RAW_OFFSET = 0x200

Imports = list[tuple[str, list[str]]]


def _table(imports: Imports, base: int, *, delayed: bool) -> bytes:
    """Descriptors, a null descriptor, then each DLL's thunks and names."""
    size = 32 if delayed else 20
    head_len = size * (len(imports) + 1)
    heads, tail = b"", b""
    for dll, names in imports:
        ilt = base + head_len + len(tail)
        thunks_len = 4 * (len(names) + 1)
        iat = ilt + thunks_len
        entries, blob = [], b""
        start = iat + thunks_len
        for name in names:
            entries.append(start + len(blob))
            blob += b"\0\0" + name.encode() + b"\0"
        dll_rva = start + len(blob)
        blob += dll.encode() + b"\0"
        thunks = struct.pack(f"<{len(entries) + 1}I", *entries, 0)
        tail += thunks + thunks + blob
        if delayed:
            heads += struct.pack("<8I", 1, dll_rva, 0, iat, ilt, 0, 0, 0)
        else:
            heads += struct.pack("<5I", ilt, 0, 0, dll_rva, iat)
    return heads + b"\0" * size + tail


def build_import_pe(
    imports: Imports = (),
    delayed: Imports = (),
    *,
    import_rva: int | None = None,
    delay_rva: int | None = None,
    declared_sections: int = 1,
) -> bytes:
    """A PE32 EXE with one data section holding the import tables. The keyword
    arguments let a test declare something the file does not contain."""
    body = b""
    directories = [(0, 0)] * 16
    for index, table, delayed_table in ((1, imports, False), (13, delayed, True)):
        if not table:
            continue
        base = _SECTION_RVA + len(body)
        built = _table(list(table), base, delayed=delayed_table)
        directories[index] = (base, len(built))
        body += built
    if import_rva is not None:
        directories[1] = (import_rva, 40)
    if delay_rva is not None:
        directories[13] = (delay_rva, 64)
    body = body.ljust((len(body) // 0x200 + 1) * 0x200, b"\0")

    dos = (b"MZ" + b"\0" * 58 + struct.pack("<I", 0x80)).ljust(0x80, b"\0")
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x14C, declared_sections, 0, 0, 0, 0xE0, 0x102)
    optional = struct.pack(
        "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
        0x10B, 1, 0, 0, 0, 0, 0x1000, 0x1000, 0x2000, 0x400000, 0x1000, 0x200,
        4, 0, 0, 0, 4, 0, 0, 0x100000, 0x200, 0, 3, 0,
        0x100000, 0x1000, 0x100000, 0x1000, 0, 16,
    ) + b"".join(struct.pack("<II", *entry) for entry in directories)
    section = struct.pack(
        "<8sIIIIIIHHI", b".idata", len(body), _SECTION_RVA, len(body), _RAW_OFFSET,
        0, 0, 0, 0, 0x40000040,
    )
    return (dos + coff + optional + section).ljust(_RAW_OFFSET, b"\0") + body


def filler(count: int, prefix: str = "Filler") -> list[str]:
    """Distinct names that are on no list."""
    return [f"{prefix}Api{i:05d}" for i in range(count)]
