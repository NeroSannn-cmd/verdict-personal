"""Build small, harmless OLE compound files (and VBA-compressed streams) for tests."""

from __future__ import annotations

import struct

_END, _FATSECT, _FREE, _NONE = 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF, 0xFFFFFFFF
_SECTOR = 512

# One VBA chunk: the literal "A", then a copy of it 4095 times. 6 bytes -> 4 KiB.
BOMB_CHUNK = struct.pack("<H", 0xB003) + b"\x02A" + struct.pack("<H", 0x0FFC)


def literal_chunk(text: bytes) -> bytes:
    """A compressed chunk that holds ``text`` (under 3,600 bytes) uncompressed."""
    body = b"".join(b"\x00" + text[i : i + 8] for i in range(0, len(text), 8))
    return struct.pack("<H", 0xB000 | (len(body) + 2 - 3)) + body


def vba_stream(*chunks: bytes) -> bytes:
    return b"\x01" + b"".join(chunks)


def _entry(name: str, kind: int, start: int, size: int, child: int = _NONE,
           right: int = _NONE) -> bytes:
    raw = name.encode("utf-16le")
    return struct.pack(
        "<64sHBBIII16sIQQIQ",
        raw, len(raw) + 2, kind, 1, _NONE, right, child, b"", 0, 0, 0, start, size,
    )


def compound_file(streams: list[tuple[str, bytes]], *, aliases: int = 0,
                  declared_size: int | None = None, loop: bool = False) -> bytes:
    """An OLE file holding ``streams``, each padded to the 4 KiB FAT minimum.

    ``aliases`` adds directory entries that point at the first stream again.
    ``declared_size`` overrides the first stream's size field, and ``loop``
    makes its sector chain point back to its own start.
    """
    bodies = [b.ljust(4096, b"\0") for _, b in streams]
    sizes = [len(b) for b in bodies]
    count = 1 + len(streams) + aliases
    dir_sectors = (count + 3) // 4
    data_sectors = dir_sectors + sum((s + _SECTOR - 1) // _SECTOR for s in sizes)
    fat_sectors = 1
    while fat_sectors * 128 < data_sectors + fat_sectors:
        fat_sectors += 1
    assert fat_sectors <= 109, "too large for a header-only DIFAT"

    fat = [_FATSECT] * fat_sectors

    def chain(length: int) -> int:
        first = len(fat)
        fat.extend(range(first + 1, first + length))
        fat.append(_END)
        return first

    dir_start = chain(dir_sectors)
    starts = [chain((s + _SECTOR - 1) // _SECTOR) for s in sizes]
    if loop:
        fat[starts[0] : starts[0] + (sizes[0] + _SECTOR - 1) // _SECTOR] = (
            [starts[0]] * ((sizes[0] + _SECTOR - 1) // _SECTOR)
        )
    fat += [_FREE] * (fat_sectors * 128 - len(fat))

    entries = [_entry("Root Entry", 5, _END, 0, child=1 if streams else _NONE)]
    for i, (name, _) in enumerate(streams):
        size = declared_size if (i == 0 and declared_size is not None) else sizes[i]
        right = i + 2 if i + 1 < len(streams) else _NONE
        entries.append(_entry(name, 2, starts[i], size, right=right))
    # Aliases are left out of the tree; olevba loads them as orphans.
    entries += [_entry(f"a{i}", 2, starts[0], sizes[0]) for i in range(aliases)]

    header = struct.pack(
        "<8s16sHHHHH6sIIIIIIIII",
        bytes.fromhex("d0cf11e0a1b11ae1"), b"", 0x3E, 3, 0xFFFE, 9, 6, b"",
        0, fat_sectors, dir_start, 0, 4096, _END, 0, _END, 0,
    )
    difat = list(range(fat_sectors)) + [_FREE] * (109 - fat_sectors)
    header += struct.pack("<109I", *difat)
    directory = b"".join(entries).ljust(dir_sectors * _SECTOR, b"\0")
    return b"".join(
        [header, struct.pack(f"<{len(fat)}I", *fat), directory]
        + [b.ljust((len(b) + _SECTOR - 1) // _SECTOR * _SECTOR, b"\0") for b in bodies]
    )
