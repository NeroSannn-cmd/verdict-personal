"""Resource limits inside the Office parsing libraries.

A small file can make olevba and olefile run for hours or use gigabytes: a
macro stream that expands 680 times, a sector chain that loops, a stream listed
thousands of times, a zlib part with no size limit, a ZIP part that Python's
``zipfile`` unpacks all at once. None of them takes a limit, so the functions
that do the unbounded work are wrapped here.

The wrappers act only inside :func:`limits`, and only for the calling thread.
One item that is too large is cut and the scan goes on. A file that uses up a
whole budget stops the scan with :class:`LimitReached`.
"""

from __future__ import annotations

import array
import bz2
import copy
import io
import lzma
import re
import threading
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

MiB = 1024 * 1024

# Bytes read from OLE streams and handed to the decompressors, per file.
MAX_READ = 256 * MiB
# Decompressed output, per file and per item.
MAX_OUTPUT = 32 * MiB
MAX_MACRO_STREAM = 8 * MiB
MAX_ZLIB_PART = 16 * MiB
# Embedded PowerPoint storages, each of which is parsed as a file of its own.
MAX_STORAGES = 256
_MAX_ZLIB_TRIES = 16
# Compressed bytes of ZIP parts opened, per file. The parts of a real document do
# not overlap, so this is only reached by a part that is listed many times.
MAX_ZIP_READ = 256 * MiB
# Directory entries per OLE file, and over every open of one upload. olefile and
# olevba search them one by one, once per storage: quadratic. A large real
# document has a few thousand.
MAX_DIR_ENTRIES = 16_384
MAX_DIR_ENTRIES_TOTAL = 4 * MAX_DIR_ENTRIES
# ``zipfile`` honours the size asked for only for these. For bzip2 and LZMA it
# unpacks a whole input block, which can be gigabytes, so those are unpacked
# here instead (see _Unpacked). Office uses neither.
ZIP_METHODS = (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
_PACKED_METHODS = (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)
# Bytes unpacked from bzip2 and LZMA parts, per file.
MAX_UNZIPPED = 96 * MiB
# Opens of bzip2 and LZMA parts, per file. Each decodes a whole block, however
# little is read, so the bytes above do not bound the time.
MAX_PACKED_OPENS = 256
# olevba's own pattern for this is a str, which fails on bytes.
_ZLIB_HEADER = re.compile(rb"\x78")

_local = threading.local()
_install_lock = threading.Lock()
_installed = False


class LimitReached(BaseException):
    """Not an ``Exception``: the libraries catch those and carry on."""


class Budget:
    def __init__(self) -> None:
        self.read = 0
        self.output = 0
        self.storages = 0
        self.zip_read = 0
        self.unzipped = 0
        self.packed_opens = 0
        self.entries = 0
        self.notes: set[str] = set()

    def stop(self, note: str) -> None:
        self.notes.add(note)
        raise LimitReached(note)

    def charge_read(self, size: int) -> None:
        self.read += size
        if self.read > MAX_READ:
            self.stop("too much stream data")

    def charge_output(self, size: int) -> None:
        self.output += size
        if self.output > MAX_OUTPUT:
            self.stop("too much decompressed data")

    def charge_zip(self, size: int) -> None:
        self.zip_read += size
        if self.zip_read > MAX_ZIP_READ:
            self.stop("too much compressed data in ZIP parts")

    def charge_unzipped(self, size: int) -> None:
        self.unzipped += size
        if self.unzipped > MAX_UNZIPPED:
            self.stop("too much decompressed data in ZIP parts")

    def charge_entries(self, count: int) -> None:
        self.entries += count
        if count > MAX_DIR_ENTRIES or self.entries > MAX_DIR_ENTRIES_TOTAL:
            self.stop("too many OLE directory entries")

    def charge_storage(self) -> None:
        self.storages += 1
        if self.storages > MAX_STORAGES:
            self.stop("too many embedded storages")


def _budget() -> Budget | None:
    return getattr(_local, "budget", None)


@contextmanager
def limits() -> Iterator[Budget]:
    """Apply the limits to the library calls made inside the block."""
    _install()
    previous = _budget()
    _local.budget = budget = Budget()
    try:
        yield budget
    finally:
        _local.budget = previous


def _inflate(data: Any, budget: Budget) -> tuple[bytes, bool]:
    """``(output, complete)`` for one zlib stream, cut at the part limit."""
    decompressor = zlib.decompressobj()
    out = decompressor.decompress(data, MAX_ZLIB_PART + 1)
    if len(out) > MAX_ZLIB_PART:
        budget.notes.add("a compressed part was cut")
        out = out[:MAX_ZLIB_PART]
        complete = True
    else:
        complete = decompressor.eof
    budget.charge_output(len(out))
    return out, complete


def _lzma_decompressor(stored: Any) -> lzma.LZMADecompressor:
    """The decoder for a ZIP LZMA part, whose data starts with its properties.
    The dictionary is allocated whole, so it is no larger than the output kept."""
    header = stored.read(4)
    props = stored.read(int.from_bytes(header[2:4], "little"))
    if len(header) != 4 or len(props) != 5:
        raise lzma.LZMAError("bad properties")
    rest, lc = divmod(props[0], 9)
    pb, lp = divmod(rest, 5)
    size = min(int.from_bytes(props[1:], "little"), MAX_ZLIB_PART)
    options = {"id": lzma.FILTER_LZMA1, "dict_size": size, "lc": lc, "lp": lp, "pb": pb}
    return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[options])


class _Unpacked(io.RawIOBase):
    """A bzip2 or LZMA part, unpacked only as far as it is read, and no further
    than the part limit. A damaged part ends where the damage is."""

    def __init__(self, stored: Any, method: int, budget: Budget) -> None:
        self._stored = stored
        self._budget = budget
        self._size = 0
        self._decoder: Any = None
        self._done = False
        try:
            self._decoder = (
                bz2.BZ2Decompressor()
                if method == zipfile.ZIP_BZIP2
                else _lzma_decompressor(stored)
            )
        except (lzma.LZMAError, ValueError):
            self._damaged()

    def _damaged(self) -> None:
        self._budget.notes.add("a damaged ZIP part was only partly read")
        self._done = True

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        self._stored.close()
        super().close()

    def read(self, size: int = -1) -> bytes:
        out = bytearray()
        while not self._done and (size < 0 or len(out) < size):
            want = MiB if size < 0 else min(MiB, size - len(out))
            # One byte past the limit tells a cut part from a whole one.
            want = min(want, MAX_ZLIB_PART + 1 - self._size)
            chunk = self._stored.read(64 * 1024) if self._decoder.needs_input else b""
            if self._decoder.needs_input and not chunk:
                break
            try:
                piece = self._decoder.decompress(chunk, want)
            except (OSError, lzma.LZMAError):
                self._damaged()
                break
            if self._size + len(piece) > MAX_ZLIB_PART:
                self._budget.notes.add("a compressed part was cut")
                piece = piece[: MAX_ZLIB_PART - self._size]
                self._done = True
            self._size += len(piece)
            self._budget.charge_unzipped(len(piece))
            out += piece
            if self._decoder.eof:
                self._done = True
        return bytes(out)


def _install_zip() -> None:
    open_part = zipfile.ZipFile.open

    def limited_part(self, name, mode="r", pwd=None, *, force_zip64=False):
        budget = _budget()
        if budget is None or mode != "r":
            return open_part(self, name, mode, pwd, force_zip64=force_zip64)
        info = name if isinstance(name, zipfile.ZipInfo) else self.getinfo(name)
        if info.compress_type not in ZIP_METHODS + _PACKED_METHODS:
            budget.notes.add("a ZIP part with unsupported compression was not read")
            # Empty, so that the parts beside it are still scanned.
            return io.BytesIO()
        budget.charge_zip(info.compress_size)
        if info.compress_type in _PACKED_METHODS:
            budget.packed_opens += 1
            if budget.packed_opens > MAX_PACKED_OPENS:
                budget.notes.add("too many bzip2 or LZMA parts; the rest were not read")
                return io.BytesIO()
            # The same entry, read as it is stored; its checksum is of the
            # unpacked data, so it cannot be checked.
            raw = copy.copy(info)
            raw.compress_type, raw.file_size, raw.CRC = zipfile.ZIP_STORED, raw.compress_size, None
            stored = open_part(self, raw, mode, pwd)
            return _Unpacked(stored, info.compress_type, budget)
        return open_part(self, info, mode, pwd)

    zipfile.ZipFile.open = limited_part


def _install() -> None:
    global _installed
    with _install_lock:
        if _installed:
            return

        import olefile  # type: ignore[import-untyped]
        from oletools import olevba, ppt_parser  # type: ignore[import-untyped]

        open_stream = olefile.OleFileIO._open
        load_fat = olefile.OleFileIO.loadfat
        load_fat_sect = olefile.OleFileIO.loadfat_sect
        load_directory = olefile.OleFileIO.loaddirectory
        decompress_vba = olevba.decompress_stream
        extract_mso = olevba.mso_file_extract
        inflate_storage = ppt_parser.iterative_decompress
        read_storage = ppt_parser.PptParser.read_vba_storage_data

        def limited_open(self, start, size=olefile.UNKNOWN_SIZE, force_FAT=False):  # noqa: N803
            budget = _budget()
            known = size != olefile.UNKNOWN_SIZE
            # Charged first: a looping chain makes the library read ``size``
            # bytes however small the file is.
            if budget and known:
                budget.charge_read(size)
            stream = open_stream(self, start, size, force_FAT)
            if budget and not known:
                budget.charge_read(stream.size)
            return stream

        def limited_load_fat(self, header):
            budget = _budget()
            # Each is a sector of the file, so there cannot be more of them.
            # olefile loops over the declared number, up to millions.
            if budget and self.num_difat_sectors > self.nb_sect:
                budget.notes.add("an impossible OLE allocation table")
                raise OSError("more DIFAT sectors than the file holds")
            return load_fat(self, header)

        def limited_load_fat_sect(self, sect):
            budget = _budget()
            if budget is None:
                return load_fat_sect(self, sect)
            # olefile's loop, but appending in place (it copies the whole table
            # for each sector) and stopping once every sector is covered.
            entries = sect if isinstance(sect, array.array) else self.sect2array(sect)
            index = None
            for index in entries:
                if index in (olefile.ENDOFCHAIN, olefile.FREESECT) or len(self.fat) >= self.nb_sect:
                    break
                sector = self.getsect(index)
                budget.charge_read(len(sector))
                self.fat.extend(self.sect2array(sector))
            return index

        def limited_load_directory(self, sect):
            budget = _budget()
            if budget:
                # Follow the chain first: olefile reads it whole, then parses it.
                per_sector = self.sectorsize // 128
                count, index = 0, sect
                while index < len(self.fat) and count <= MAX_DIR_ENTRIES:
                    count += per_sector
                    index = self.fat[index]
                budget.charge_entries(count)
            return load_directory(self, sect)

        def limited_decompress(compressed_container):
            budget = _budget()
            data = compressed_container
            if budget is None:
                return decompress_vba(data)
            # Charged first: the library copies the rest of a stream for every
            # match in it, valid or not.
            budget.charge_read(len(data))
            if not data or data[0] != 1:
                return decompress_vba(data)
            # Chunks are independent, so the library gets one at a time and the
            # output can be checked between them.
            out = bytearray()
            pos = 1
            while pos < len(data):
                size = (int.from_bytes(data[pos : pos + 2], "little") & 0x0FFF) + 3
                piece = decompress_vba(bytearray(b"\x01") + data[pos : pos + size])
                pos += size
                budget.charge_output(len(piece))
                out += piece
                if len(out) > MAX_MACRO_STREAM:
                    budget.notes.add("a macro stream was cut")
                    del out[MAX_MACRO_STREAM:]
                    break
            return bytes(out)

        def limited_mso(data):
            budget = _budget()
            if budget is None:
                return extract_mso(data)
            # The offsets the library tries, then each zlib header it can find.
            offsets = [0x32, 0x22A]
            if len(data) >= 0x20:
                offsets.insert(0, int.from_bytes(data[0x1E:0x20], "little") + 46)
            for match in _ZLIB_HEADER.finditer(data):
                if len(offsets) >= _MAX_ZLIB_TRIES:
                    break
                offsets.append(match.start())
            view = memoryview(data)
            for start in offsets:
                budget.charge_read(len(view[start:]))
                try:
                    out, complete = _inflate(view[start:], budget)
                except zlib.error:
                    continue
                if complete:
                    return out
            raise olevba.MsoExtractionError("Unable to decompress data from a MSO/ActiveMime file")

        def limited_inflate(stream, size, chunk_size=4096):
            budget = _budget()
            if budget is None:
                return inflate_storage(stream, size, chunk_size)
            budget.charge_storage()
            data = stream.read(min(size, MAX_READ))
            budget.charge_read(len(data))
            try:
                out, _complete = _inflate(data, budget)
            except zlib.error as err:
                return b"", len(data), err
            return out, len(data), None

        def limited_read_storage(self, storage):
            data = read_storage(self, storage)
            budget = _budget()
            if budget:
                budget.charge_storage()
                budget.charge_read(len(data))
            return data

        olefile.OleFileIO._open = limited_open
        olefile.OleFileIO.loadfat = limited_load_fat
        olefile.OleFileIO.loadfat_sect = limited_load_fat_sect
        olefile.OleFileIO.loaddirectory = limited_load_directory
        olevba.decompress_stream = limited_decompress
        olevba.mso_file_extract = limited_mso
        ppt_parser.iterative_decompress = limited_inflate
        ppt_parser.PptParser.read_vba_storage_data = limited_read_storage
        _install_zip()
        _installed = True
