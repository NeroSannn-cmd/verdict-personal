"""Magic-byte file-type sniffer.

Why we hand-roll this instead of pulling in ``python-magic`` (which wraps
``libmagic``):

1. **No system-library dependency.** ``libmagic`` is a pain to ship on Alpine
   (a common slim base image), and the wheels for Windows lag behind the source. We only
   need to distinguish ~8 types reliably — the long tail of libmagic's
   detections is overkill.

2. **Predictable surface area.** A hand-rolled sniffer has a finite, auditable
   set of branches. ``libmagic`` will happily classify your PE as
   ``"PE32+ executable for MS Windows 10.50 (console) Intel 80386 32-bit, 7 sections"``
   — a fingerprint that a malware sample could perturb to influence downstream
   prompt content. Our enum-constrained ``DetectedType`` short-circuits that.

3. **The whole point of this layer is routing.** Detect → pick an extractor.
   We don't need an English description, just an enum.

Order of checks matters: zip-of-xml (OOXML) before generic zip, OLECF before
generic, MZ-but-also-DOS-stub before generic MZ, etc. Each branch documents
the spec reference for its magic.

Returns a ``FileType`` model from ``verdict_api.schemas.analysis``. Never
raises — an unrecognisable blob comes back as ``detected="unknown"`` with
``confidence="fallback"``. Where the type decides which analyser runs and it
cannot be settled, a note is added to ``warnings``.
"""

from __future__ import annotations

import codecs
import re

from verdict_api.schemas.analysis import FileType

# Cap on the leading bytes used by the signature and text heuristics. The ZIP
# directory is at the far end of a file, so it is read from the whole file.
_MAX_SNIFF_BYTES = 8 * 1024

_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_CONTENT_TYPES = b"[content_types].xml"
# Office documents hold tens to thousands of parts. The walk of this many
# records takes well under a second; beyond it the answer is "cannot tell".
_MAX_DIRECTORY_ENTRIES = 100_000
# A PDF header with its version, wherever it lies.
_PDF_HEADER_RE = re.compile(rb"%PDF-[12]\.\d")


def _zip_directory(data: bytes) -> tuple[int, int] | None:
    """Where the ZIP directory starts and ends, or None if there is none.

    The end record is found as ``zipfile`` finds it, and the directory is taken
    to end where that record starts, so data before the archive is harmless.
    """
    end = data.rfind(b"PK\x05\x06", max(0, len(data) - 0xFFFF - 22))
    if end < 0 or end + 22 > len(data):
        return None
    size = int.from_bytes(data[end + 12 : end + 16], "little")
    zip64 = end - 76  # the ZIP64 record (56 bytes) and its locator (20)
    if (
        zip64 >= 0
        and data[end - 20 : end - 16] == b"PK\x06\x07"
        and data[zip64 : zip64 + 4] == b"PK\x06\x06"
    ):
        size = int.from_bytes(data[zip64 + 40 : zip64 + 48], "little")
        end = zip64
    pos = end - size
    return (pos, end) if pos >= 0 else None


def _zip_follows_data(data: bytes) -> bool:
    """True if a ZIP archive with at least one entry ends this file."""
    found = _zip_directory(data)
    return found is not None and data[found[0] : found[0] + 4] == b"PK\x01\x02"


def _zip_names(data: bytes) -> tuple[list[bytes], bool]:
    """The entry names in the ZIP directory, lower-cased, and whether it was
    read to its end.

    Only the fixed fields of each record are read; nothing is unpacked.
    """
    names: list[bytes] = []
    found = _zip_directory(data)
    if found is None:
        return names, False
    pos, end = found
    for _ in range(_MAX_DIRECTORY_ENTRIES):
        if pos >= end:
            break
        if pos + 46 > end or data[pos : pos + 4] != b"PK\x01\x02":
            return names, False
        name_len = int.from_bytes(data[pos + 28 : pos + 30], "little")
        extra_len = int.from_bytes(data[pos + 30 : pos + 32], "little")
        comment_len = int.from_bytes(data[pos + 32 : pos + 34], "little")
        names.append(data[pos + 46 : pos + 46 + name_len].lower())
        pos += 46 + name_len + extra_len + comment_len
    return names, pos == end


def _zip_lists_content_types(data: bytes) -> bool | None:
    """Whether the ZIP directory names ``[Content_Types].xml``, the part every
    Office package has. None if the directory cannot be read to its end.
    """
    names, complete = _zip_names(data)
    if _CONTENT_TYPES in names:
        return True
    return False if complete else None


def _is_office_theme(data: bytes) -> bool:
    """True if the archive holds nothing but an Office theme.

    Word and Excel keep the theme of a legacy .doc or .xls as a small package
    inside the file, so finding one is not a sign of anything appended.
    """
    names, complete = _zip_names(data)
    return complete and any(n.startswith(b"theme/") for n in names) and all(
        n in (_CONTENT_TYPES, b"_rels/.rels")
        or (n.startswith(b"theme/") and n.endswith((b".xml", b".xml.rels")))
        for n in names
    )


def detect(data: bytes, warnings: list[str] | None = None) -> FileType:
    """Classify a file.

    Args:
        data: full file contents.
        warnings: notes about analysis that could not be ruled in or out are
            appended here.
    """
    result = _classify(data, warnings if warnings is not None else [])
    if warnings is None:
        return result
    # An archive or document behind other data gets no analysis of its own.
    # Say so.
    if (
        result.detected not in ("ooxml", "zip")
        and data[:4] not in _ZIP_MAGICS
        and not (result.detected == "ole" and _is_office_theme(data))
    ):
        if _zip_lists_content_types(data):
            warnings.append(
                "detect: an Office package follows other data in this file; "
                "Office analysis was not run"
            )
        elif _zip_follows_data(data):
            warnings.append(
                "detect: a ZIP archive follows other data in this file; "
                "it was not unpacked or analysed"
            )
    if (
        result.detected in ("unknown", "text", "script")
        and _PDF_HEADER_RE.search(data)
        and b"%%EOF" in data
    ):
        warnings.append(
            "detect: a PDF starts further into this file; PDF analysis was not run"
        )
    return result


def _classify(data: bytes, warnings: list[str]) -> FileType:
    if not data:
        return FileType(detected="unknown", magic_hex="", confidence="fallback")

    head = data[:_MAX_SNIFF_BYTES]
    magic_hex = head[:16].hex()

    # ---------------------------------------------------------------- #
    # PE — DOS MZ stub + PE\0\0 at e_lfanew
    # Ref: Microsoft PE/COFF spec §2.1
    # ---------------------------------------------------------------- #
    if head[:2] == b"MZ":
        # The "PE\0\0" signature sits at e_lfanew, which may be anywhere in the
        # file, so it is checked against the whole of it. A naked MZ without
        # the PE header is a DOS executable; classify as 'unknown' rather than
        # mislabelling.
        if len(data) >= 0x40:
            e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
            if (
                0x40 <= e_lfanew <= len(data) - 4
                and data[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
            ):
                return FileType(detected="pe", magic_hex=magic_hex, confidence="certain")
        warnings.append("detect: MZ file with no readable PE header; PE analysis was not run")
        return FileType(detected="unknown", magic_hex=magic_hex, confidence="fallback")

    # ---------------------------------------------------------------- #
    # OLE Compound File — legacy Office (.doc, .xls, .ppt) + MSI
    # Magic: D0 CF 11 E0 A1 B1 1A E1
    # Ref: [MS-CFB] §2.2
    # ---------------------------------------------------------------- #
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return FileType(detected="ole", magic_hex=magic_hex, confidence="certain")

    # ---------------------------------------------------------------- #
    # ZIP — covers OOXML (docx/xlsx/pptx), JAR, APK, EPUB, generic zip
    # Magic: PK\x03\x04 (or PK\x05\x06 for empty, PK\x07\x08 for spanned)
    # OOXML is a zip whose directory lists [Content_Types].xml. The name may
    # also show up in the first bytes, which still counts if the directory is
    # damaged or says otherwise.
    # Ref: PKWARE APPNOTE §4.3.7
    # ---------------------------------------------------------------- #
    if head[:4] in _ZIP_MAGICS:
        listed = _zip_lists_content_types(data)
        confidence = "likely" if listed is None else "certain"
        if listed or b"[Content_Types].xml" in head:
            if listed is None:
                warnings.append(
                    "detect: the ZIP directory could not be read; Office analysis "
                    "may be incomplete"
                )
            return FileType(detected="ooxml", magic_hex=magic_hex, confidence=confidence)
        if listed is None:
            warnings.append(
                "detect: the ZIP directory could not be read, so this may be an "
                "Office document; Office analysis was not run"
            )
        return FileType(detected="zip", magic_hex=magic_hex, confidence=confidence)

    # ---------------------------------------------------------------- #
    # PDF — %PDF-1.x
    # Ref: ISO 32000-1 §7.5.2 (must appear in first 1024 bytes per spec
    # but is at offset 0 in 99.9% of real files; we accept either)
    # ---------------------------------------------------------------- #
    if head[:5] == b"%PDF-":
        return FileType(detected="pdf", magic_hex=magic_hex, confidence="certain")
    # Some samples have a UTF-8 BOM or junk header before %PDF — accept if
    # it's in the first 1 KB per spec. Mark 'likely' since this opens a
    # smuggling-flavoured edge case (PDF embedded inside another container).
    if b"%PDF-" in head[:1024]:
        return FileType(detected="pdf", magic_hex=magic_hex, confidence="likely")

    # ---------------------------------------------------------------- #
    # ELF — 7F 45 4C 46
    # Ref: System V ABI §4.1
    # ---------------------------------------------------------------- #
    if head[:4] == b"\x7fELF":
        return FileType(detected="elf", magic_hex=magic_hex, confidence="certain")

    # ---------------------------------------------------------------- #
    # Mach-O — multiple magic numbers (32/64-bit, big/little endian, fat)
    # Refs: <mach-o/loader.h> MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64,
    # FAT_MAGIC, FAT_CIGAM
    # ---------------------------------------------------------------- #
    if head[:4] in (
        b"\xfe\xed\xfa\xce",  # MH_MAGIC      (32-bit BE)
        b"\xce\xfa\xed\xfe",  # MH_CIGAM      (32-bit LE)
        b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64   (64-bit BE)
        b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64   (64-bit LE)
        b"\xca\xfe\xba\xbe",  # FAT_MAGIC     (universal — also Java .class! disambiguated below)
        b"\xbe\xba\xfe\xca",  # FAT_CIGAM
    ):
        # CAFEBABE collision with Java .class — Java has bytes 4-7 ==
        # minor.major (typically 0x0000003X). Mach-O fat has nfat_arch which
        # is bounded but unconstrained. Cheap discriminator: Java class major
        # version is in the 45..65 range (JDK 1.1..21); if bytes 4-7 are
        # within that, prefer 'unknown' over a false Mach-O. Edge cases here
        # don't matter much — we don't have a Mach-O analyser anyway, the
        # 'macho' classification just routes to strings + IOC fallback.
        if head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8:
            major = int.from_bytes(head[6:8], "big")
            if 45 <= major <= 65:
                return FileType(
                    detected="unknown", magic_hex=magic_hex, confidence="fallback"
                )
        return FileType(detected="macho", magic_hex=magic_hex, confidence="certain")

    # ---------------------------------------------------------------- #
    # Script heuristics — shebang or known-text signatures
    # These are 'likely' not 'certain' because text classification is
    # always probabilistic.
    # ---------------------------------------------------------------- #
    if head[:2] == b"#!":
        return FileType(detected="script", magic_hex=magic_hex, confidence="likely")
    # PowerShell script — common prefixes. Not a magic byte per se but
    # common enough in the malware-analysis surface that catching it as
    # 'script' (instead of 'text') saves an extractor branch.
    lowered_head = head[:512].lower()
    if any(
        m in lowered_head
        for m in (b"param(", b"function ", b"$psversiontable", b"invoke-expression", b"iex(")
    ):
        return FileType(detected="script", magic_hex=magic_hex, confidence="likely")

    # ---------------------------------------------------------------- #
    # Plain text — printable-ASCII ratio in the head
    # ---------------------------------------------------------------- #
    if _is_mostly_printable(head) or _is_unicode_text(head, whole=len(data) <= len(head)):
        return FileType(detected="text", magic_hex=magic_hex, confidence="likely")

    return FileType(detected="unknown", magic_hex=magic_hex, confidence="fallback")


# Controls that no text holds; tab, line ends and form feed are not among them.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")


def _is_unicode_text(head: bytes, *, whole: bool) -> bool:
    """True if ``head`` is UTF-8, or UTF-16 with its mark, without stray control
    characters: text in an alphabet the ASCII count does not know."""
    encoding = "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        # A head cut from a longer file may end inside a character.
        text = codecs.getincrementaldecoder(encoding)().decode(head, final=whole)
    except UnicodeDecodeError:
        return False
    return bool(text) and not _CONTROL_RE.search(text)


def _is_mostly_printable(data: bytes, threshold: float = 0.9) -> bool:
    """Cheap printable-ratio check for text classification.

    Counts bytes in the printable ASCII range (0x20..0x7E) plus common
    whitespace (tab, newline, carriage return) and divides by total. Anything
    over ``threshold`` is text-shaped.

    Skips the BOM at offset 0 to avoid penalising UTF-8 / UTF-16 BOMs.
    """
    if not data:
        return False
    sample = data
    # Strip BOM if present so the ratio reflects the content, not the encoding marker.
    if sample.startswith(b"\xef\xbb\xbf"):
        sample = sample[3:]
    if not sample:
        return False
    printable = sum(
        1 for b in sample if 0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D)
    )
    return (printable / len(sample)) >= threshold
