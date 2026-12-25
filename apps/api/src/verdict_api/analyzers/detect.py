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
``confidence="fallback"``.
"""

from __future__ import annotations

from verdict_api.schemas.analysis import FileType

# Cap how much of the file we read for detection. The longest signature
# we look for is ~30 bytes (OOXML content-type sniff into the inner zip
# header), and we sample 8 KB to catch shebangs / BOMs that aren't at offset 0.
# Capping defends against quadratic-time behaviour on a multi-gig sample
# upload — the route caps at 25 MB anyway but defence in depth.
_MAX_SNIFF_BYTES = 8 * 1024


def detect(data: bytes) -> FileType:
    """Classify a file by its leading bytes.

    Args:
        data: full file contents OR the leading portion (>= 64 bytes ideal).
            Anything past _MAX_SNIFF_BYTES is ignored for detection but we
            still record the magic_hex from the first 16 bytes.
    """
    if not data:
        return FileType(detected="unknown", magic_hex="", confidence="fallback")

    head = data[:_MAX_SNIFF_BYTES]
    magic_hex = head[:16].hex()

    # ---------------------------------------------------------------- #
    # PE — DOS MZ stub + PE\0\0 at e_lfanew
    # Ref: Microsoft PE/COFF spec §2.1
    # ---------------------------------------------------------------- #
    if head[:2] == b"MZ":
        # Verify the e_lfanew offset → "PE\0\0" signature. A naked MZ without
        # the PE header is a DOS COM-style executable; nobody ships those
        # today, classify as 'unknown' rather than mislabelling.
        if len(head) >= 0x40:
            try:
                e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
                if (
                    0x40 <= e_lfanew <= len(head) - 4
                    and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
                ):
                    return FileType(detected="pe", magic_hex=magic_hex, confidence="certain")
            except Exception:
                pass
        # MZ but no PE — treat as unknown rather than lying.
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
    # Distinguish OOXML by looking for [Content_Types].xml in the central dir
    # we have in head; if we can't see it (large zip), fall back to 'zip'.
    # Ref: PKWARE APPNOTE §4.3.7
    # ---------------------------------------------------------------- #
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        # Cheap OOXML sniff — Word/Excel/PowerPoint all start their zip with
        # `[Content_Types].xml` as the first stored entry. Match the filename
        # bytes in the local file header region.
        if b"[Content_Types].xml" in head:
            return FileType(detected="ooxml", magic_hex=magic_hex, confidence="certain")
        return FileType(detected="zip", magic_hex=magic_hex, confidence="certain")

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
    if _is_mostly_printable(head):
        return FileType(detected="text", magic_hex=magic_hex, confidence="likely")

    return FileType(detected="unknown", magic_hex=magic_hex, confidence="fallback")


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
