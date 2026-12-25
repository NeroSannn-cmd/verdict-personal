"""Microsoft Office macro-malware static analyser.

Covers both formats:
- **OLE Compound File** — legacy .doc / .xls / .ppt. ``oletools.olevba`` walks
  the storage tree and extracts VBA source from the ``Macros/`` stream.
- **OOXML** — modern .docx / .xlsx / .pptx (zip of XML). Macros live in
  ``vbaProject.bin`` inside the zip, which is itself an OLE stream. ``olevba``
  handles both transparently — same API, same result shape.

What we extract:
1. **Has macros at all?** A clean .docx has no ``vbaProject.bin``. Just the
   presence of macros is half the verdict.
2. **AutoExec triggers.** ``AutoOpen``, ``Document_Open``, ``Workbook_Open``,
   ``Auto_Open`` — sub names Office runs on document load. Macros without
   any of these need user interaction; macros with them fire on open.
3. **Suspicious patterns.** ``olevba`` ships a built-in pattern set
   (``oletools.olevba.IOCS_REGEX``-ish) but we use ``olevba.detect_*`` instead
   so we control the list and don't ship olevba's English descriptions into
   our prompt budget. Curated keywords: Shell/CreateObject/WScript/PowerShell/
   base64/StrReverse — the canonical macro-malware fingerprints.
4. **External relationships.** OOXML ``.rels`` files declare external
   templates; remote-template-injection attacks plant a Word/RTF stub that
   pulls a malicious template from an attacker-controlled URL on open. We
   extract those URLs into ``external_relationships`` even when there are
   no macros — the doc itself is the payload vector.

Robustness contract: never raises. Some samples crash olevba (unicode in
macro source, bad CRCs, intentional structural damage) — those get absorbed
into ``errors`` and we return whatever ``has_macros`` we could determine.

Bounds:
- Max file size — olevba's whole-file load could OOM on a giant zip; cap at
  the route's 25 MB ceiling, plus a small headroom.
- Macro count cap — defends a "macro fork bomb" sample with thousands of
  empty macros from blowing the response size.
"""

from __future__ import annotations

import contextlib
import io
import logging
import re
import zipfile
from typing import Any

from verdict_api.schemas.analysis import OleInfo

logger = logging.getLogger("verdict.analyzers.office")

_MAX_OFFICE_BYTES = 32 * 1024 * 1024  # defence-in-depth on 25 MB route cap

# AutoExec triggers per olevba's well-known list. Lowercased for case-insensitive
# compare; macros names in VBA source are case-insensitive at execution time.
_AUTOEXEC_TRIGGERS = frozenset(
    {
        "autoopen",
        "auto_open",
        "auto open",
        "autoclose",
        "auto_close",
        "autoexec",
        "auto_exec",
        "autoexit",
        "auto_exit",
        "document_open",
        "documentopen",
        "document_close",
        "documentclose",
        "document_new",
        "document_beforeclose",
        "workbook_open",
        "workbookopen",
        "workbook_activate",
        "workbook_beforeclose",
        "worksheet_activate",
        "auto_new",
    }
)

# Suspicious VBA patterns — keyword-shaped, regex-anchored on word boundary so
# we don't flag a substring inside a longer identifier. Lowercased + pattern
# stored ready-to-compile.
_SUSPICIOUS_PATTERNS = [
    r"\bshell\b",
    r"\bcreateobject\b",
    r"\bgetobject\b",
    r"\bwscript\.shell\b",
    r"\bwscript\.network\b",
    r"\bscripting\.filesystemobject\b",
    r"\bpowershell\b",
    r"\bbase64\b",
    r"\bfrombase64string\b",
    r"\bstrreverse\b",
    r"\bxmlhttp\b",
    r"\bmsxml2\b",
    r"\bdownloadfile\b",
    r"\burlmon\b",
    r"\bwininet\b",
    r"\bregwrite\b",
    r"\benvironment\b",
    r"\bvirtualalloc\b",
    r"\bcallbyname\b",
]
_SUSPICIOUS_REGEX = re.compile("|".join(_SUSPICIOUS_PATTERNS), re.IGNORECASE)

# OOXML external-relationship sniff. The interesting bit is rels of type
# `oleObject` or `attachedTemplate` pointing at http(s) URLs (remote
# template injection / remote OLE).
_RELS_FILENAME_RE = re.compile(r"\.rels$")
_EXTERNAL_REL_RE = re.compile(
    rb'Target="(?P<url>https?://[^"]+)"\s+TargetMode="External"',
    re.IGNORECASE,
)

# Cap macro count + per-macro source size in the returned info.
_MAX_MACROS = 32

# Zip-bomb caps for OOXML .rels extraction (sanity audit F3, 2026-06-04).
# A legitimate .rels manifest is a few KB of XML; these bounds are generous for
# real documents but slam the door on a decompression bomb on the 512 MB VM.
_MAX_RELS_ENTRY_BYTES = 8 * 1024 * 1024  # per-entry decompressed ceiling
_MAX_RELS_TOTAL_BYTES = 32 * 1024 * 1024  # running decompressed budget
_MAX_ZIP_ENTRIES = 4096  # central-directory scan ceiling

# olevba reads every ZIP part that starts with the OLE signature fully into
# memory, so those parts are measured (actual, not declared size) first.
_OLE_MAGIC = bytes.fromhex("d0cf11e0a1b11ae1")
_MAX_OLE_PART_BYTES = 16 * 1024 * 1024
_MAX_OLE_TOTAL_BYTES = 32 * 1024 * 1024


def analyze(data: bytes) -> tuple[OleInfo | None, list[str]]:
    """Extract macro + external-relationship facts from an Office document.

    Args:
        data: full file contents (OLE or OOXML).

    Returns:
        ``(OleInfo or None, errors)``. ``None`` only when we couldn't even
        determine if it's an Office file. A successful "no macros found" still
        returns a populated OleInfo with ``has_macros=False``.
    """
    if not data:
        return None, ["office: empty input"]
    if len(data) > _MAX_OFFICE_BYTES:
        return None, [f"office: skipped, size {len(data)} > {_MAX_OFFICE_BYTES}"]

    errors: list[str] = []
    info = OleInfo()

    # ---- OOXML external relationships pass (cheap, no olevba dep) ----
    # Even if olevba below explodes, we want this signal.
    if data[:4] == b"PK\x03\x04":
        try:
            info.external_relationships = _extract_external_relationships(data)
        except Exception as e:  # noqa: BLE001
            errors.append(f"office.rels: {e.__class__.__name__}")

    # ---- Macro extraction via olevba ----
    if _macro_parts_too_large(data):
        errors.append("office: embedded macro parts too large; macro scan skipped")
        return info, errors

    try:
        from oletools.olevba import VBA_Parser  # type: ignore[import-untyped]
    except ImportError as e:
        errors.append(f"office: olevba import failed: {e.__class__.__name__}")
        # Still return the rels info we collected.
        return info, errors

    parser = None
    try:
        parser = VBA_Parser("upload", data=data)
    except Exception as e:  # noqa: BLE001
        # Not a parseable Office file (or hand-crafted to crash olevba).
        # If we got rels info above, return it; otherwise None.
        errors.append(f"office: olevba parse failed ({e.__class__.__name__})")
        return (info if info.external_relationships else None), errors

    try:
        try:
            info.has_macros = bool(parser.detect_vba_macros())
        except Exception as e:  # noqa: BLE001
            errors.append(f"office.detect_vba_macros: {e.__class__.__name__}")

        if info.has_macros:
            try:
                # extract_macros() yields (filename, stream_path, vba_filename, vba_code)
                seen_triggers: set[str] = set()
                seen_patterns: set[str] = set()
                count = 0
                for _, _, _vba_filename, vba_code in parser.extract_macros():
                    if count >= _MAX_MACROS:
                        break
                    count += 1
                    if not vba_code:
                        continue
                    source = vba_code if isinstance(vba_code, str) else _safe_decode(vba_code)
                    _scan_macro_source(source, seen_triggers, seen_patterns)
                info.macro_count = count
                info.autoexec_triggers = sorted(seen_triggers)
                info.suspicious_patterns = sorted(seen_patterns)
            except Exception as e:  # noqa: BLE001
                errors.append(f"office.extract_macros: {e.__class__.__name__}")
    finally:
        with contextlib.suppress(Exception):
            parser.close()

    return info, errors


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _macro_parts_too_large(data: bytes) -> bool:
    """True if a ZIP-based document's OLE parts would exhaust memory."""
    buf = io.BytesIO(data)
    if not zipfile.is_zipfile(buf):
        return False
    total = 0
    try:
        with zipfile.ZipFile(buf) as zf:
            entries = zf.infolist()
            if len(entries) > _MAX_ZIP_ENTRIES:
                return True
            for zinfo in entries:
                try:
                    with zf.open(zinfo) as fh:
                        chunk = fh.read(len(_OLE_MAGIC))
                        if chunk != _OLE_MAGIC:
                            continue
                        size = 0
                        while chunk:
                            size += len(chunk)
                            total += len(chunk)
                            if size > _MAX_OLE_PART_BYTES or total > _MAX_OLE_TOTAL_BYTES:
                                return True
                            chunk = fh.read(1024 * 1024)
                except Exception:  # noqa: BLE001 — unreadable here, unreadable to olevba
                    continue
    except zipfile.BadZipFile:
        return False
    return False


def _scan_macro_source(
    source: str,
    seen_triggers: set[str],
    seen_patterns: set[str],
) -> None:
    """Walk one VBA source body, populating the trigger + pattern sets in-place."""
    lower_src = source.lower()

    # AutoExec triggers — look for `Sub <trigger>` or `Function <trigger>`.
    # The trigger names themselves are unique enough that a substring match is
    # safe here (Word's macro engine matches by sub name, not signature).
    for trig in _AUTOEXEC_TRIGGERS:
        if trig in lower_src:
            seen_triggers.add(trig)

    for m in _SUSPICIOUS_REGEX.finditer(source):
        # Store the literal matched token, not the regex pattern. Bounds the
        # set size by what's actually present.
        seen_patterns.add(m.group(0).lower())


def _safe_decode(raw: Any) -> str:
    """olevba sometimes returns bytes for vba_code on malformed projects."""
    if isinstance(raw, bytes):
        try:
            return raw.decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return raw.decode("latin-1", errors="replace")
    return str(raw or "")


def _extract_external_relationships(zip_bytes: bytes) -> list[str]:
    """Walk the .rels files inside an OOXML zip and return external URLs.

    Zip-bomb hardening (sanity audit F3, 2026-06-04)
    ------------------------------------------------
    ``zf.read(name)`` decompresses the ENTIRE entry into memory. A
    decompression-bomb sample (a few-KB ``.rels`` whose DEFLATE stream expands
    to gigabytes) would OOM the 512 MB Fly VM and take the whole machine down.
    We therefore bound three independent axes before ever calling ``read``:

    * **Per-entry declared size** — skip any ``.rels`` whose ``ZipInfo.file_size``
      (uncompressed size from the central directory) exceeds
      ``_MAX_RELS_ENTRY_BYTES``. ``.rels`` files are tiny XML manifests; a
      multi-MB one is pathological, not legitimate.
    * **Running decompressed total** — stop once the sum of decompressed
      ``.rels`` bytes crosses ``_MAX_RELS_TOTAL_BYTES``, so many medium entries
      can't add up to an OOM either.
    * **Entry-count ceiling** — only scan the first ``_MAX_ZIP_ENTRIES`` members
      so a zip with millions of central-directory records can't pin the CPU.

    ``ZipInfo.file_size`` is attacker-supplied (it's just a central-directory
    header field), so the declared-size check is only a cheap *fast-path*, NOT
    the load-bearing defence. The actual guard is the **streaming read**: we
    open the member and read at most ``_MAX_RELS_ENTRY_BYTES + 1`` *decompressed*
    bytes via ``ZipExtFile.read(n)`` (which decompresses lazily and stops at
    ``n``), so even a member whose header lies low (declares 1 KB, deflate
    stream expands to 2 GB) can never pull more than ~8 MB into memory before we
    notice it overran and skip it. ``zf.read(zinfo)`` (whole-member) was the
    original OOM vector on the 512 MB VM; the bounded read closes it.
    """
    urls: list[str] = []
    total_decompressed = 0
    entries_scanned = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for zinfo in zf.infolist():
                entries_scanned += 1
                if entries_scanned > _MAX_ZIP_ENTRIES:
                    logger.warning(
                        "office: zip entry-count cap (%d) hit; stopping .rels scan",
                        _MAX_ZIP_ENTRIES,
                    )
                    break
                if not _RELS_FILENAME_RE.search(zinfo.filename):
                    continue
                # Pre-filter on the declared uncompressed size. A legitimate
                # .rels manifest is < 64 KB; anything multi-MB is a bomb.
                if zinfo.file_size > _MAX_RELS_ENTRY_BYTES:
                    logger.warning(
                        "office: skipping oversized .rels (%d bytes declared) — "
                        "possible decompression bomb",
                        zinfo.file_size,
                    )
                    continue
                if total_decompressed + zinfo.file_size > _MAX_RELS_TOTAL_BYTES:
                    logger.warning(
                        "office: .rels decompression budget (%d bytes) exhausted; stopping scan",
                        _MAX_RELS_TOTAL_BYTES,
                    )
                    break
                # Streaming bounded read — the load-bearing defence. Read at most
                # _MAX_RELS_ENTRY_BYTES + 1 *decompressed* bytes. A lying
                # central-directory file_size (declares small, decompresses huge)
                # cannot OOM the 512 MB VM: ZipExtFile.read(n) decompresses lazily
                # and stops after n bytes regardless of the header's claim.
                try:
                    with zf.open(zinfo) as fh:
                        raw = fh.read(_MAX_RELS_ENTRY_BYTES + 1)
                except Exception:  # noqa: BLE001
                    continue
                if len(raw) > _MAX_RELS_ENTRY_BYTES:
                    # Header lied about file_size; the real stream overran the
                    # per-entry cap. Skip it — never trust the declared size.
                    logger.warning(
                        "office: .rels actual decompressed size exceeded per-entry "
                        "cap (%d bytes) — possible decompression bomb; skipping",
                        _MAX_RELS_ENTRY_BYTES,
                    )
                    continue
                total_decompressed += len(raw)
                if total_decompressed > _MAX_RELS_TOTAL_BYTES:
                    # Cumulative real bytes blew the total budget.
                    logger.warning(
                        "office: .rels actual decompressed size exceeded budget; stopping scan"
                    )
                    break
                for m in _EXTERNAL_REL_RE.finditer(raw):
                    url = m.group("url").decode("ascii", errors="replace")
                    if url not in urls:
                        urls.append(url)
                if len(urls) >= 32:  # cap, same rationale as imports cap
                    break
    except zipfile.BadZipFile:
        return urls
    return urls
