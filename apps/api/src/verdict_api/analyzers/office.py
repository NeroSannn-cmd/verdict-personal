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
import html
import io
import logging
import re
import zipfile
from collections.abc import Iterator
from typing import Any

from verdict_api.analyzers import _olevba_limits, ole_checks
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
_RELS_FILENAME_RE = re.compile(r"\.rels$", re.IGNORECASE)
# A whole <Relationship> tag, then each attribute in it. Attributes may come in
# any order and use either quote. "<" cannot appear inside a tag, which keeps
# the match linear on unterminated input. The repeats are possessive: a
# backtracking one remembers every step, over 2 GB for an 8 MiB tag.
def _tag_re(name: str) -> re.Pattern[str]:
    """A whole opening tag with this name, under any namespace prefix."""
    attributes = r"""((?:"[^"<]*+"|'[^'<]*+'|[^"'<>]++)*+)"""
    return re.compile(rf"<(?:[\w.-]++:)?{name}(?=[\s/>]){attributes}>")


_REL_TAG_RE = _tag_re("Relationship")
# A workbook's defined names, where Auto_Open is declared.
_DEFINED_NAME_RE = _tag_re("definedName")
_XLM_REL_KINDS = frozenset({"xlmacrosheet", "xlintlmacrosheet"})
_XLM_PART_PREFIX = "xl/macrosheets/"
# An attribute name starts where a run of name characters starts. Without the
# look-behind every position in a long run is tried, which is quadratic.
_REL_ATTR_RE = re.compile(r"""(?<![\w:.-])([\w:.-]++)\s*+=\s*+(?:"([^"]*+)"|'([^']*+)')""")
# External targets that reach the network, compared with "\\" read as "/",
# since Windows takes either. "mhtml:" wraps a web address.
_REMOTE_PREFIXES = ("http:", "https:", "ftp:", "ftps:", "smb:", "file:", "mhtml:", "//")
_MAX_TARGET_LEN = 2048
_MAX_RELS_URLS = 32
# Outside a hyperlink, any scheme counts ("script:" and the like load content).
# One letter before the colon is a drive, not a scheme.
_SCHEME_RE = re.compile(r"[a-z][a-z0-9+.-]++:")
# A file on the reader's own disk. Word records a local template this way.
_LOCAL_FILE_RE = re.compile(r"file:/*+[a-z]:")

# Cap macro count + per-macro source size in the returned info.
_MAX_MACROS = 32
# The olevba parsers this app means to use: olevba.TYPE_OLE, _OpenXML and _PPT.
_OLEVBA_TYPES = ("OLE", "OpenXML", "PPT")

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

# Embedded files are opened one level deep, only to tell a plain one (a chart's
# workbook) from one with something in it that was not analysed.
_MAX_EMBEDDED = 64
_MAX_EMBEDDED_BYTES = 16 * 1024 * 1024  # per file
_MAX_EMBEDDED_TOTAL_BYTES = 32 * 1024 * 1024  # all of them, and their .rels
_PLAIN_SUFFIXES = (
    ".xml", ".rels", ".vml", ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".emf",
    ".wmf", ".tif", ".tiff", ".svg",
)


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
    xlm_triggers: set[str] = set()

    with _olevba_limits.limits() as budget:
        parsed = _scan(data, info, errors)
        if info.has_xlm:  # set here only by a ZIP-based document
            xlm_triggers |= _defined_triggers(data, errors)
    errors.extend(
        f"office: resource limit, {note}; the macro scan is incomplete"
        for note in sorted(budget.notes)
    )
    unread: list[str] = []  # not about macros olevba could have read
    if data.startswith(_OLE_MAGIC):
        ole_checks.inspect(data, info, unread, xlm_triggers)
    if info.encrypted:
        errors.append(
            "office: the file is password-encrypted; its contents and any macros "
            "were not checked"
        )
    # olevba skips a damaged VBA project without raising.
    if (
        info.macro_count == 0
        and (info.has_macros or _has_vba_part(data))
        and not any(e.startswith(_MACRO_ERRORS) for e in errors)
    ):
        errors.append("office: a VBA project is present but no macro could be read")
    errors.extend(unread)
    if data[:2] == b"PK" and _has_unread_embedded(data):
        errors.append("office: an embedded file was not analysed")
    # After the VBA check above, which must not count these as macros it can read.
    if info.has_xlm:
        info.has_macros = True
        info.autoexec_triggers = sorted(xlm_triggers.union(info.autoexec_triggers))
        errors.append(
            "office: Excel 4.0 (XLM) macros found; their formulas were not analysed"
        )
    found = info.external_relationships or info.encrypted or info.has_xlm
    if not parsed and not found:
        return None, errors
    return info, errors


_MACRO_ERRORS = ("office:", "office.detect_vba_macros:", "office.extract_macros:")


def _has_vba_part(data: bytes) -> bool:
    """True if a ZIP-based document lists a VBA project."""
    if data[:2] != b"PK":
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            return any(n.lower().endswith("vbaproject.bin") for n in zf.namelist())
    except Exception:  # noqa: BLE001 - reported by the scans above
        return False


def _has_unread_embedded(data: bytes) -> bool:
    """True if a ZIP-based document carries a file that may hold something.

    An embedded file is a part under ``embeddings/``, or any part that is itself
    an OLE file or a ZIP, whatever it is called. A macro-free Office package
    with nothing loaded from outside is the one kind passed over. Also True
    when the limits stop the check.
    """
    found = total = 0
    try:
        with _olevba_limits.limits() as budget, zipfile.ZipFile(io.BytesIO(data)) as zf:
            for zinfo in zf.infolist()[:_MAX_ZIP_ENTRIES]:
                name = zinfo.filename.lower()
                if name.endswith("/"):
                    continue
                try:
                    with zf.open(zinfo) as fh:
                        head = fh.read(len(_OLE_MAGIC))
                        is_container = head == _OLE_MAGIC or head[:4] == b"PK\x03\x04"
                        if head == _OLE_MAGIC and name.endswith("vbaproject.bin"):
                            is_container = False  # olevba reads it
                        if not is_container and "embeddings/" not in name:
                            continue
                        found += 1
                        body = head + fh.read(_MAX_EMBEDDED_BYTES)
                except Exception:  # noqa: BLE001 - a part that cannot be read
                    return True
                total += len(body)
                if found > _MAX_EMBEDDED or len(body) > _MAX_EMBEDDED_BYTES:
                    return True
                plain_size = _plain_package_size(body)
                if plain_size is None:
                    return True
                total += plain_size
                if total > _MAX_EMBEDDED_TOTAL_BYTES:
                    return True
            # A part the limits cut or left out may have been a container.
            return bool(budget.notes)
    except _olevba_limits.LimitReached:
        return True
    except Exception:  # noqa: BLE001 - reported by the scans above
        return False


def _plain_package_size(body: bytes) -> int | None:
    """The unpacked size of the ``.rels`` parts of an Office package that holds
    only markup and pictures and loads nothing. None for anything else."""
    if body[:4] != b"PK\x03\x04":
        return None
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            entries = zf.infolist()
            if len(entries) > _MAX_ZIP_ENTRIES:
                return None
            names = [e.filename.lower() for e in entries]
            if "[content_types].xml" not in names:
                return None
            for name in names:
                if name.startswith(_XLM_PART_PREFIX) or "embeddings/" in name:
                    return None
                settings = "printersettings" in name and name.endswith(".bin")
                if not (name.endswith(("/", *_PLAIN_SUFFIXES)) or settings):
                    return None
            # ``zipfile`` returns no more than the declared size.
            size = sum(e.file_size for e in entries if _RELS_FILENAME_RE.search(e.filename))
            if size > _MAX_RELS_ENTRY_BYTES:
                return None
            for entry in entries:
                with zf.open(entry) as fh:
                    head = fh.read(len(_OLE_MAGIC))
                if head == _OLE_MAGIC or head[:4] == b"PK\x03\x04":
                    return None
        errors: list[str] = []
        loading: list[str] = []
        xlm: list[str] = []
        _extract_external_relationships(body, errors, loading, xlm)
    except Exception:  # noqa: BLE001 - unreadable, so not known to be plain
        return None
    return None if errors or loading or xlm else size


def _scan(data: bytes, info: OleInfo, errors: list[str]) -> bool:
    """Fill ``info``. False if olevba could not open the file."""
    # ---- OOXML external relationships pass (cheap, no olevba dep) ----
    # Even if olevba below explodes, we want this signal.
    if data[:2] == b"PK":
        try:
            xlm: list[str] = []
            info.external_relationships = _extract_external_relationships(
                data, errors, info.external_loading, xlm
            )
            info.has_xlm = bool(xlm)
        except Exception as e:  # noqa: BLE001
            errors.append(f"office.rels: {e.__class__.__name__}")

    # ---- Macro extraction via olevba ----
    try:
        if _macro_parts_too_large(data):
            errors.append("office: embedded macro parts too large; macro scan skipped")
            return True
        try:
            from oletools.olevba import VBA_Parser  # type: ignore[import-untyped]
        except ImportError as e:
            errors.append(f"office: olevba import failed: {e.__class__.__name__}")
            # Still return the rels info we collected.
            return True
        return _scan_macros(VBA_Parser, data, info, errors)
    except _olevba_limits.LimitReached:
        return True


def _scan_macros(vba_parser: Any, data: bytes, info: OleInfo, errors: list[str]) -> bool:
    """Fill ``info`` from the file's VBA. False if olevba could not open it.

    ``info`` is filled as each module is read, so that a scan stopped by a
    resource limit keeps what it found.
    """
    # For anything else olevba guesses a type from the content, which reaches
    # parsers this app has set no limit on.
    if not (data.startswith(_OLE_MAGIC) or _zip_opens(data)):
        errors.append("office: not an OLE file or a readable ZIP; macros were not checked")
        return False
    try:
        parser = vba_parser("upload", data=data)
    except Exception as e:  # noqa: BLE001
        # Not a parseable Office file (or hand-crafted to crash olevba).
        errors.append(f"office: olevba parse failed ({e.__class__.__name__})")
        return False

    try:
        if getattr(parser, "type", None) not in _OLEVBA_TYPES:
            errors.append("office: an unexpected document form; macros were not checked")
            return False
        try:
            info.has_macros = bool(parser.detect_vba_macros())
        except Exception as e:  # noqa: BLE001
            errors.append(f"office.detect_vba_macros: {e.__class__.__name__}")

        if info.has_macros:
            try:
                # extract_macros() yields (filename, stream_path, vba_filename, vba_code)
                seen_triggers: set[str] = set()
                seen_patterns: set[str] = set()
                for _, _, _vba_filename, vba_code in parser.extract_macros():
                    if info.macro_count >= _MAX_MACROS:
                        errors.append(f"office: only the first {_MAX_MACROS} modules were read")
                        break
                    info.macro_count += 1
                    if not vba_code:
                        continue
                    source = vba_code if isinstance(vba_code, str) else _safe_decode(vba_code)
                    _scan_macro_source(source, seen_triggers, seen_patterns)
                    info.autoexec_triggers = sorted(seen_triggers)
                    info.suspicious_patterns = sorted(seen_patterns)
            except Exception as e:  # noqa: BLE001
                errors.append(f"office.extract_macros: {e.__class__.__name__}")
    finally:
        with contextlib.suppress(Exception):
            parser.close()

    return True


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _zip_opens(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)):
            return True
    except Exception:  # noqa: BLE001 - whatever stops zipfile, it is not opened
        return False


def _macro_parts_too_large(data: bytes) -> bool:
    """True if a ZIP-based document's OLE parts would exhaust memory."""
    buf = io.BytesIO(data)
    if not zipfile.is_zipfile(buf):
        return False
    total = 0
    try:
        with zipfile.ZipFile(buf) as zf:
            # By name, as olevba reads them: every listing of a repeated name
            # gets the last entry of that name.
            names = zf.namelist()
            if len(names) > _MAX_ZIP_ENTRIES:
                return True
            for name in names:
                try:
                    with zf.open(name) as fh:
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


def _decode_xml(raw: bytes) -> str:
    """UTF-16 with or without a byte-order mark, else UTF-8."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        encoding = "utf-16"
    elif raw[:1] == b"\0":
        encoding = "utf-16-be"
    elif raw[1:2] == b"\0":
        encoding = "utf-16-le"
    else:
        encoding = "utf-8"
    return raw.decode(encoding, errors="replace")


def _external_targets(
    raw: bytes, xlm: list[str] | None = None
) -> Iterator[tuple[str, bool]]:
    """``(target, loads)`` for each external relationship in one ``.rels`` part
    that points at the network (web or file share).

    ``loads`` is True for every relationship type but a hyperlink, which is only
    followed when the reader clicks it. An attached template, an OLE object, a
    frame or a linked picture is fetched by Office itself.

    A relationship to an Excel 4.0 macro sheet, which is internal, is noted in
    ``xlm``.
    """
    for tag in _REL_TAG_RE.finditer(_decode_xml(raw)):
        target = mode = kind = ""
        for attr in _REL_ATTR_RE.finditer(tag.group(1)):
            name = attr.group(1)
            if name not in ("Target", "TargetMode", "Type"):
                continue
            value = html.unescape(attr.group(2) or attr.group(3) or "")
            if name == "Target":
                target = value.strip()
            elif name == "Type":
                kind = value.strip().rpartition("/")[2].lower()
            else:
                mode = value.lower()
        if xlm is not None and not xlm and kind in _XLM_REL_KINDS:
            xlm.append(kind)
        if mode != "external":
            continue
        start = target[:64].replace("\\", "/").lower()
        remote = start.startswith(_REMOTE_PREFIXES)
        if kind == "hyperlink":
            if remote:
                yield target, False
        elif remote or (kind and _SCHEME_RE.match(start)):
            yield target, not _LOCAL_FILE_RE.match(start)


def _external_urls(raw: bytes) -> list[str]:
    """The targets alone, whatever their relationship type."""
    return [target for target, _ in _external_targets(raw)]


def _defined_triggers(zip_bytes: bytes, errors: list[str]) -> set[str]:
    """The names a ZIP-based workbook runs by itself. ``.xlsb`` keeps them in a
    binary part, which is not read."""
    triggers: set[str] = set()
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for zinfo in zf.infolist()[:_MAX_ZIP_ENTRIES]:
                if not zinfo.filename.lower().endswith("workbook.xml"):
                    continue
                limit = min(_MAX_RELS_ENTRY_BYTES, _MAX_RELS_TOTAL_BYTES - total)
                with zf.open(zinfo) as fh:
                    raw = fh.read(limit + 1)
                if len(raw) > limit:
                    note = "office: the workbook part is too large; names were cut"
                    if note not in errors:
                        errors.append(note)
                    raw = raw[:limit]
                total += len(raw)
                for tag in _DEFINED_NAME_RE.finditer(_decode_xml(raw)):
                    for attr in _REL_ATTR_RE.finditer(tag.group(1)):
                        if attr.group(1) != "name":
                            continue
                        value = html.unescape(attr.group(2) or attr.group(3) or "")
                        if trigger := ole_checks.auto_trigger(value):
                            triggers.add(trigger)
                if total >= _MAX_RELS_TOTAL_BYTES:  # the budget is spent
                    break
    except _olevba_limits.LimitReached:
        errors.append("office: resource limit; the workbook names were not all read")
    except Exception as e:  # noqa: BLE001
        errors.append(f"office: the workbook names could not be read ({e.__class__.__name__})")
    return triggers


def _extract_external_relationships(
    zip_bytes: bytes,
    errors: list[str],
    loading: list[str] | None = None,
    xlm: list[str] | None = None,
) -> list[str]:
    """Walk the .rels files inside an OOXML zip and return external URLs.

    Targets that load content are also added to ``loading`` and listed first, so
    that no number of hyperlinks can push one out of the capped list.

    Zip-bomb bounds: each part is read as a stream to at most
    ``_MAX_RELS_ENTRY_BYTES`` (the declared size is attacker-supplied, so it is
    not trusted), all parts together to ``_MAX_RELS_TOTAL_BYTES``, and only the
    first ``_MAX_ZIP_ENTRIES`` members are scanned. Anything left unread is
    added to ``errors``, so a partial scan never looks like a clean one.
    """
    loads: list[str] = [] if loading is None else loading
    links: list[str] = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            entries = zf.infolist()
            if len(entries) > _MAX_ZIP_ENTRIES:
                errors.append(f"office.rels: only the first {_MAX_ZIP_ENTRIES} parts were scanned")
            for zinfo in entries[:_MAX_ZIP_ENTRIES]:
                if xlm == [] and zinfo.filename.lower().startswith(_XLM_PART_PREFIX):
                    xlm.append("part")
                if not _RELS_FILENAME_RE.search(zinfo.filename):
                    continue
                limit = min(_MAX_RELS_ENTRY_BYTES, _MAX_RELS_TOTAL_BYTES - total)
                if limit <= 0:
                    errors.append("office.rels: size budget used up; scan is incomplete")
                    break
                try:
                    with zf.open(zinfo) as fh:
                        raw = fh.read(limit + 1)
                except Exception as e:  # noqa: BLE001
                    note = f"office.rels: a part was unreadable ({e.__class__.__name__})"
                    if note not in errors:
                        errors.append(note)
                    continue
                if len(raw) > limit:
                    errors.append("office.rels: oversized part; only its start was scanned")
                    raw = raw[:limit]
                total += len(raw)
                for url, can_load in _external_targets(raw, xlm):
                    if len(url) > _MAX_TARGET_LEN:
                        url = url[:_MAX_TARGET_LEN]
                        note = "office.rels: a long external target was cut"
                        if note not in errors:
                            errors.append(note)
                    found = loads if can_load else links
                    if url in found:
                        continue
                    if len(found) >= _MAX_RELS_URLS:
                        note = f"office.rels: more than {_MAX_RELS_URLS} external targets"
                        if note not in errors:
                            errors.append(note)
                        continue
                    found.append(url)
    except zipfile.BadZipFile:
        errors.append("office.rels: the ZIP could not be read; external targets were not checked")
    except _olevba_limits.LimitReached:
        pass  # keep the targets found so far
    urls = loads + [u for u in links if u not in loads]
    if len(urls) > _MAX_RELS_URLS:
        note = f"office.rels: more than {_MAX_RELS_URLS} external targets"
        if note not in errors:
            errors.append(note)
    return urls[:_MAX_RELS_URLS]
