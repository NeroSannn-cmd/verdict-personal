"""PDF static analyser.

What we extract for the M2 MVP:

1. **Page count** — sanity context for the rest of the analysis.
2. **/JS or /JavaScript** — embedded JavaScript objects. Almost all
   PDF-borne exploits use JS to set up the heap before the bug fires.
3. **/Launch** — invokes an external program when the PDF is opened. Adobe
   has restricted this since Reader 9+ but older readers / pirated builds
   still honour it. Heavily abused by macro-replacement attacks.
4. **/OpenAction** — auto-executes an action on open. Combined with /JS or
   /Launch this is the auto-pwn shape.
5. **/EmbeddedFile** — files attached inside the PDF. Used to smuggle
   secondary payloads past mail gateways that scan the outer container.
6. **/URI** — outbound URLs, often phishing destinations on the click of an
   annotation. They, and the JavaScript, are given to the indicator scans.

Where the facts come from:
- Every object the cross-reference tables list is read and decoded, object
  streams included, so a compressed or ``#xx``-escaped name is found. A walk
  that fails says so in ``errors``: the file was then not read.
- Only if it fails are the raw bytes searched for the names instead. After a
  sound walk the raw search only notes long names the walk did not meet
  (``unconfirmed_keywords``): an object outside the tables. Short names such as
  ``/JS`` turn up by chance in compressed data and are ignored.

Robustness contract: never raises. Anything pypdf chokes on gets absorbed.
Returns whatever combination of structured + byte-level facts we could
extract.

Bounds:
- Max size — defence-in-depth on the route cap.
- Page-count cap on the structured walk — pypdf is O(n_pages * n_objects);
  a 50k-page PDF could DoS the worker. We stop counting at the cap and flag.
- Time limit on the walk (``_MAX_WALK_SECONDS``), for trees that are slow to
  read however few pages they hold.
"""

from __future__ import annotations

import io
import logging
import re
import time
from typing import Any

from verdict_api.schemas.analysis import PdfInfo

logger = logging.getLogger("verdict.analyzers.pdf")
# pypdf logs a line for each defect it meets, quoting the file: a padded upload
# wrote hundreds of thousands. Failures are reported in ``errors`` instead.
logging.getLogger("pypdf").setLevel(logging.CRITICAL)

_MAX_PDF_BYTES = 32 * 1024 * 1024
_MAX_PAGES_TO_WALK = 1000  # most real PDFs are <100 pages; cap for DoS resistance

# pypdf searches the whole file for each object it is told of but cannot find, so
# a page tree of missing objects costs references times file size.
_MAX_WALK_SECONDS = 5.0

# Suspicious keywords — PDF dictionary entry names. These are the canonical
# markers a sandbox would alert on at the file-format level. /OpenAction with
# /JS is the auto-exec-on-open shape; /Launch is the external-program shape;
# /EmbeddedFile is the smuggled-payload shape.
_SUSPICIOUS_KEYWORDS = [
    "/JS",
    "/JavaScript",
    "/Launch",
    "/OpenAction",
    "/AA",              # AdditionalActions
    "/EmbeddedFile",
    "/EmbeddedFiles",
    "/JBIG2Decode",     # CVE-2008-2992-class decoder bugs
    "/RichMedia",       # Flash-embed surface
    "/SubmitForm",      # data-exfil shape
    "/GoToR",           # remote-target navigation
    "/GoToE",           # embedded-target navigation
    "/ImportData",
]

# Raw-bytes patterns. Bytes not text because pypdf has finished with the file
# by the time we scan, and we don't want to decode 25 MB of latin-1.
_SUSPICIOUS_BYTES = [(k, k.encode("ascii")) for k in _SUSPICIOUS_KEYWORDS]

# The walk over every listed object. Real documents hold hundreds to some
# thousands of objects.
_MAX_OBJECTS = 50_000
_MAX_NODES = 1_000_000  # dictionaries, arrays and their entries together
_MAX_TEXT = 256 * 1024  # characters of JavaScript and addresses kept
# Names long enough not to appear by chance in compressed data.
_LONG_NAMES = ("/JavaScript", "/Launch", "/OpenAction", "/EmbeddedFile", "/EmbeddedFiles")

# Embedded filename pull — /F (file spec) entries inside /EmbeddedFile dicts.
# Best-effort regex; structurally we'd want to walk the object tree but this
# catches the common case where the filename is a literal string.
# Possessive: giving characters back cannot produce a match, and costs 10x.
_EMBEDDED_FN_RE = re.compile(rb"/F\s*+\(([^)]{1,255}+)\)")


class _OutOfTime(BaseException):
    """Not an ``Exception``: pypdf catches those and carries on."""


def _bounded_reader(pypdf: Any, stream: io.BytesIO) -> Any:
    """A lenient reader that stops resolving objects after ``_MAX_WALK_SECONDS``."""
    deadline = time.monotonic() + _MAX_WALK_SECONDS

    class Reader(pypdf.PdfReader):
        def get_object(self, indirect_reference: Any) -> Any:
            if time.monotonic() > deadline:
                raise _OutOfTime
            return super().get_object(indirect_reference)

    return Reader(stream, strict=False)


class _Unread(Exception):
    pass


def _listed_objects(reader: Any) -> list[tuple[int, int]]:
    """``(number, generation)`` of each object in use."""
    free = reader.xref_free_entry
    listed = [
        (number, generation)
        for generation, table in reader.xref.items()
        if generation != 65535
        for number in table
        if number and not free.get(generation, {}).get(number)
    ]
    listed += [(number, 0) for number in reader.xref_objStm]
    return listed


def _walk(pypdf: Any, reader: Any, names: set[str], texts: list[str]) -> None:
    """Collect the names in every listed object, and the JavaScript and
    addresses. Raises if any object cannot be read."""
    generic = pypdf.generic
    listed = _listed_objects(reader)
    if len(listed) > _MAX_OBJECTS:
        raise _Unread("too many objects")
    nodes = kept = 0

    def keep(value: Any) -> None:
        """A string or stream that holds a script or an address."""
        nonlocal kept
        if isinstance(value, generic.IndirectObject):
            value = value.get_object()
        if isinstance(value, generic.StreamObject):
            value = value.get_data()
        if isinstance(value, bytes):
            value = value[:_MAX_TEXT].decode("latin-1")
        if isinstance(value, str) and kept < _MAX_TEXT:
            texts.append(value[: _MAX_TEXT - kept])
            kept += len(texts[-1])

    stack: list[Any] = [reader.trailer]
    for number, generation in [(0, 0), *listed]:
        if number:
            found = reader.get_object(generic.IndirectObject(number, generation, reader))
            # pypdf returns this, without raising, for a damaged object stream.
            if found is None or isinstance(found, generic.NullObject):
                raise _Unread("a listed object could not be read")
            stack.append(found)
        while stack:
            item = stack.pop()
            nodes += 1
            if nodes > _MAX_NODES:
                raise _Unread("too many entries")
            if isinstance(item, dict):
                for key, value in item.items():
                    name = str(key)
                    names.add(name)
                    if name in ("/JS", "/URI") and not isinstance(value, generic.NameObject):
                        keep(value)
                    stack.append(value)
            elif isinstance(item, list):
                stack.extend(item)
            elif isinstance(item, generic.NameObject):
                names.add(str(item))


def _set_flags(info: PdfInfo, keywords: set[str]) -> None:
    info.suspicious_keywords = [k for k in _SUSPICIOUS_KEYWORDS if k in keywords]
    info.has_javascript = bool(keywords & {"/JS", "/JavaScript"})
    info.has_embedded_files = bool(keywords & {"/EmbeddedFile", "/EmbeddedFiles", "/EF"})
    info.has_launch_actions = "/Launch" in keywords
    info.has_open_action = "/OpenAction" in keywords
    info.has_auto_action = bool(keywords & {"/OpenAction", "/AA"})
    info.has_xfa = "/XFA" in keywords


def analyze(data: bytes, texts: list[str] | None = None) -> tuple[PdfInfo | None, list[str]]:
    """Extract structured + byte-level facts from a PDF.

    Args:
        data: full file contents.
        texts: JavaScript and addresses found in the objects are appended here.

    Returns:
        ``(PdfInfo or None, errors)``. ``None`` if we can't even start; usually
        means the bytes don't contain ``%PDF-`` anywhere in the first 1 KB.
    """
    if not data:
        return None, ["pdf: empty input"]
    if len(data) > _MAX_PDF_BYTES:
        return None, [f"pdf: skipped, size {len(data)} > {_MAX_PDF_BYTES}"]
    if b"%PDF-" not in data[:1024]:
        return None, ["pdf: no %PDF- header in first 1 KB"]

    errors: list[str] = []
    info = PdfInfo()

    # Used unless the walk below succeeds.
    raw = {label for label, pattern in _SUSPICIOUS_BYTES if pattern in data}
    _set_flags(info, raw)

    # ---- Embedded filename pull (still raw bytes — pypdf can miss these) ----
    try:
        filenames: list[str] = []
        for m in _EMBEDDED_FN_RE.finditer(data):
            fn = m.group(1).decode("latin-1", errors="replace").strip()
            if fn and fn not in filenames:
                filenames.append(fn)
            if len(filenames) >= 16:
                break
        info.embedded_filenames = filenames
    except Exception as e:  # noqa: BLE001
        errors.append(f"pdf.embedded_filenames: {e.__class__.__name__}")

    # ---- Structured pypdf walk ----
    try:
        import pypdf  # type: ignore[import-untyped]
    except ImportError as e:
        errors.append(f"pdf: pypdf import failed: {e.__class__.__name__}")
        return info, errors

    try:
        # strict=False — accept malformed-but-readable PDFs (the common case
        # for malware samples that intentionally violate the spec to evade
        # naive parsers).
        reader = _bounded_reader(pypdf, io.BytesIO(data))
    except _OutOfTime:
        errors.append("pdf.pypdf_open: time limit reached")
        return info, errors
    except Exception as e:  # noqa: BLE001
        errors.append(f"pdf.pypdf_open: {e.__class__.__name__}")
        return info, errors

    names: set[str] = set()
    found_texts: list[str] = []
    try:
        _walk(pypdf, reader, names, found_texts)
        info.walked = True
    except _OutOfTime:
        errors.append("pdf.walk: time limit reached")
    except _Unread as e:
        errors.append(f"pdf.walk: {e}")
    except Exception as e:  # noqa: BLE001
        errors.append(f"pdf.walk: {e.__class__.__name__}")
    if texts is not None:
        texts.extend(found_texts)
    if info.walked:
        info.unconfirmed_keywords = [k for k in _LONG_NAMES if k in raw and k not in names]
        _set_flags(info, names)
        info.suspicious_keywords += info.unconfirmed_keywords
    else:
        _set_flags(info, raw | names)

    # Page count — pypdf computes this lazily, cap to bound CPU.
    try:
        n_pages = len(reader.pages)
        info.page_count = min(n_pages, _MAX_PAGES_TO_WALK)
        if n_pages > _MAX_PAGES_TO_WALK:
            errors.append(f"pdf.page_count_capped: actual={n_pages}")
    except _OutOfTime:
        errors.append("pdf.page_count: time limit reached")
    except Exception as e:  # noqa: BLE001
        errors.append(f"pdf.page_count: {e.__class__.__name__}")
        # An owner password alone does not stop pypdf; this is a user password.
        if e.__class__.__name__ == "FileNotDecryptedError":
            errors.append("pdf: the file is password-encrypted; its contents were not checked")

    return info, errors
