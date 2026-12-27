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
  streams included, and every reference is followed, so a compressed or
  ``#xx``-escaped name is found. An object that cannot be read, or that is
  referenced but not listed, is said in ``errors``: the file was then not read
  in full. What was parsed still counts.
- Actions and annotations are checked against the few kinds that only move
  around the document or wait for a click. Any other kind is ``not_inert``.
  What runs by itself and what the pages hold is judged first, so padding cannot
  spend the limits before it is read.
- pypdf keeps only the first of two entries with one key, and part of a damaged
  dictionary, and only warns. Either means the file was not read in full.
- Only if the walk fails do the raw bytes set flags. After a sound walk the raw
  search only notes long names, escaped or not, that the walk did not meet
  (``unconfirmed_keywords``). Short names such as ``/JS`` turn up by chance in
  compressed data and are ignored.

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
import threading
import time
from collections.abc import Callable, Iterator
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

# A name may spell any of its characters as #xx.
_LONG_NAME_RES = [
    (name, re.compile(b"/" + b"".join(
        b"(?:%c|#(?i:%02x))" % (c, c) for c in name[1:].encode("ascii")
    )))
    for name in _LONG_NAMES
]

# Actions that only move within the document, or change what is shown.
_INERT_ACTIONS = frozenset({
    "/GoTo", "/Named", "/Hide", "/SetOCGState", "/ResetForm", "/Trans",
})
# A link the reader has to click.
_LINK_RE = re.compile(r"(?i)\s*(?:https?:|mailto:|www\.|#)")
# Annotations that are marks, notes, links or form fields.
_INERT_ANNOTATIONS = frozenset({
    "/Link", "/Text", "/FreeText", "/Line", "/Square", "/Circle", "/Polygon",
    "/PolyLine", "/Highlight", "/Underline", "/Squiggly", "/StrikeOut", "/Stamp",
    "/Caret", "/Ink", "/Popup", "/Widget", "/Watermark", "/PrinterMark", "/TrapNet",
})
# A table entry whose object is written as null, which is legal.
_NULL_OBJECT_RE = re.compile(rb"\s*\d+\s+\d+\s+obj\s*null\b")

# Where an object is written in the file, whatever the tables say.
_OBJECT_HEADER_RE = re.compile(
    rb"(?<![0-9])([0-9]{1,10})[\0\t\n\f\r ]{1,8}[0-9]{1,5}[\0\t\n\f\r ]{1,8}obj(?![A-Za-z])"
)

# Embedded filename pull — /F (file spec) entries inside /EmbeddedFile dicts.
# Best-effort regex; structurally we'd want to walk the object tree but this
# catches the common case where the filename is a literal string.
# Possessive: giving characters back cannot produce a match, and costs 10x.
_EMBEDDED_FN_RE = re.compile(rb"/F\s*+\(([^)]{1,255}+)\)")


class _OutOfTime(BaseException):
    """Not an ``Exception``: pypdf catches those and carries on."""


# What pypdf left out of a dictionary, per thread. It warns and carries on.
_lost = threading.local()
_LOSS_MESSAGES = {
    "Multiple definitions": "a dictionary repeats a key, so not every value was read",
    "%(exception)": "a dictionary could not be read whole",
}


def _watch_dictionaries() -> None:
    """Note the warnings pypdf gives when it drops part of a dictionary."""
    from pypdf.generic import _data_structures  # type: ignore[import-untyped]

    warn = _data_structures.logger_warning
    if getattr(warn, "_verdict_watch", False):
        return

    def watch(message: str, *, source: str, **values: Any) -> None:
        found = getattr(_lost, "found", None)
        if found is not None:
            found.update(
                why for start, why in _LOSS_MESSAGES.items() if message.startswith(start)
            )
        warn(message, source=source, **values)

    watch._verdict_watch = True  # type: ignore[attr-defined]
    _data_structures.logger_warning = watch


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


class _Actions:
    """What the actions, annotations and file references of a document do."""

    def __init__(
        self, generic: Any, resolve: Any, record: Callable[[dict], None]
    ) -> None:
        self.generic = generic
        self.resolve = resolve
        self.record = record  # keeps what a judged action names and holds
        self.not_inert: set[str] = set()
        self.outward = False  # something is fetched or sent without a click
        self.document_script = False
        self.seen: set[tuple[int, bool]] = set()

    def look(self, item: dict) -> None:
        """One dictionary of the document."""
        if "/OpenAction" in item:
            self.action(item["/OpenAction"], auto=True)
        if "/AA" in item:
            triggers = self.resolve(item.raw_get("/AA"))
            if isinstance(triggers, dict):
                for key in triggers:
                    self.action(triggers.raw_get(key), auto=True)
        if "/A" in item:
            self.action(item.raw_get("/A"), auto=False)
        if "/Next" in item and "/S" in item:
            self.action(item.raw_get("/Next"), auto=False)
        # The document-level script name tree, which runs when the file opens.
        if "/JavaScript" in item and isinstance(self.resolve(item.raw_get("/JavaScript")), dict):
            self.document_script = True
        annotations = self.resolve(item.raw_get("/Annots")) if "/Annots" in item else None
        if isinstance(annotations, list):
            for entry in annotations:
                annotation = self.resolve(entry)
                if isinstance(annotation, dict) and str(
                    annotation.get("/Subtype")
                ) not in _INERT_ANNOTATIONS:
                    self.not_inert.add("an annotation that can play, open or run something")
        if str(item.get("/FS")) == "/URL" or (
            isinstance(item, self.generic.StreamObject) and "/F" in item
        ) or ("/Ref" in item and str(item.get("/Subtype")) == "/Form"):
            self.not_inert.add("content kept outside the file")

    def action(self, value: Any, *, auto: bool) -> None:
        pending = [value]
        while pending:
            item = self.resolve(pending.pop())
            if (id(item), auto) in self.seen:
                continue
            self.seen.add((id(item), auto))
            if isinstance(item, list):
                # A destination names a page; a /Next list holds actions.
                pending += [e for e in item if isinstance(self.resolve(e), dict)]
                continue
            # Whatever else it holds: a key chosen by the file exempts nothing.
            if not isinstance(item, dict) or "/S" not in item:
                continue
            self.record(item)
            if "/Next" in item:
                pending.append(item.raw_get("/Next"))
            kind = str(item["/S"])
            if kind in _INERT_ACTIONS:
                continue
            if kind == "/URI":
                target = item.get("/URI")
                if isinstance(target, bytes):
                    target = target.decode("latin-1")
                if not auto and _LINK_RE.match(str(target)):
                    continue
            if auto and kind in ("/URI", "/GoToR", "/GoToE", "/SubmitForm", "/ImportData"):
                self.outward = True
            self.not_inert.add("an action that runs something or reaches outside the file")


def _walk(
    pypdf: Any, reader: Any, data: bytes, names: set[str], texts: list[str],
    found_actions: list[_Actions],
) -> None:
    """Collect the names in every object that is listed or referred to, and the
    JavaScript and addresses, and judge the actions. Raises, after reading what
    it can, if any object could not be read."""
    generic = pypdf.generic
    listed = _listed_objects(reader)
    in_tables = set(listed)
    problems: list[str] = []
    cache: dict[tuple[int, int], Any] = {}
    nodes = kept = 0

    def written_as_null(number: int, generation: int) -> bool:
        offset = reader.xref.get(generation, {}).get(number)
        return offset is not None and _NULL_OBJECT_RE.match(data, offset) is not None

    written: set[int] | None = None

    def is_written(number: int) -> bool:
        """pypdf searches the whole file for an unlisted object each time it is
        asked, so look once for every object the file writes."""
        nonlocal written
        if written is None:
            written = {int(m.group(1)) for m in _OBJECT_HEADER_RE.finditer(data)}
        return number in written

    def resolve(value: Any) -> Any:
        """The object a value refers to, read once; None if there is none."""
        if not isinstance(value, generic.IndirectObject):
            return value
        key = (value.idnum, value.generation)
        if key not in cache:
            if len(cache) >= _MAX_OBJECTS:
                raise _Unread("too many objects")
            cache[key] = None
            if key not in in_tables and not is_written(key[0]):
                return None  # a reference to nothing, which is legal
            try:
                found = reader.get_object(generic.IndirectObject(*key, reader))
            except Exception as e:  # noqa: BLE001 - this object only
                problems.append(f"an object could not be read ({e.__class__.__name__})")
                return None
            if found is None or isinstance(found, generic.NullObject):
                # pypdf gives this, without raising, for a damaged object
                # stream. A reference to nothing is legal.
                if key in in_tables and not written_as_null(*key):
                    problems.append("a listed object could not be read")
                return None
            if key not in in_tables:
                problems.append("an object is used that the tables do not list")
            cache[key] = found
        return cache[key]

    def keep(value: Any) -> None:
        """A string or stream that holds a script or an address."""
        nonlocal kept
        value = resolve(value)
        if isinstance(value, generic.StreamObject):
            value = value.get_data()
        if isinstance(value, bytes):
            value = value[:_MAX_TEXT].decode("latin-1")
        if not isinstance(value, str) or value in held:
            return
        held.add(value)
        if len(value) > _MAX_TEXT - kept:
            problems.append("not every script and address was kept")
        if kept < _MAX_TEXT:
            texts.append(value[: _MAX_TEXT - kept])
            kept += len(texts[-1])

    def record(item: dict) -> None:
        """The names of one dictionary, and any script or address it holds."""
        for key, value in item.items():
            name = str(key)
            names.add(name)
            if isinstance(value, generic.NameObject):
                names.add(str(value))
            elif name in ("/JS", "/URI"):
                try:
                    keep(value)
                except _Unread:
                    raise
                except Exception as e:  # noqa: BLE001 - this value only
                    problems.append(f"a script could not be read ({e.__class__.__name__})")
        if "/S" in item:
            names.add(str(item["/S"]))

    def entry(item: dict, key: str) -> Any:
        return resolve(item.raw_get(key)) if key in item else None

    def tree(root: Any) -> Iterator[dict]:
        """The nodes of a page tree or a name tree."""
        nonlocal nodes
        pending, met = [root], set()
        while pending:
            node = resolve(pending.pop())
            if not isinstance(node, dict) or id(node) in met:
                continue
            met.add(id(node))
            nodes += 1
            if nodes > _MAX_NODES:
                raise _Unread("too many entries")
            yield node
            kids = entry(node, "/Kids")
            if isinstance(kids, list):
                pending.extend(reversed(kids))

    def visit(item: dict) -> None:
        actions.look(item)
        record(item)

    def first() -> None:
        """What runs by itself and what the pages hold, ahead of everything that
        could be padded to spend the limits."""
        catalog = entry(reader.trailer, "/Root")
        if not isinstance(catalog, dict):
            return
        visit(catalog)
        lists = entry(catalog, "/Names")
        if isinstance(lists, dict):
            visit(lists)
            for node in tree(lists.raw_get("/JavaScript") if "/JavaScript" in lists else None):
                record(node)
                pairs = entry(node, "/Names")
                if isinstance(pairs, list):
                    for script in pairs[1::2]:
                        actions.action(script, auto=True)
        for page in tree(catalog.raw_get("/Pages") if "/Pages" in catalog else None):
            visit(page)
            annotations = entry(page, "/Annots")
            if isinstance(annotations, list):
                for reference in annotations:
                    annotation = resolve(reference)
                    if isinstance(annotation, dict):
                        visit(annotation)

    held: set[str] = set()
    actions = _Actions(generic, resolve, record)
    found_actions.append(actions)
    try:
        first()
    except _Unread:
        raise
    except Exception as e:  # noqa: BLE001 - the walk below still runs
        problems.append(f"the document catalog could not be read ({e.__class__.__name__})")
    if len(listed) > _MAX_OBJECTS:
        raise _Unread("too many objects")
    references = [generic.IndirectObject(n, g, reader) for n, g in listed]
    stack: list[Any] = [*references, reader.trailer]
    walked: set[tuple[int, int]] = set()
    while stack:
        item = stack.pop()
        if isinstance(item, generic.IndirectObject):
            key = (item.idnum, item.generation)
            if key in walked:
                continue
            walked.add(key)
            item = resolve(item)
        nodes += 1
        if nodes > _MAX_NODES:
            raise _Unread("too many entries")
        if isinstance(item, dict):
            visit(item)
            stack.extend(value for _key, value in item.items())
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, generic.NameObject):
            names.add(str(item))
    problems.extend(sorted(getattr(_lost, "found", ())))
    if problems:
        raise _Unread(problems[0])


def _parsed_actions(names: set[str], found: list[_Actions]) -> list[str]:
    """What the parsed objects show the file doing by itself. The code's floor
    rests on these, so a byte search never adds to them."""
    actions = found[0] if found else None
    by_itself = bool(names & {"/OpenAction", "/AA"}) or bool(
        actions and actions.document_script
    )
    facts = []
    if "/Launch" in names:
        facts.append("launch")
    if names & {"/JS", "/JavaScript"} and by_itself:
        facts.append("auto-script")
    if actions and actions.outward:
        facts.append("outward")
    return facts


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

    _lost.found = set()
    try:
        _watch_dictionaries()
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
    found_actions: list[_Actions] = []
    info.walked = False
    try:
        _walk(pypdf, reader, data, names, found_texts, found_actions)
        info.walked = True
    except _OutOfTime:
        errors.append("pdf.walk: time limit reached")
    except _Unread as e:
        errors.append(f"pdf.walk: {e}")
    except Exception as e:  # noqa: BLE001
        errors.append(f"pdf.walk: {e.__class__.__name__}")
    if texts is not None:
        texts.extend(found_texts)
    info.parsed_actions = _parsed_actions(names, found_actions)
    if found_actions:
        info.not_inert = sorted(found_actions[0].not_inert)
    if info.walked:
        info.unconfirmed_keywords = [
            name for name, pattern in _LONG_NAME_RES
            if name not in names and pattern.search(data)
        ]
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
