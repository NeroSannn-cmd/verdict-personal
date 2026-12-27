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
   annotation. We extract these into the IOC bundle in commit 5.
7. **Suspicious-keyword surface** — same approach as ``office.py``: scan the
   raw bytes for marker names. We do this in addition to the structured
   pypdf walk because malformed PDFs (intentionally so, to evade scanners)
   often have these markers without a navigable object tree.

Why both pypdf AND a raw-byte sniff:
- pypdf can navigate a well-formed PDF and report structured facts. But the
  malicious sample landscape is full of "barely-PDF" files — the spec is
  forgiving enough that a stream object with a single ``/JS`` reference can
  pwn a reader without a proper catalog. Raw-byte sniff catches those.
- pypdf can also throw on malformed xref tables. The raw-byte fallback gives
  us *something* even when pypdf bails out.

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


def analyze(data: bytes) -> tuple[PdfInfo | None, list[str]]:
    """Extract structured + byte-level facts from a PDF.

    Args:
        data: full file contents.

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

    # ---- Raw-byte keyword sniff (fast, works on malformed PDFs) ----
    try:
        seen: list[str] = []
        for label, raw_pattern in _SUSPICIOUS_BYTES:
            if raw_pattern in data:
                seen.append(label)
        info.suspicious_keywords = seen
        # Booleans are cheap projections of the keyword set — handy for the LLM
        # prompt to switch on without parsing the list.
        info.has_javascript = "/JS" in seen or "/JavaScript" in seen
        info.has_embedded_files = "/EmbeddedFile" in seen or "/EmbeddedFiles" in seen
        info.has_launch_actions = "/Launch" in seen
        info.has_open_action = "/OpenAction" in seen
    except Exception as e:  # noqa: BLE001
        errors.append(f"pdf.bytescan: {e.__class__.__name__}")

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
