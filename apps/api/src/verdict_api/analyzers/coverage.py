"""What of a file was checked, and so whether it may be called clean.

``complete`` is False unless this module can say what was read, so a format that
nobody thought of is never clean. PDF and Office files are never complete: to
clear one, it would have to be read exactly as the program that opens it reads
it, and this app cannot promise that. Nothing here decides that a file is bad.
"""

from __future__ import annotations

import re
import unicodedata

from verdict_api.schemas.analysis import Coverage, FileType, OleInfo, PdfInfo, PeInfo

# Characters of a text file that are sent to the model. A longer one is cut.
TEXT_BUDGET = 24_000

# The errors that leave nothing of the file unread: a list in the report was
# capped, a signature was not checked (which grants no trust), or exports (not
# used as evidence) did not parse. Every other error means evidence may be
# missing. A new error is therefore counted until it is listed here.
_NOTHING_UNREAD = (
    "strings: list cut", "pdf.page_count_capped", "pe.exports:", "pe.signed:", "pe.verify:",
)

_TEXT_SUFFIXES = (".txt", ".md", ".log")
_STRAY_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f-\x9f]")

TWO_HOSTS = "an address names one host to a browser and another to other software"
DOCUMENT = (
    "PDF and Office files are never called clean, because they cannot be read "
    "exactly as the programs that open them would"
)


def unread_errors(errors: list[str]) -> list[str]:
    """The errors that say part of the file was not read."""
    return [
        e for e in errors
        if not (e.startswith("ioc_extract: ") and " cut to " in e)
        and not e.startswith(_NOTHING_UNREAD)
    ]


def decode_text(data: bytes) -> str | None:
    """The whole file as text, or None if it is not plainly text."""
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        return None
    return None if _STRAY_CONTROL_RE.search(text) else text


def _starts_as_markup(text: str) -> bool:
    """Whether markup or rich text follows whatever cannot be seen: spaces, byte
    order marks and other format characters, however many."""
    for at, char in enumerate(text):
        if not (char.isspace() or unicodedata.category(char) == "Cf"):
            return text.startswith(("{\\rt", "<"), at)
    return False


def assess(
    data: bytes,
    file_type: FileType,
    filename: str | None,
    pe: PeInfo | None,
    ole: OleInfo | None,
    pdf: PdfInfo | None,
    errors: list[str],
    two_hosts: bool = False,
) -> Coverage:
    """What was checked, what was not, and whether that is the whole file."""
    checked = ["text strings and indicators"]
    if not any(e.startswith("yara") for e in errors):
        checked.append("starter YARA rules")
    not_checked: list[str] = []
    problems = [f"not read: {e}" for e in unread_errors(errors)]
    if two_hosts:
        problems.append(TWO_HOSTS)
    detected = file_type.detected

    if detected == "pe":
        if pe and pe.signature_verified and pe.signature_trust_tier in (
            "reputably_signed", "trusted_publisher"
        ):
            checked.append("signature, chain to a trusted root, sections and imports")
            not_checked.append("what the program does when it runs")
        else:
            problems.append("a program with no verified signature from a trusted root")
    elif detected in ("pdf", "ooxml"):
        # Never complete. What was found, and what was looked at, still show.
        problems.append(DOCUMENT)
        problems += [e for e in errors if e.startswith("ioc_extract: ") and " cut to " in e]
        if detected == "pdf":
            if pdf is None or not pdf.walked:
                problems.append("the PDF objects were not all read")
            else:
                checked.append("the names in the PDF objects that could be read")
                problems += pdf.not_inert
                if pdf.has_embedded_files or pdf.has_xfa:
                    problems.append("embedded files or XFA forms are not analysed")
        elif ole is None:
            problems.append("Office analysis did not run")
        else:
            checked.append("macros, links and embedded files")
            if ole.has_macros or ole.has_xlm:
                problems.append("macros are not analysed far enough to clear a file")
            if ole.external_loading:
                problems.append("content loaded from outside the file")
    elif detected == "text" and (filename or "").lower().endswith(_TEXT_SUFFIXES):
        text = decode_text(data)
        if text is None:
            problems.append("bytes that are not plain text")
        elif _starts_as_markup(text):
            problems.append("markup or rich text, which is not analysed")
        elif len(text) > TEXT_BUDGET:
            problems.append("a text too long to be sent whole to the model")
        else:
            checked.append("the whole text")
    else:
        problems.append("this kind of file is not analysed in full")

    return Coverage(
        complete=not problems, checked=checked, not_checked=problems + not_checked
    )
