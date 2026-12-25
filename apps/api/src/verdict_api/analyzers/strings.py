"""Printable-string extractor — the always-on fallback analyser.

Mirrors the venerable ``strings(1)`` Unix tool: pulls runs of printable
characters from a binary so the LLM chain (and IOC extractor) have *something*
to chew on even when the file isn't a known type. Runs for every upload, not
just unknown ones — strings inside a PE often reveal the C2 domain even when
``pefile`` can't parse a corrupted import table.

Two encodings: ASCII (1-byte runs in 0x20..0x7E plus tab) and UTF-16LE (the
de-facto Windows encoding for unicode strings in PEs). UTF-16BE is rare enough
to ignore in the malware-analysis surface.

Bounds:
- ``min_length``: shorter than 4 is mostly noise (function names, tiny words)
- ``max_strings``: cap on returned hits. Without this, a 25 MB upload with
  16 million printable bytes returns ~3M strings. The cap protects:
    1. Response payload size (each StringHit is ~50 bytes)
    2. The LLM token budget (every hit ends up in the Sonnet prompt)
    3. CPU on the dashboard render path
- ``max_string_value``: per-hit length cap (StringHit.value is max 512 in
  the schema). Defends a single 25 MB printable run from blowing the bundle.

Returns a list of ``StringHit`` and a list of ``error_strings`` (empty list
on success). Never raises — a malformed input gets an empty result.

Hot-path optimisation: pure-Python regex over bytes. ``re`` compiled patterns
are fast enough for 25 MB inputs (<200 ms on the CI box). No C extension needed.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from verdict_api.schemas.analysis import StringHit

# Patterns intentionally written against bytes, not str — we never decode the
# whole file. Match objects carry the byte offset which we surface so the
# YARA scanner / LLM can correlate "string X at offset 0x4012" back to a
# pefile section.
_ASCII_RUN = re.compile(rb"[\x20-\x7e\t]{4,}")

# UTF-16LE: every other byte is the high byte. The simple lookahead-based
# pattern finds runs of (printable-ASCII, NUL) pairs. Doesn't catch non-ASCII
# unicode strings — that's fine for the malware-analysis surface, the
# interesting strings are URLs / paths / commands which are all ASCII-subset.
# The repeat is possessive: a backtracking one remembers every pair, about
# 1 GB for 16 MiB of wide text.
_UTF16LE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}+")

# Hard caps. Tuned for "real-world PE / Office sample" + headroom.
_DEFAULT_MAX_STRINGS = 2048
_DEFAULT_MAX_VALUE = 512  # matches StringHit.value field cap

# A run cap on the regex engine — the patterns above are unanchored and can
# return a single match many MB long if the file is pure text. We slice each
# match to _DEFAULT_MAX_VALUE before storing.


def extract(
    data: bytes,
    *,
    min_length: int = 4,
    max_strings: int = _DEFAULT_MAX_STRINGS,
    max_value: int = _DEFAULT_MAX_VALUE,
) -> tuple[list[StringHit], list[str]]:
    """Pull printable runs out of ``data``.

    Args:
        data: file bytes.
        min_length: minimum run length in characters (not bytes — for UTF-16LE,
            this means 4 wide chars = 8 bytes).
        max_strings: cap on total returned hits across both encodings.
        max_value: per-hit truncation cap.

    Returns:
        (hits, errors) — ``errors`` is empty on a clean run.
    """
    if not data:
        return [], []

    hits: list[StringHit] = []
    errors: list[str] = []
    cut = False

    try:
        # ASCII pass — finditer is lazy, we stop the moment we hit max_strings.
        for m in _ASCII_RUN.finditer(data):
            value_bytes = m.group(0)
            if len(value_bytes) < min_length:
                continue
            if len(hits) >= max_strings:
                cut = True
                break
            # latin-1 decode is safe: every byte is 0x20..0x7E or 0x09 already.
            value = value_bytes[:max_value].decode("latin-1")
            hits.append(StringHit(value=value, offset=m.start(), encoding="ascii"))
    except Exception as e:  # noqa: BLE001
        errors.append(f"strings.ascii: {e.__class__.__name__}")

    if not cut:
        try:
            for m in _UTF16LE_RUN.finditer(data):
                value_bytes = m.group(0)
                # `min_length` is in chars; UTF-16LE chars = 2 bytes.
                if len(value_bytes) // 2 < min_length:
                    continue
                if len(hits) >= max_strings:
                    cut = True
                    break
                # Strip the trailing NULs from every other byte, decode latin-1.
                value = value_bytes[: 2 * max_value : 2].decode("latin-1")
                hits.append(
                    StringHit(value=value, offset=m.start(), encoding="utf-16le")
                )
        except Exception as e:  # noqa: BLE001
            errors.append(f"strings.utf16le: {e.__class__.__name__}")

    if cut:
        errors.append(f"strings: list cut to the first {max_strings}")

    return hits, errors


def iter_runs(data: bytes) -> Iterator[tuple[int, str, str]]:
    """Every run as ``(offset, encoding, text)``, one at a time and uncapped."""
    for m in _ASCII_RUN.finditer(data):
        yield m.start(), "ascii", m.group(0).decode("latin-1")
    for m in _UTF16LE_RUN.finditer(data):
        yield m.start(), "utf-16le", m.group(0)[::2].decode("latin-1")


# Every byte that cannot be part of an ASCII run becomes a line break.
_PRINTABLE_ONLY = bytes(b if 0x20 <= b <= 0x7E or b == 0x09 else 0x0A for b in range(256))


def full_text(data: bytes) -> str:
    """All printable text in ``data``, ASCII then UTF-16LE, with no count or
    length cap. The indicator and LOLBAS scans read this, so padding a file
    cannot push anything out of their sight."""
    wide = b"\n".join(m.group(0)[::2] for m in _UTF16LE_RUN.finditer(data))
    return (data.translate(_PRINTABLE_ONLY) + b"\n" + wide).decode("latin-1")
