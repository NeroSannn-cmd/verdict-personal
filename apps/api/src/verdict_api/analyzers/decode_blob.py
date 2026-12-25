"""Dependency-free multi-codec blob decoder for the investigation layer.

Malware routinely hides a payload behind one trivial encoding layer that the
triage summary surfaces as an opaque string but never decodes:

* a base64 PowerShell ``-EncodedCommand`` — **UTF-16LE** under the base64, the
  detail a naive ``base64 -d | strings`` mangles;
* a hex-encoded second-stage URL or shellcode blob;
* a base64'd config / C2 address sitting in a PE resource or a macro.

This decodes a caller-supplied blob across the common codecs, picks the most
plausible result by printable ratio, renders it as text (UTF-8 *or* UTF-16LE),
and reports it. It NEVER executes anything — it is pure ``bytes -> text``.

It is deliberately in-tree and dependency-free (``base64`` + ``binascii`` are
stdlib): a malware-analysis product must not pull a third-party "magic decoder"
into its supply chain. One-level-deep only — if the decoded text itself looks
encoded, we say so and let the model call again (the investigation harness
caches, so re-asking is free). Bounded input + output for DoS resistance.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

# Cap how much encoded text we will accept. The investigation harness already
# bounds tool output; this bounds the *input* so a giant pasted blob can't pin a
# worker in the decoder itself.
_MAX_BLOB_INPUT = 100_000
# Cap the rendered preview returned to the model (the harness caps again at
# 8000; we stay well under so the structure lines around it survive).
_MAX_PREVIEW_CHARS = 4000

# A run of base64 chars long enough to be a real payload rather than an
# incidental word. Used both to validate auto-detection and to spot a *nested*
# layer in already-decoded text.
_B64_RE = re.compile(r"[A-Za-z0-9+/=]{16,}")
_HEX_RE = re.compile(r"(?:[0-9A-Fa-f]{2}){8,}")
_WS_RE = re.compile(r"\s+")

_SUPPORTED = ("auto", "base64", "hex")


@dataclass
class DecodeResult:
    ok: bool
    encoding_used: str  # "base64" | "hex" | "" when nothing decoded
    decoded_len: int
    # Best-effort text rendering of the decoded bytes (UTF-8 or UTF-16LE),
    # whichever was more printable. May be empty if the result is binary.
    text: str
    text_charset: str  # "utf-8" | "utf-16le" | "" when binary
    looks_binary: bool
    nested_hint: str  # non-empty when the decoded text itself looks encoded
    note: str  # human-readable error/explanation when ok is False


def _printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    printable = sum(
        1 for b in data if b in (9, 10, 13) or 0x20 <= b <= 0x7E
    )
    return printable / len(data)


def _strip(blob: str) -> str:
    return _WS_RE.sub("", blob.strip())


def _try_base64(blob: str) -> bytes | None:
    cleaned = _strip(blob)
    if len(cleaned) < 8 or len(cleaned) % 4 != 0:
        # Be forgiving about missing padding — malware often pastes it stripped.
        cleaned = cleaned + "=" * (-len(cleaned) % 4)
    if not _B64_RE.fullmatch(cleaned):
        return None
    try:
        return base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        return None


def _try_hex(blob: str) -> bytes | None:
    cleaned = _strip(blob)
    if len(cleaned) < 16 or len(cleaned) % 2 != 0:
        return None
    if not re.fullmatch(r"[0-9A-Fa-f]+", cleaned):
        return None
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return None


def _render_text(data: bytes) -> tuple[str, str, bool]:
    """Render decoded bytes as text. Returns (text, charset, looks_binary).

    Tries UTF-8 then UTF-16LE (the PowerShell ``-EncodedCommand`` charset). The
    UTF-16LE branch is the load-bearing one: ``base64 -d`` on an encoded command
    yields ``S\\x00e\\x00t\\x00...`` which UTF-8 renders as null-riddled junk.
    """
    utf8_ratio = _printable_ratio(data)
    # UTF-16LE: every other byte null in ASCII-range text. Decode and re-measure.
    utf16_text = ""
    utf16_ratio = 0.0
    if len(data) >= 2 and data[1::2].count(0) > len(data) // 4:
        try:
            utf16_text = data.decode("utf-16-le")
            utf16_ratio = _printable_ratio(utf16_text.encode("latin-1", "replace"))
        except (UnicodeDecodeError, ValueError):
            utf16_text = ""
            utf16_ratio = 0.0

    if utf16_ratio >= 0.85 and utf16_ratio >= utf8_ratio:
        return utf16_text, "utf-16le", False
    if utf8_ratio >= 0.85:
        return data.decode("utf-8", "replace"), "utf-8", False
    # Binary: surface a hex preview + any embedded ASCII strings instead.
    return "", "", True


def _binary_preview(data: bytes) -> str:
    head = data[:64].hex(" ")
    runs = re.findall(rb"[\x20-\x7e]{4,}", data)
    strings = " | ".join(r.decode("latin-1") for r in runs[:20])
    out = f"binary; first-bytes(hex)={head}"
    if strings:
        out += f"\nembedded-strings: {strings}"
    return out


def _nested_hint(text: str) -> str:
    if not text:
        return ""
    m = _B64_RE.search(text)
    if m and len(m.group(0)) >= 24:
        return (
            "decoded text still contains a long base64 run "
            f"({m.group(0)[:32]}...) — it may be a second layer; "
            "call decode_blob again on it."
        )
    m = _HEX_RE.search(text)
    if m and len(m.group(0)) >= 32:
        return (
            "decoded text still contains a long hex run — it may be a second "
            "layer; call decode_blob again on it."
        )
    return ""


def decode(blob: str, encoding: str = "auto") -> DecodeResult:
    """Decode ``blob`` from base64 or hex. Never raises.

    ``encoding`` is one of ``auto`` (try each, keep the most printable), ``base64``,
    or ``hex``. Returns ``ok=False`` with a ``note`` when nothing plausible
    decoded — a failure to decode is itself useful evidence ("this isn't base64").
    """
    if not isinstance(blob, str) or not blob.strip():
        return DecodeResult(False, "", 0, "", "", False, "", "empty blob.")
    if encoding not in _SUPPORTED:
        return DecodeResult(
            False, "", 0, "", "", False, "",
            f"unsupported encoding {encoding!r}; expected auto, base64, or hex.",
        )
    if len(blob) > _MAX_BLOB_INPUT:
        blob = blob[:_MAX_BLOB_INPUT]

    candidates: list[tuple[str, bytes]] = []
    if encoding in ("auto", "base64"):
        b = _try_base64(blob)
        if b:
            candidates.append(("base64", b))
    if encoding in ("auto", "hex"):
        h = _try_hex(blob)
        if h:
            candidates.append(("hex", h))

    if not candidates:
        return DecodeResult(
            False, "", 0, "", "", False, "",
            "no plausible base64 or hex decoding (input is not validly encoded).",
        )

    # Prefer the candidate that renders as the most printable text; ties go to
    # the order tried (base64 first), which matches real-world frequency.
    best_enc, best_bytes, best_text, best_charset, best_binary = "", b"", "", "", True
    best_score = -1.0
    for enc, data in candidates:
        text, charset, looks_binary = _render_text(data)
        score = (
            _printable_ratio(text.encode("latin-1", "replace"))
            if text
            else _printable_ratio(data)
        )
        if score > best_score:
            best_enc, best_bytes = enc, data
            best_text, best_charset, best_binary = text, charset, looks_binary
            best_score = score

    if best_binary:
        return DecodeResult(
            True, best_enc, len(best_bytes), _binary_preview(best_bytes),
            "", True, "", "",
        )
    preview = best_text[:_MAX_PREVIEW_CHARS]
    return DecodeResult(
        True, best_enc, len(best_bytes), preview, best_charset, False,
        _nested_hint(best_text), "",
    )


def format_for_prompt(result: DecodeResult) -> str:
    """Render a DecodeResult as a compact, model-readable block."""
    if not result.ok:
        return f"decode_blob: {result.note}"
    lines = [
        f"decoded as {result.encoding_used}: {result.decoded_len} bytes"
        + (f", text charset={result.text_charset}" if result.text_charset else ""),
    ]
    if result.looks_binary:
        lines.append(result.text)
    else:
        lines.append(f"text:\n{result.text}")
    if result.nested_hint:
        lines.append(f"NESTED: {result.nested_hint}")
    return "\n".join(lines)
