"""PDFID-style raw-byte PDF heuristic scanner (in-tree, no dependency).

Re-implements the core of Didier Stevens' ``PDFID`` algorithm. It is NOT a
replacement for the ``pypdf`` structured walk in ``analyzers/pdf.py`` — it is the
complement that walk can't give:

1. **Keyword *histogram*, not presence.** ``pdf.py`` reports "``/JS`` is present";
   PDFID reports "``/JS`` appears 4×". Count is signal: one auto-action is
   ordinary, a dozen is a sprayed exploit.
2. **``#``-hex name de-obfuscation — the load-bearing reason this exists.** A PDF
   name may encode any character as ``#XX``. Malware hides ``/JavaScript`` as
   ``/J#61vaScript`` so a literal-substring scanner (like ``pdf.py``'s) sees
   nothing. PDFID canonicalises ``#XX`` before matching, so the obfuscated form
   is counted AND flagged as deliberate evasion.
3. **Structural counts + mismatch.** ``obj``/``endobj`` and ``stream``/
   ``endstream`` imbalance signals incremental updates / object-stream hiding —
   a classic carrier for a second-stage payload appended after the xref.

Exposed to the LLM as the ``pdfid`` investigation tool (``llm/investigate.py``)
so the model can pull the de-obfuscated histogram on demand when triage spotted a
borderline PDF. Never raises; bounded for DoS resistance.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Cap the scan: a pathological multi-hundred-MB PDF shouldn't pin a worker. The
# route already caps upload size well below this; this is defence-in-depth.
_MAX_SCAN_BYTES = 32 * 1024 * 1024
# Cap how many name tokens we iterate — a file that is nothing but ``/`` chars
# would otherwise make the regex loop unboundedly.
_MAX_NAME_TOKENS = 200_000

# PDF name keywords that carry malware signal. All are pure-ASCII, so any
# ``#``-hex form a sample uses is pure obfuscation.
_NAME_KEYWORDS = frozenset({
    "/JS",
    "/JavaScript",
    "/AA",
    "/OpenAction",
    "/AcroForm",
    "/JBIG2Decode",
    "/RichMedia",
    "/Launch",
    "/EmbeddedFile",
    "/EmbeddedFiles",
    "/XFA",
    "/URI",
    "/SubmitForm",
    "/GoToR",
    "/GoToE",
    "/ImportData",
})

# A PDF name token: '/' followed by name characters. We include '#' so the
# scanner sees the hex-escaped form before decoding. Conservative charset (the
# keywords are alnum) keeps the match bounded and avoids over-running into the
# rest of the dictionary.
_NAME_RE = re.compile(rb"/[#0-9A-Za-z]+")
_HEX_ESC_RE = re.compile(r"#([0-9A-Fa-f]{2})")


@dataclass
class PdfIdResult:
    keyword_counts: dict[str, int] = field(default_factory=dict)
    # (raw_token, decoded_keyword) for names that used #-hex AND decode to a
    # known keyword — deliberate evasion, the strongest single signal here.
    obfuscated_keywords: list[tuple[str, str]] = field(default_factory=list)
    obj: int = 0
    endobj: int = 0
    stream: int = 0
    endstream: int = 0
    startxref: int = 0
    trailer: int = 0
    truncated: bool = False

    @property
    def obj_mismatch(self) -> bool:
        return self.obj != self.endobj

    @property
    def stream_mismatch(self) -> bool:
        return self.stream != self.endstream


def _decode_name(raw: bytes) -> str:
    """Canonicalise a raw name token (with leading '/'), decoding ``#XX`` hex."""
    s = raw.decode("latin-1")
    return "/" + _HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), s[1:])


def _count_standalone(data: bytes, word: bytes, superstrings: tuple[bytes, ...] = ()) -> int:
    """Count occurrences of ``word`` not accounted for by a longer superstring.

    ``data.count(b"obj")`` also counts every ``endobj``; subtract those so the
    two markers are reported independently (the PDFID approach)."""
    total = data.count(word)
    for sup in superstrings:
        total -= data.count(sup)
    return max(total, 0)


def scan(data: bytes) -> PdfIdResult:
    """Run the PDFID-style heuristic scan. Never raises.

    Returns an all-zero result for non-PDF or empty input — the caller decides
    whether to surface that. Designed to run on the raw upload bytes the
    investigation harness carries.
    """
    result = PdfIdResult()
    if not data:
        return result
    if len(data) > _MAX_SCAN_BYTES:
        data = data[:_MAX_SCAN_BYTES]
        result.truncated = True

    counts: dict[str, int] = {}
    seen_obfuscated: set[tuple[str, str]] = set()
    for i, m in enumerate(_NAME_RE.finditer(data)):
        if i >= _MAX_NAME_TOKENS:
            result.truncated = True
            break
        raw = m.group(0)
        decoded = _decode_name(raw)
        if decoded in _NAME_KEYWORDS:
            counts[decoded] = counts.get(decoded, 0) + 1
            if b"#" in raw:
                seen_obfuscated.add((raw.decode("latin-1"), decoded))

    result.keyword_counts = counts
    result.obfuscated_keywords = sorted(seen_obfuscated)

    result.endobj = data.count(b"endobj")
    result.obj = _count_standalone(data, b"obj", (b"endobj",))
    result.endstream = data.count(b"endstream")
    result.stream = _count_standalone(data, b"stream", (b"endstream",))
    result.startxref = data.count(b"startxref")
    result.trailer = data.count(b"trailer")
    return result


def format_for_prompt(result: PdfIdResult) -> str:
    """Render the scan as a compact, model-readable block."""
    if not result.keyword_counts and not result.obj and not result.stream:
        return "pdfid: no PDF structure or suspicious keywords found."

    lines: list[str] = []
    if result.keyword_counts:
        kw = " ".join(
            f"{k}={v}"
            for k, v in sorted(result.keyword_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        )
        lines.append(f"keywords: {kw}")
    else:
        lines.append("keywords: none")

    if result.obfuscated_keywords:
        obf = "; ".join(f"{raw} -> {dec}" for raw, dec in result.obfuscated_keywords)
        lines.append(
            f"OBFUSCATED names (deliberate #-hex evasion of a keyword scanner): {obf}"
        )

    lines.append(
        f"structure: obj={result.obj} endobj={result.endobj} "
        f"stream={result.stream} endstream={result.endstream} "
        f"startxref={result.startxref} trailer={result.trailer}"
    )
    flags = []
    if result.obj_mismatch:
        flags.append("obj/endobj mismatch (incremental update or hidden object)")
    if result.stream_mismatch:
        flags.append("stream/endstream mismatch")
    if flags:
        lines.append("flags: " + "; ".join(flags))
    if result.truncated:
        lines.append("note: scan truncated at the size/token cap.")
    return "\n".join(lines)
