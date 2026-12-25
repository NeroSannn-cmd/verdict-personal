"""Coverage for ``verdict_api.routes.analyze._safe_filename`` (sanity audit F4).

The multipart filename is fully attacker-controlled and flows untrusted into
the JSON response, the analyses table, logs, and a future HTML dashboard. The
sanitiser must:

- pass legitimate names through unchanged (minus surrounding whitespace);
- strip C0/C1 control characters (incl. NUL and CR/LF → header/log injection);
- strip the HTML metacharacters ``<`` ``>`` (stored-XSS defence-in-depth);
- strip Unicode line/paragraph separators;
- collapse to None when nothing printable survives;
- cap to 255 chars (mirrors AnalysisResult.filename max_length).
"""

from __future__ import annotations

from verdict_api.routes.analyze import _FILENAME_CAP, _safe_filename

# --------------------------------------------------------------------------- #
# Positive — legit names survive                                              #
# --------------------------------------------------------------------------- #


def test_normal_filename_passes_through():
    assert _safe_filename("invoice_2026.docx") == "invoice_2026.docx"


def test_surrounding_whitespace_trimmed():
    assert _safe_filename("  report.pdf  ") == "report.pdf"


def test_unicode_letters_preserved():
    # Non-ASCII *letters* are fine — only control chars / < > are stripped.
    assert _safe_filename("rapport_é_ü.docx") == "rapport_é_ü.docx"


# --------------------------------------------------------------------------- #
# Negative — the things it must defang                                        #
# --------------------------------------------------------------------------- #


def test_strips_nul_byte():
    assert _safe_filename("evil\x00.exe") == "evil.exe"


def test_strips_crlf_header_injection():
    # CR/LF in a filename echoed into a header/log line is injection.
    assert _safe_filename("a\r\nSet-Cookie: x=1.docx") == "aSet-Cookie: x=1.docx"


def test_strips_angle_brackets_xss():
    # A future HTML dashboard must still escape, but the value is clean at rest.
    out = _safe_filename("<img src=x onerror=alert(1)>.docx")
    assert "<" not in out and ">" not in out
    assert out == "img src=x onerror=alert(1).docx"


def test_strips_c1_control_chars():
    # 0x85 (NEL) and 0x9F are C1 controls.
    assert _safe_filename("a\x85b\x9fc.bin") == "abc.bin"


def test_strips_unicode_line_separators():
    assert _safe_filename("a\u2028b\u2029c.txt") == "abc.txt"


# --------------------------------------------------------------------------- #
# Boundary / edge                                                             #
# --------------------------------------------------------------------------- #


def test_none_returns_none():
    assert _safe_filename(None) is None


def test_empty_returns_none():
    assert _safe_filename("") is None


def test_only_control_chars_collapses_to_none():
    assert _safe_filename("\x00\r\n\x1f") is None


def test_only_angle_brackets_and_space_collapses_to_none():
    assert _safe_filename("  <>  ") is None


def test_overlong_name_capped():
    raw = "a" * 1000 + ".docx"
    out = _safe_filename(raw)
    assert out is not None
    assert len(out) == _FILENAME_CAP


def test_cap_applied_after_sanitising():
    # Control chars must be removed BEFORE the length cap, so they can't pad
    # a name to push real content past the boundary.
    raw = "\x00" * 100 + "b" * 300
    out = _safe_filename(raw)
    assert out is not None
    assert out == "b" * _FILENAME_CAP
    assert "\x00" not in out
