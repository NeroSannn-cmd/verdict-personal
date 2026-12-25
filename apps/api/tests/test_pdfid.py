"""Tests for the in-tree PDFID-style scanner (analyzers.pdfid).

The load-bearing case is #-hex de-obfuscation: a literal-substring scanner
(analyzers/pdf.py) misses /J#61vaScript; this one must decode and count it.
"""
from __future__ import annotations

from verdict_api.analyzers import pdfid

_PDF = (
    b"%PDF-1.5\n"
    b"1 0 obj\n"
    b"<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert) >> >>\n"
    b"endobj\n"
    b"2 0 obj\n<< /Type /Action /Launch (cmd.exe) >>\nendobj\n"
    b"3 0 obj\n<< >>\nstream\nbinary-here\nendstream\nendobj\n"
    b"trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF"
)


def test_keyword_histogram_counts():
    r = pdfid.scan(_PDF)
    assert r.keyword_counts.get("/JavaScript") == 1
    assert r.keyword_counts.get("/JS") == 1
    assert r.keyword_counts.get("/OpenAction") == 1
    assert r.keyword_counts.get("/Launch") == 1


def test_hex_obfuscation_is_decoded_and_flagged():
    # /J#61vaScript == /JavaScript. A plain substring scan for b"/JavaScript"
    # would find nothing here; PDFID must decode it.
    data = b"%PDF-1.5\n1 0 obj\n<< /J#61vaScript (x) /Open#41ction << >> >>\nendobj\n"
    assert b"/JavaScript" not in data  # the literal scanner's blind spot
    r = pdfid.scan(data)
    assert r.keyword_counts.get("/JavaScript") == 1
    assert r.keyword_counts.get("/OpenAction") == 1
    obf = dict(r.obfuscated_keywords)
    assert obf.get("/J#61vaScript") == "/JavaScript"
    assert obf.get("/Open#41ction") == "/OpenAction"


def test_structure_counts_and_independent_obj_endobj():
    r = pdfid.scan(_PDF)
    # Three obj / three endobj in the sample; endobj must not inflate obj.
    assert r.obj == 3
    assert r.endobj == 3
    assert r.obj_mismatch is False
    assert r.stream == 1
    assert r.endstream == 1
    assert r.startxref == 1
    assert r.trailer == 1


def test_obj_endobj_mismatch_flagged():
    # An object opened but never closed — hidden-object / incremental-update shape.
    data = b"%PDF-1.5\n1 0 obj\n<< >>\nendobj\n2 0 obj\n<< /JS (x) >>\n"
    r = pdfid.scan(data)
    assert r.obj == 2
    assert r.endobj == 1
    assert r.obj_mismatch is True


def test_empty_and_non_pdf_are_zero():
    for data in (b"", b"this is just text, no pdf markers at all"):
        r = pdfid.scan(data)
        assert r.keyword_counts == {}
        assert r.obj == 0 and r.stream == 0
        assert "no PDF structure" in pdfid.format_for_prompt(r)


def test_format_surfaces_obfuscation_and_flags():
    data = b"%PDF-1.5\n1 0 obj\n<< /J#61vaScript (x) >>\n2 0 obj\n"
    out = pdfid.format_for_prompt(pdfid.scan(data))
    assert "OBFUSCATED" in out
    assert "/J#61vaScript -> /JavaScript" in out
    assert "obj/endobj mismatch" in out


def test_scan_never_raises_on_garbage():
    # Bytes that stress the name regex / hex decoder must not raise.
    pdfid.scan(b"/#" * 1000 + b"/J#ZZ /%# obj obj endobj")
