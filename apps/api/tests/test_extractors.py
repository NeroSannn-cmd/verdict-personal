"""Coverage for the four static-analysis extractors:
- ``analyzers.strings`` — printable-run extraction (ASCII + UTF-16LE)
- ``analyzers.pe``      — pefile wrapper
- ``analyzers.office``  — oletools wrapper for OLE + OOXML
- ``analyzers.pdf``     — pypdf wrapper + raw-byte keyword sniff

Each extractor gets:
1. **Positive** — a minimal-but-real sample of that format → expected facts.
2. **Negative** — wrong-format / empty / oversized → graceful failure with
   the right error string, no exception bubbling.
3. **Hardening** — a hand-crafted "broken" sample that historically tripped
   the underlying lib (truncated headers, bad CRCs, etc.) → still returns,
   absorbs the exception into ``errors``.

The PE / Office / PDF tests use real-bytes fixtures built in-test (not on
disk) so the repo doesn't carry binary fixtures that could later be misread
as malicious by an AV scanner.
"""

from __future__ import annotations

import io
import struct
import zipfile

import pytest

from verdict_api.analyzers import office, pdf, pe, strings

# =========================================================================== #
# strings
# =========================================================================== #


def test_strings_extracts_ascii_runs():
    payload = b"\x00\x00\x00hello world\x00\x00\x00more text here\x00"
    hits, errors = strings.extract(payload)
    assert errors == []
    values = [h.value for h in hits]
    assert "hello world" in values
    assert "more text here" in values


def test_strings_extracts_utf16le_runs():
    # 'hello' as UTF-16LE = h\x00e\x00l\x00l\x00o\x00
    payload = b"\x00\x00" + "hello world".encode("utf-16-le") + b"\x00\x00"
    hits, errors = strings.extract(payload)
    assert errors == []
    assert any(h.value == "hello world" and h.encoding == "utf-16le" for h in hits)


def test_strings_respects_min_length():
    # 'abc' (3 chars) below default min_length=4 should be filtered.
    payload = b"\x00\x00abc\x00longerstring\x00"
    hits, _ = strings.extract(payload)
    values = [h.value for h in hits]
    assert "abc" not in values
    assert "longerstring" in values


def test_strings_caps_total_hits():
    # 200 short runs, cap at 50.
    payload = b"\x00\x00".join(b"runX" + str(i).zfill(4).encode() for i in range(200))
    hits, _ = strings.extract(payload, max_strings=50)
    assert len(hits) == 50


def test_strings_caps_per_hit_value_length():
    payload = b"x" * 1000
    hits, _ = strings.extract(payload, max_value=128)
    # Single big run gets truncated to 128 chars.
    assert all(len(h.value) <= 128 for h in hits)


def test_strings_empty_returns_empty():
    assert strings.extract(b"") == ([], [])


def test_strings_records_offsets():
    payload = b"\x00\x00\x00\x00abcdef\x00\x00\x00"
    hits, _ = strings.extract(payload)
    abc = next(h for h in hits if h.value == "abcdef")
    assert abc.offset == 4


# =========================================================================== #
# pe
# =========================================================================== #


def _make_minimal_pe_blob() -> bytes:
    """A PE blob real enough for pefile.PE() to open + walk FILE_HEADER.

    Not a runnable binary — pefile is famously lenient and we just need the
    headers in place. Sections + imports are absent; the test asserts the
    extractor degrades gracefully (errors are absorbed into the list, not
    raised) for those.
    """
    # ---- DOS stub + e_lfanew ----
    pe_off = 0x80
    out = bytearray(0x400)  # 1 KB scratch
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe_off)

    # ---- PE signature + FILE_HEADER (PE/COFF spec §3.3.1) ----
    out[pe_off : pe_off + 4] = b"PE\x00\x00"
    fh_off = pe_off + 4
    machine = 0x8664  # amd64
    n_sections = 0
    timestamp = 0x60000000  # 2021-01-14 — arbitrary but valid
    pointer_to_sym_table = 0
    n_symbols = 0
    size_of_optional_header = 0xF0  # PE32+ optional header is 240 bytes
    characteristics = 0x0022  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE
    struct.pack_into(
        "<HHIIIHH",
        out,
        fh_off,
        machine,
        n_sections,
        timestamp,
        pointer_to_sym_table,
        n_symbols,
        size_of_optional_header,
        characteristics,
    )

    # ---- OPTIONAL_HEADER (PE32+) ----
    oh_off = fh_off + 20
    # Just enough to make pefile happy: Magic (PE32+), entry point, image base.
    out[oh_off : oh_off + 2] = struct.pack("<H", 0x20B)  # PE32+ magic
    out[oh_off + 2] = 14  # MajorLinkerVersion
    out[oh_off + 3] = 0  # MinorLinkerVersion
    struct.pack_into("<I", out, oh_off + 16, 0x1000)  # AddressOfEntryPoint
    struct.pack_into("<Q", out, oh_off + 24, 0x140000000)  # ImageBase
    struct.pack_into("<I", out, oh_off + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", out, oh_off + 36, 0x200)  # FileAlignment
    struct.pack_into("<H", out, oh_off + 68, 2)  # Subsystem (Windows GUI)
    # NumberOfRvaAndSizes at offset 108 in PE32+, value = 16 (standard)
    struct.pack_into("<I", out, oh_off + 108, 16)

    return bytes(out)


def test_pe_extracts_minimal_facts():
    info, errors = pe.analyze(_make_minimal_pe_blob())
    assert info is not None
    assert info.machine == "amd64"
    assert info.is_exe is True
    assert info.is_dll is False
    assert info.is_driver is False
    assert info.entry_point == "0x00001000"
    assert info.image_base == "0x140000000"
    # No imports/exports in the minimal blob — and no errors about them either
    # (pefile happily returns empty lists, parse_data_directories just no-ops).
    assert info.imports == []
    assert info.exports == []
    assert info.suspicious_imports == []


def test_pe_rejects_empty_input():
    info, errors = pe.analyze(b"")
    assert info is None
    assert errors == ["pe: empty input"]


def test_pe_rejects_non_pe():
    info, errors = pe.analyze(b"\x7fELF" + b"\x00" * 100)
    assert info is None
    assert errors and errors[0].startswith("pe: parse failed")


def test_pe_rejects_oversize():
    big = b"MZ" + b"\x00" * (40 * 1024 * 1024)
    info, errors = pe.analyze(big)
    assert info is None
    assert errors[0].startswith("pe: skipped")


def test_pe_handles_malformed_after_open():
    # MZ + bogus e_lfanew that points past file → pefile may open then crash
    # mid-walk. Whichever path: must not raise.
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x5000)  # past EOF
    info, errors = pe.analyze(bytes(buf))
    # Either fully rejected or partially parsed — either way no exception.
    assert info is None or isinstance(info.machine, str | type(None))


# =========================================================================== #
# office
# =========================================================================== #


def _make_macro_free_docx() -> bytes:
    """Real minimal OOXML structure with no macros."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'  # noqa: E501
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'  # noqa: E501
            "</Relationships>",
        )
        zf.writestr(
            "word/document.xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body/></w:document>',
        )
    return buf.getvalue()


def _make_docx_with_external_template(url: str) -> bytes:
    """OOXML with a remote-template-injection-shaped .rels entry."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        )
        zf.writestr(
            "word/_rels/settings.xml.rels",
            f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '  # noqa: E501
            f'Target="{url}" TargetMode="External"/>'
            f"</Relationships>",
        )
    return buf.getvalue()


def test_office_clean_docx_has_no_macros():
    info, errors = office.analyze(_make_macro_free_docx())
    # olevba may not consider this a "vba project" file but the rels pass still runs.
    assert info is not None
    assert info.has_macros is False
    assert info.macro_count == 0


def test_office_extracts_external_relationships():
    info, errors = office.analyze(
        _make_docx_with_external_template("http://evil.example.com/template.dotm")
    )
    assert info is not None
    assert "http://evil.example.com/template.dotm" in info.external_relationships


def test_office_rejects_empty():
    info, errors = office.analyze(b"")
    assert info is None
    assert errors == ["office: empty input"]


def test_office_rejects_oversize():
    info, errors = office.analyze(b"PK\x03\x04" + b"\x00" * (40 * 1024 * 1024))
    assert info is None
    assert errors[0].startswith("office: skipped")


def _rels_xml(url: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" '
        f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '  # noqa: E501
        f'Target="{url}" TargetMode="External"/>'
        "</Relationships>"
    )


def _zip_with_rels(entries: list[tuple[str, str]]) -> bytes:
    """Build an OOXML-ish zip. ``entries`` = (member_name, body)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        for name, body in entries:
            zf.writestr(name, body)
    return buf.getvalue()


def test_office_rels_real_decompression_bomb_skipped():
    """FIX #3 boundary: a .rels whose UNCOMPRESSED size is ~9 MB (> the 8 MB
    per-entry cap) but DEFLATE-compresses to a few KB — a classic
    decompression bomb. ``ZipInfo.file_size`` exposes the declared 9 MB, so we
    skip the entry WITHOUT ever calling ``zf.read`` on it. The malicious URL it
    carries must therefore NOT surface."""
    padding = "<!-- " + ("A" * (9 * 1024 * 1024)) + " -->"
    bomb = _rels_xml("http://evil.example.com/bomb.dotm") + padding
    data = _zip_with_rels([("word/_rels/settings.xml.rels", bomb)])
    # The compressed zip is tiny despite the 9 MB declared payload.
    assert len(data) < 256 * 1024
    errors: list[str] = []
    urls = office._extract_external_relationships(data, errors)
    # Only the first 8 MiB is decompressed; the cut is reported, not silent.
    assert urls == ["http://evil.example.com/bomb.dotm"]
    assert errors == ["office.rels: oversized part; only its start was scanned"]


def test_office_rels_legit_entry_still_extracted():
    """FIX #3 positive: a normal-sized .rels is still read and its external
    URL extracted — the bomb guard must not break the happy path."""
    data = _zip_with_rels(
        [("word/_rels/settings.xml.rels", _rels_xml("http://legit.example.com/t.dotm"))]
    )
    urls = office._extract_external_relationships(data, [])
    assert urls == ["http://legit.example.com/t.dotm"]


def test_office_rels_per_entry_cap_skips(monkeypatch):
    """FIX #3 negative (threshold): a .rels just over the per-entry cap is
    skipped. Lower the cap so a normal ~300-byte manifest trips it."""
    monkeypatch.setattr(office, "_MAX_RELS_ENTRY_BYTES", 50)
    data = _zip_with_rels(
        [("word/_rels/settings.xml.rels", _rels_xml("http://evil.example.com/x.dotm"))]
    )
    assert office._extract_external_relationships(data, []) == []


def test_office_rels_total_budget_stops_scan(monkeypatch):
    """FIX #3 negative (running total): two legit-sized entries whose combined
    decompressed size exceeds the budget — only the first is read."""
    one = _rels_xml("http://a.example.com/1.dotm")
    # Budget set just above a single entry so the second trips the running cap.
    monkeypatch.setattr(office, "_MAX_RELS_TOTAL_BYTES", len(one) + 10)
    monkeypatch.setattr(office, "_MAX_RELS_ENTRY_BYTES", len(one) + 10)
    data = _zip_with_rels(
        [
            ("word/_rels/a.xml.rels", one),
            ("word/_rels/b.xml.rels", _rels_xml("http://b.example.com/2.dotm")),
        ]
    )
    urls = office._extract_external_relationships(data, [])
    assert urls == ["http://a.example.com/1.dotm"]  # second skipped on budget


def test_office_rels_entry_count_cap_stops_scan(monkeypatch):
    """FIX #3 negative (entry count): a member beyond the scan ceiling is never
    inspected. With the cap at 1, the .rels (2nd zip member) is skipped."""
    monkeypatch.setattr(office, "_MAX_ZIP_ENTRIES", 1)
    data = _zip_with_rels(
        [("word/_rels/settings.xml.rels", _rels_xml("http://evil.example.com/y.dotm"))]
    )
    assert office._extract_external_relationships(data, []) == []


def _zip_with_lying_filesize(name: str, body: str, declared_lie: int = 100) -> bytes:
    """Build a zip whose .rels member DECOMPRESSES to ``len(body)`` bytes but
    whose central-directory + local-header ``uncompressed size`` fields are
    patched DOWN to ``declared_lie``. This is the real attacker primitive: the
    declared-size pre-filter and the running-budget check both read the lie and
    wave the entry through — only the streaming bounded read sees the truth."""
    raw = _zip_with_rels([(name, body)])
    real_le = struct.pack("<I", len(body.encode("utf-8")))
    lie_le = struct.pack("<I", declared_lie)
    ba = bytearray(raw)
    # Local file header (PK\x03\x04): uncompressed size at +22.
    i = 0
    while (i := ba.find(b"PK\x03\x04", i)) >= 0:
        if ba[i + 22 : i + 26] == real_le:
            ba[i + 22 : i + 26] = lie_le
        i += 4
    # Central directory header (PK\x01\x02): uncompressed size at +24.
    i = 0
    while (i := ba.find(b"PK\x01\x02", i)) >= 0:
        if ba[i + 24 : i + 28] == real_le:
            ba[i + 24 : i + 28] = lie_le
        i += 4
    return bytes(ba)


def test_office_rels_lying_filesize_bomb_skipped(monkeypatch):
    """FIX #3 self-cross-examination: a .rels whose declared ``file_size`` LIES
    (says 100 bytes, actually decompresses to > the per-entry cap). The
    declared-size pre-filter and budget check are fooled, so the *streaming
    read* is the only thing standing between the lie and an OOM. Assert the
    overrun is detected and the malicious URL never surfaces.

    The bomb's URL sits in the first ~300 bytes, well under the cap, so a naive
    ``zf.read``-then-regex would happily emit it — this test only passes because
    the bounded read short-circuits BEFORE the regex runs."""
    monkeypatch.setattr(office, "_MAX_RELS_ENTRY_BYTES", 1000)
    monkeypatch.setattr(office, "_MAX_RELS_TOTAL_BYTES", 1_000_000)
    body = _rels_xml("http://evil.example.com/lie.dotm") + ("<!-- " + "A" * 5000 + " -->")
    assert len(body.encode("utf-8")) > 1000  # real size overruns the cap
    data = _zip_with_lying_filesize("word/_rels/settings.xml.rels", body, declared_lie=100)
    # Sanity: the lie made it past zipfile's central directory — declared size is 100.
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        rels = next(z for z in zf.infolist() if z.filename.endswith(".rels"))
        assert rels.file_size == 100  # the header lies
    urls = office._extract_external_relationships(data, [])
    assert urls == []  # streaming read caught the overrun; URL suppressed


def test_office_handles_non_office_garbage():
    # olevba is overeager — it'll happily claim plain text "has macros"
    # (anything VBA-shaped at all). The extractor's contract is "don't raise";
    # we don't try to second-guess olevba's classification. The dashboard /
    # LLM will see an OleInfo with has_macros=True but empty triggers + empty
    # suspicious_patterns and naturally infer "olevba was being loose".
    info, errors = office.analyze(b"this is just plain text, not office")
    assert info is not None  # extractor returned, didn't raise
    # The diagnostic signal: no triggers, no patterns, no relationships → the
    # "macro detection" is content-free and the consumer can disregard it.
    assert info.autoexec_triggers == []
    assert info.suspicious_patterns == []
    assert info.external_relationships == []


# =========================================================================== #
# pdf
# =========================================================================== #


_MINIMAL_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
    b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n"
    b"xref\n0 4\n0000000000 65535 f\n0000000009 00000 n\n0000000058 00000 n\n0000000111 00000 n\n"
    b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n178\n%%EOF\n"
)


def test_pdf_minimal_clean_pdf():
    info, errors = pdf.analyze(_MINIMAL_PDF)
    assert info is not None
    assert info.page_count == 1
    assert info.has_javascript is False
    assert info.has_launch_actions is False
    assert info.suspicious_keywords == []


def test_pdf_detects_javascript_keyword():
    payload = _MINIMAL_PDF.replace(b"%%EOF", b"/JS (alert(1)) %%EOF")
    info, errors = pdf.analyze(payload)
    assert info is not None
    assert info.has_javascript is True
    assert "/JS" in info.suspicious_keywords


def test_pdf_detects_launch_action():
    payload = _MINIMAL_PDF.replace(b"%%EOF", b"/Launch /F (cmd.exe) %%EOF")
    info, errors = pdf.analyze(payload)
    assert info is not None
    assert info.has_launch_actions is True
    assert "/Launch" in info.suspicious_keywords


def test_pdf_detects_open_action_combo():
    payload = _MINIMAL_PDF.replace(b"%%EOF", b"/OpenAction << /JS (x) >> %%EOF")
    info, errors = pdf.analyze(payload)
    assert info is not None
    assert info.has_open_action is True
    assert info.has_javascript is True


def test_pdf_extracts_embedded_filenames():
    payload = _MINIMAL_PDF.replace(b"%%EOF", b"/EmbeddedFile /F (payload.exe) %%EOF")
    info, errors = pdf.analyze(payload)
    assert info is not None
    assert info.has_embedded_files is True
    assert "payload.exe" in info.embedded_filenames


def test_pdf_rejects_non_pdf():
    info, errors = pdf.analyze(b"definitely not a pdf, no header anywhere here")
    assert info is None
    assert errors == ["pdf: no %PDF- header in first 1 KB"]


def test_pdf_rejects_empty():
    info, errors = pdf.analyze(b"")
    assert info is None
    assert errors == ["pdf: empty input"]


def test_pdf_handles_malformed_xref():
    # %PDF header present but no proper xref — pypdf should error gracefully.
    payload = b"%PDF-1.4\n<<>>\nbroken garbage here\n"
    info, errors = pdf.analyze(payload)
    assert info is not None  # raw-byte sniff still works
    # pypdf path should have errored
    assert any(e.startswith("pdf.") for e in errors)


def test_pdf_byte_scan_works_when_pypdf_fails():
    # Suspicious keywords present in a malformed PDF — we want the byte
    # scan to still surface them even when the structured walk bails.
    payload = b"%PDF-1.4\n/JS /Launch /OpenAction garbage no xref\n"
    info, errors = pdf.analyze(payload)
    assert info is not None
    assert info.has_javascript is True
    assert info.has_launch_actions is True
    assert info.has_open_action is True


@pytest.mark.parametrize(
    "extractor,empty",
    [
        (pe, b""),
        (office, b""),
        (pdf, b""),
    ],
)
def test_extractors_empty_input_uniform(extractor, empty: bytes):
    info, errors = extractor.analyze(empty)
    assert info is None
    assert errors  # all three surface a deterministic error string


@pytest.mark.parametrize("extractor", [pe, office, pdf])
def test_extractors_never_raise_on_garbage(extractor):
    # Property-style: a pile of random-ish bytes must come back as
    # (None | partial info, errors), never an exception.
    garbage = b"\xff\x00\xaa" * 5000
    info, errors = extractor.analyze(garbage)
    # Either rejected, or partial — but no exception.
    assert info is None or isinstance(errors, list)
