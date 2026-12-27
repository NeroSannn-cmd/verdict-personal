"""Containers that are never opened say so, so they are not called clean.

All inputs are harmless synthetic filler.
"""

from __future__ import annotations

import io
import tarfile
import zipfile

import pytest

from verdict_api.routes.analyze import _static_analysis


def _zip(*names: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name in names:
            zf.writestr(name, "x")
    return buf.getvalue()


def _tar(body: bytes, form: int) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=form) as tf:
        info = tarfile.TarInfo("a.txt")
        info.size = len(body)
        tf.addfile(info, io.BytesIO(body))
    return buf.getvalue()


def _errors(data: bytes) -> list[str]:
    return _static_analysis(data, "0" * 64, "sample")["errors"]


_PDF = b"%PDF-1.7\n1 0 obj<<>>endobj\n%%EOF\n"
_FLAT = (
    '<?xml version="1.0"?><pkg:package '
    'xmlns:pkg="http://schemas.microsoft.com/office/2006/xmlPackage"/>'
)


@pytest.mark.parametrize("data,note", [
    (b"\n" + _zip("a.js"), "a ZIP archive follows"),
    (b"#!/bin/sh\nexit 0\n" + _zip("a.js"), "a ZIP archive follows"),
    (b"\xff\xd8\xff\xe0" + bytes(100) + _zip("a.js"), "a ZIP archive follows"),
    (b"MZ" + bytes(100) + _zip("a.js"), "a ZIP archive follows"),
    (b"\x28\xb5\x2f\xfd" + bytes(40), "not unpacked"),
    (b"\x04\x22\x4d\x18" + bytes(40), "not unpacked"),
    (b"!<arch>\ndebian-binary   " + bytes(40), "not unpacked"),
    (_tar(b"words " * 2000, tarfile.USTAR_FORMAT), "tar or ISO"),
    (_tar(b"words", tarfile.GNU_FORMAT), "tar or ISO"),
    (bytes(0x8000) + b"\x01CD001\x01" + bytes(100), "tar or ISO"),
    (bytes(1100) + _PDF, "a PDF starts further"),
    (_FLAT.encode(), "XML form"),
    (b"\xef\xbb\xbf\r\n" + _FLAT.encode(), "XML form"),
    (_FLAT.encode("utf-16"), "XML form"),
    (b'<?xml version="1.0"?><w:wordDocument xmlns:w="http://schemas.microsoft.com/'
     b'office/word/2003/wordml"/>', "XML form"),
], ids=[
    "newline-zip", "script-zip", "jpeg-zip", "mz-zip", "zstd", "lz4", "ar", "tar",
    "gnu-tar", "iso", "late-pdf", "flat-opc", "flat-opc-bom", "flat-opc-utf16", "wordml",
])
def test_an_unopened_container_is_reported(data, note):
    errors = _errors(data)
    assert any(note in e for e in errors), errors


@pytest.mark.parametrize("data", [
    b"a note that mentions PK\x05\x06, four bytes of the format. " * 20,
    bytes(200) + b"PK\x05\x06" + bytes(18),  # an empty end record
    b"a note on ustar and CD001. " * 2000,
    b"the header %PDF-1.7 opens a document. " * 40,  # no end marker
    b"see http://schemas.microsoft.com/office/2006/xmlPackage for the format. " * 5,
    b"<html><body>ordinary page</body></html>\n" * 20,
    _PDF,
    bytes(100) + _PDF,  # within the first 1024 bytes, so it is analysed
], ids=[
    "words", "empty-end", "ustar-words", "pdf-words", "xml-words", "html", "pdf", "near-pdf",
])
def test_ordinary_files_are_not_reported(data):
    errors = _errors(data)
    assert not any(
        mark in e
        for e in errors
        for mark in ("follows other data", "unpacked", "starts further", "XML form")
    ), errors


def _ole_holding_zip(*names: str) -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, "<x/>")
    return b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(504) + buffer.getvalue() + bytes(512)


_THEME = ("[Content_Types].xml", "_rels/.rels", "theme/theme/theme1.xml")


@pytest.mark.parametrize(
    "names,noted",
    [
        (_THEME, False),
        ((*_THEME, "theme/theme/_rels/themeManager.xml.rels"), False),
        ((*_THEME, "word/document.xml"), True),
        ((*_THEME, "theme/payload.exe"), True),
        (("[Content_Types].xml", "_rels/.rels"), True),
    ],
)
def test_the_theme_inside_a_legacy_office_file_is_not_an_appended_package(names, noted):
    from verdict_api.analyzers.detect import detect

    warnings: list[str] = []
    assert detect(_ole_holding_zip(*names), warnings).detected == "ole"
    assert any("follows other data" in w for w in warnings) is noted


def test_a_theme_behind_anything_but_a_legacy_office_file_is_still_noted():
    from verdict_api.analyzers.detect import detect

    warnings: list[str] = []
    detect(b"\n" + _ole_holding_zip(*_THEME), warnings)
    assert any("follows other data" in w for w in warnings)
