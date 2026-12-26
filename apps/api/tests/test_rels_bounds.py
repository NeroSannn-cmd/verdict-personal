"""Reading ``.rels`` parts: linear on junk, and no silent misses."""

from __future__ import annotations

import io
import time
import tracemalloc
import zipfile

import pytest

from verdict_api.analyzers import office

MiB = 1024 * 1024
_URL = "http://tmpl.example.net/x.dotm"


def _rel(target: str, mode: str = ' TargetMode="External"') -> str:
    return f'<Relationships><Relationship Id="r1" Target="{target}"{mode}/></Relationships>'


def _docx(rels: bytes, name: str = "word/_rels/settings.xml.rels") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr(name, rels)
    return buf.getvalue()


@pytest.mark.parametrize("unit", [b"a", b"a.", b":", b"a-", b"a =", b'a="" '])
@pytest.mark.parametrize("size", [64 * 1024, 4 * MiB])
def test_junk_inside_a_tag_is_read_in_linear_time(unit: bytes, size: int) -> None:
    raw = b"<Relationship " + unit * (size // len(unit)) + b">"
    started = time.monotonic()
    assert office._external_urls(raw) == []
    assert time.monotonic() - started < 3


@pytest.mark.parametrize("unit", [b"a", b" ", b'"a"', b'a="" '])
@pytest.mark.parametrize("end", [b"", b">"], ids=["unterminated", "closed"])
def test_a_huge_tag_needs_little_memory(unit: bytes, end: bytes) -> None:
    raw = b"<Relationship " + unit * (8 * MiB // len(unit)) + end
    tracemalloc.start()
    try:
        assert office._external_urls(raw) == []
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert peak < 40 * MiB  # two copies of the part and change


@pytest.mark.parametrize(
    "target",
    [
        "mhtml:http://tmpl.example.net/a.mht!x-usc:http://tmpl.example.net/a.mht",
        "MHTML:http://tmpl.example.net/a.mht",
        "file:\\\\host.example.com\\share\\t.dotm",
    ],
)
def test_wrapped_targets_are_reported(target: str) -> None:
    assert office._external_urls(_rel(target).encode()) == [target]


def test_an_internal_mhtml_target_is_not_reported() -> None:
    assert office._external_urls(_rel("mhtml:http://a.example.com/", "").encode()) == []


@pytest.mark.parametrize(
    "encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"]
)
@pytest.mark.parametrize("lead", ["", "\r\n  "], ids=["tag-first", "space-first"])
def test_every_xml_encoding_is_read(encoding: str, lead: str) -> None:
    assert office._external_urls((lead + _rel(_URL)).encode(encoding)) == [_URL]


@pytest.mark.parametrize("name", ["word/_rels/SETTINGS.XML.RELS", "word/_rels/settings.xml.Rels"])
def test_part_name_case_does_not_matter(name: str) -> None:
    info, errors = office.analyze(_docx(_rel(_URL).encode(), name))
    assert info.external_relationships == [_URL]


@pytest.mark.parametrize("extra,cut", [(0, False), (1, True)], ids=["at", "over"])
def test_long_targets_are_cut_and_reported(extra: int, cut: bool) -> None:
    target = "http://a.example.com/".ljust(office._MAX_TARGET_LEN + extra, "a")
    info, errors = office.analyze(_docx(_rel(target).encode()))
    assert info.external_relationships == [target[: office._MAX_TARGET_LEN]]
    assert any("cut" in e for e in errors) is cut


def test_many_unreadable_parts_are_reported_once() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(20):
            zf.writestr(f"r{i}.rels", b"<x/>" * 100)
    data = bytearray(buf.getvalue())
    at = 0
    while (at := data.find(b"PK\x03\x04", at)) >= 0:  # break every compressed body
        name_len = int.from_bytes(data[at + 26 : at + 28], "little")
        data[at + 30 + name_len] = 0xFF
        at += 4
    errors: list[str] = []
    office._extract_external_relationships(bytes(data), errors)
    assert len(errors) == 1 and "unreadable" in errors[0]


@pytest.mark.parametrize(
    "target",
    ["//a.example.com/share/t", "ftp://a.example.com/t", "FTPS://a.example.com/t"],
)
def test_protocol_relative_and_ftp_targets_are_reported(target: str) -> None:
    assert office._external_urls(_rel(target).encode()) == [target]


@pytest.mark.parametrize("target", ["/word/styles.xml", "styles.xml", "ftp.txt", "../a.dotm"])
def test_a_local_external_target_is_not_reported(target: str) -> None:
    assert office._external_urls(_rel(target).encode()) == []


@pytest.mark.parametrize(
    "target",
    [
        "/\\h.example.com\\t",
        "\\/h.example.com\\t",
        "http:\\\\h.example.com\\t.dotm",
        "https:h.example.com/t.dotm",
        "smb://h.example.com/share/t.dotm",
        "SMB:\\\\h.example.com\\t",
    ],
)
def test_loosely_written_network_targets_are_reported(target: str) -> None:
    assert office._external_urls(_rel(target).encode()) == [target]


@pytest.mark.parametrize(
    "target",
    ["media/image1.png", "/word/a.xml", "\\word\\a.xml", "mailto:a@example.com",
     "httpfiles/a.png", "/", "C:\\t.dotm"],
)
def test_targets_that_reach_no_network_are_not_reported(target: str) -> None:
    assert office._external_urls(_rel(target).encode()) == []
