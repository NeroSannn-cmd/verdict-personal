"""PDF and YARA scans on padded files: quick, quiet, and no lost hits."""

from __future__ import annotations

import logging
import time

import pytest

from verdict_api.analyzers import pdf, yara_scan

MiB = 1024 * 1024


def _pdf(unit: bytes, size: int) -> bytes:
    return (b"%PDF-1.4\n" + unit * (size // len(unit) + 1))[:size]


@pytest.mark.parametrize("unit", [b"startxref\n1\n", b"1 0 obj\n", b"xref\n0 1\n"])
def test_a_hostile_pdf_does_not_flood_the_log(caplog, unit: bytes) -> None:
    with caplog.at_level(logging.DEBUG):
        pdf.analyze(_pdf(unit, MiB // 4))
    assert [r for r in caplog.records if r.name.startswith("pypdf")] == []


@pytest.mark.parametrize("size", [MiB, 8 * MiB])
def test_unclosed_file_names_are_read_quickly(size: int) -> None:
    started = time.monotonic()
    info, _errors = pdf.analyze(_pdf(b"/F(", size))
    assert time.monotonic() - started < 1 + size / MiB * 0.25
    assert info.embedded_filenames == []


@pytest.mark.parametrize("length,found", [(255, True), (256, False)], ids=["at", "over"])
def test_file_name_length_limit(length: int, found: bool) -> None:
    info, _errors = pdf.analyze(_pdf(b"x", 16) + b"/F (" + b"n" * length + b")")
    assert bool(info.embedded_filenames) is found


def test_padding_that_times_out_one_rule_file_keeps_the_other_hits() -> None:
    pytest.importorskip("yara")
    padding = b"invoke-webrequest " * (16 * MiB // 18)
    hits, errors = yara_scan.scan(b"verdict-yara-selftest-marker\n" + padding)
    assert "Verdict_Selftest_Marker" in [h.rule for h in hits]
    assert all(e == "yara.match: TimeoutError" for e in errors)


def test_the_downloader_rule_still_fires() -> None:
    pytest.importorskip("yara")
    hits, errors = yara_scan.scan(b"(new-object net.webclient).downloadstring('x')")
    assert [h.rule for h in hits] == ["PowerShell_DownloadString"]
    assert errors == []
