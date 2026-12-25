"""Padding a file must not hide its indicators, and every cut must be reported."""

from __future__ import annotations

import io
import time

import pytest
from fastapi.testclient import TestClient

from verdict_api.analyzers import office
from verdict_api.analyzers import strings as strings_mod
from verdict_api.detections import build_detection_pack
from verdict_api.enrichment import ioc_extract
from verdict_api.enrichment.ioc_extract import extract_from_analysis
from verdict_api.main import app
from verdict_api.schemas.analysis import AnalysisResult, LlmVerdict

client = TestClient(app)

_PAYLOAD = b"rundll32.exe x.dll,a\nhttp://zz-late.example.net/payload.exe\n"


def _upload(data: bytes, name: str = "a.ps1") -> dict:
    r = client.post("/v1/analyze", files={"file": (name, io.BytesIO(data), "text/plain")})
    assert r.status_code == 200, r.text
    return r.json()


def _warnings(body: dict, prefix: str) -> list[str]:
    return [e for e in body["errors"] if e.startswith(prefix)]


def test_indicators_after_the_string_cap_are_still_found() -> None:
    body = _upload(b"abcd\n" * 3000 + _PAYLOAD)
    assert "http://zz-late.example.net/payload.exe" in body["iocs"]["urls"]
    assert [h["binary"] for h in body["lolbas_hits"]] == ["rundll32.exe"]
    assert len(body["strings"]) == 2048
    assert _warnings(body, "strings: ")


def test_utf16_indicators_after_the_string_cap_are_found() -> None:
    body = _upload(b"abcd\n" * 3000 + b"\x01\x02" + _PAYLOAD.decode().encode("utf-16le"))
    assert "http://zz-late.example.net/payload.exe" in body["iocs"]["urls"]
    assert [h["binary"] for h in body["lolbas_hits"]] == ["rundll32.exe"]


def test_url_past_the_per_string_length_cap_is_found() -> None:
    body = _upload(b"A" * 600 + b" http://zz-long.example.net/x")
    assert "http://zz-long.example.net/x" in body["iocs"]["urls"]


def test_small_file_reports_no_truncation() -> None:
    body = _upload(_PAYLOAD)
    assert not _warnings(body, "strings: ")
    assert not _warnings(body, "ioc_extract: ")


def test_exactly_the_string_cap_is_not_reported_as_truncated() -> None:
    hits, errors = strings_mod.extract(b"abcd\n" * 2048)
    assert (len(hits), errors) == (2048, [])
    hits, errors = strings_mod.extract(b"abcd\n" * 2049)
    assert len(hits) == 2048 and len(errors) == 1


def _urls(n: int) -> str:
    return "\n".join(f"http://a{i:04d}.example.com/x" for i in range(n))


def test_cut_indicator_list_says_so() -> None:
    warnings: list[str] = []
    bundle = extract_from_analysis(text=_urls(65), warnings=warnings)
    assert len(bundle.urls) == 64
    assert "ioc_extract: urls cut to 64 of 65" in warnings


def test_indicator_list_at_the_cap_is_not_reported() -> None:
    warnings: list[str] = []
    bundle = extract_from_analysis(text=_urls(64), warnings=warnings)
    assert len(bundle.urls) == 64
    assert not [w for w in warnings if "urls" in w]


def test_decoys_no_longer_push_out_a_late_url() -> None:
    body = _upload((_urls(16) + "\n").encode() + _PAYLOAD)
    assert "http://zz-late.example.net/payload.exe" in body["iocs"]["urls"]


def test_ooxml_namespace_urls_are_not_indicators() -> None:
    bundle = extract_from_analysis(
        text="http://schemas.openxmlformats.org/package/2006/relationships "
        "http://schemas.microsoft.com/office/2006/relationships "
        "http://www.w3.org/2001/XMLSchema-instance http://purl.org/dc/elements/1.1/ "
        "http://schemas.openxmlformats.org.example.net/real http://purl.org/other"
    )
    assert bundle.urls == [
        "http://purl.org/other",
        "http://schemas.openxmlformats.org.example.net/real",
    ]
    assert "schemas.openxmlformats.org" not in bundle.domains


def test_dotted_junk_does_not_stall_the_domain_scan() -> None:
    junk = "a." * (2 * 1024 * 1024)
    started = time.monotonic()
    bundle = extract_from_analysis(text=junk + " zz-evil.example.com")
    assert time.monotonic() - started < 3
    assert bundle.domains == ["zz-evil.example.com"]


def test_domain_at_either_end_of_a_very_long_token_is_found() -> None:
    token = "first.example.com/" + "x." * 1000 + "/last.example.net"
    assert extract_from_analysis(text=token).domains == ["first.example.com", "last.example.net"]
    glued = "a." * 1000 + "tail.example.org"
    assert "example.org" in extract_from_analysis(text=glued).domains


def test_a_huge_url_or_address_is_listed_truncated() -> None:
    bundle = extract_from_analysis(
        text="http://zz.example.com/" + "a" * 100_000 + " b@" + "cd." * 2000 + "com"
    )
    assert [len(u) for u in bundle.urls] == [2048]
    assert all(len(e) <= 2048 for e in bundle.emails)


def test_chunks_cover_the_text_and_break_between_words() -> None:
    text = ("word " * 100 + "http://split.example.com/path ") * 50
    pieces = list(ioc_extract._chunks(text, size=97))
    assert "".join(pieces) == text
    assert all(len(p) <= 97 for p in pieces)
    assert sum(p.count("http://split.example.com/path") for p in pieces) == 50


def test_indicator_in_an_unbroken_run_across_a_chunk_edge_is_found() -> None:
    size = ioc_extract._CHUNK
    text = "x" * (size - 10) + "/http://edge.example.com/y "
    assert "http://edge.example.com/y" in extract_from_analysis(text=text).urls


_SHADOWS = b"vssadmin delete shadows /all /quiet\n"


@pytest.mark.parametrize(
    "data,expected",
    [(_SHADOWS, True), (b"abcd\n" * 3000 + _SHADOWS, True), (b"abcd\n" * 3000, False)],
    ids=["plain", "padded", "absent"],
)
def test_behaviour_markers_survive_padding(data: bytes, expected: bool) -> None:
    body = _upload(data)
    stored = AnalysisResult.model_validate(body)
    stored = stored.model_copy(update={"verdict": LlmVerdict(label="suspicious", confidence=0.5,
                                                             summary="t")})
    techniques = [t.technique for t in build_detection_pack(stored).observed_techniques]
    assert ("T1490" in techniques) is expected


@pytest.mark.parametrize(
    "target", [r"\\host.example.com\share\t.dotm", "file://host.example.com/share/t.dotm"]
)
def test_network_share_template_is_reported(target: str) -> None:
    raw = f'<Relationship Target="{target}" TargetMode="External"/>'.encode()
    assert office._external_urls(raw) == [target]
