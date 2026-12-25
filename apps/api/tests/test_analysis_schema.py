"""Coverage for ``verdict_api.schemas.analysis``.

Focus areas:
1. ``AnalysisResult.content_type`` field validator — the L1 finding fix from the
   2026-05-10 sanity audit. An unsanitised echo of the client-supplied MIME
   header was an XSS surface for a future dashboard render.
2. ``sha256`` shape — defends downstream code that uses the value as a cache
   key / path component.
3. Nullability — confirm the envelope can be constructed for "we couldn't
   extract anything but here's the identity block" cases, since the route is
   designed to always return 200.

Not exhaustive on every field; the per-extractor sub-models get coverage when
the extractors themselves land in commits 2–4.
"""
from __future__ import annotations

import warnings
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from verdict_api.schemas.analysis import (
    AnalysisResult,
    CtiHit,
    FileType,
    IocBundle,
    PeInfo,
    StringHit,
    YaraHit,
)

# --------------------------------------------------------------------------- #
# Fixtures — minimal valid envelope
# --------------------------------------------------------------------------- #

_FAKE_SHA = "e" * 64  # 64 lowercase hex chars
_FAKE_DETECT = FileType(detected="unknown", magic_hex="deadbeef", confidence="fallback")


def _minimal_result(**overrides) -> AnalysisResult:
    kw = {
        "sha256": _FAKE_SHA,
        "size_bytes": 0,
        "filename": None,
        "content_type": None,
        "received_at": datetime.now(UTC),
        "file_type": _FAKE_DETECT,
        "latency_ms": 1,
    }
    kw.update(overrides)
    return AnalysisResult(**kw)


# --------------------------------------------------------------------------- #
# content_type — L1 sanitisation
# --------------------------------------------------------------------------- #

def test_content_type_none_passes_through():
    r = _minimal_result(content_type=None)
    assert r.content_type is None


def test_content_type_blank_normalises_to_none():
    # Multipart libraries sometimes ship "" — treat as "client didn't say".
    r = _minimal_result(content_type="   ")
    assert r.content_type is None


@pytest.mark.parametrize(
    "good",
    [
        "application/octet-stream",
        "application/pdf",
        "text/plain",
        "text/plain; charset=utf-8",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "image/svg+xml",
    ],
)
def test_content_type_accepts_real_mime_strings(good: str):
    r = _minimal_result(content_type=good)
    assert r.content_type == good


@pytest.mark.parametrize(
    "evil",
    [
        # The L1 vector: HTML/JS payload as content-type. Multipart parsers do
        # not validate the inner part header's syntax, so this would land in
        # the response body verbatim without this validator.
        "<script>alert(1)</script>",
        "text/html><script>alert(1)</script>",
        # CRLF — header-injection shape that would land in a JSON string but
        # could matter if a downstream consumer ever copies it back into a
        # response header (e.g. echoing Content-Type on a download endpoint).
        "text/plain\r\nSet-Cookie: x=y",
        "text/plain\nX-Bad: yes",
        # No slash → not RFC-6838.
        "definitely-not-a-mime",
    ],
)
def test_content_type_rejects_attacker_shapes(evil: str):
    with pytest.raises(ValidationError) as exc_info:
        _minimal_result(content_type=evil)
    # The rejection message must NOT echo the offending value back — echoing
    # would re-introduce the sink we're defending. Pydantic's default error
    # rendering does include the input by default; we use a generic message
    # in the validator so the schema-layer rejection is the only artefact.
    assert "not a valid RFC-6838 media type" in str(exc_info.value)


def test_content_type_blocks_dangerous_chars_inline():
    # Embedded quote / angle bracket inside otherwise-valid-looking text. Real
    # MIME tokens don't have these per RFC 6838 §4.2.
    for bad in ['text/plain"', "text/<plain>", "text/plain;name=\"x\""]:
        with pytest.raises(ValidationError):
            _minimal_result(content_type=bad)


# --------------------------------------------------------------------------- #
# sha256 shape — defends cache-key use sites
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "bad_sha",
    [
        "x" * 64,                  # not hex
        "E" * 64,                  # uppercase — keep lookup canonical lowercase
        "a" * 63,                  # too short
        "a" * 65,                  # too long
        "",                        # empty
        "../../../etc/passwd",     # path-traversal-shaped — defends future cache file paths
    ],
)
def test_sha256_rejects_malformed(bad_sha: str):
    with pytest.raises(ValidationError):
        _minimal_result(sha256=bad_sha)


def test_sha256_accepts_canonical_lowercase_hex():
    sha = "0123456789abcdef" * 4
    r = _minimal_result(sha256=sha)
    assert r.sha256 == sha


# --------------------------------------------------------------------------- #
# Nullability — envelope shape on a totally-empty / failed-extractor file
# --------------------------------------------------------------------------- #

def test_minimal_envelope_serialises():
    r = _minimal_result()
    dumped = r.model_dump(mode="json")
    # Identity is always present
    assert dumped["sha256"] == _FAKE_SHA
    assert dumped["size_bytes"] == 0
    # Sub-blocks are None / empty
    assert dumped["pe"] is None
    assert dumped["ole"] is None
    assert dumped["pdf"] is None
    assert dumped["strings"] == []
    assert dumped["yara_hits"] == []
    assert dumped["cti_hits"] == []
    assert dumped["iocs"] == {
        "ipv4": [], "ipv6": [], "domains": [], "urls": [], "hashes": [], "emails": []
    }
    assert dumped["verdict"] is None
    assert dumped["errors"] == []


def test_envelope_round_trips_through_json():
    # Tests we can round-trip through the cache table's jsonb column (commit 6).
    import json

    r = _minimal_result(
        size_bytes=1234,
        filename="evil.exe",
        content_type="application/octet-stream",
        pe=PeInfo(machine="amd64", is_exe=True, imports=["kernel32.dll", "ws2_32.dll"]),
        strings=[StringHit(value="cmd.exe", offset=512)],
        iocs=IocBundle(ipv4=["203.0.113.7"], domains=["evil.example.com"]),
        yara_hits=[YaraHit(rule="apt28_carberp", tags=["apt", "trojan"])],
        cti_hits=[CtiHit(ioc_type="ipv4", value="203.0.113.7", confidence="high")],
        errors=["pdf: not a pdf"],
    )

    blob = r.model_dump_json()
    restored = AnalysisResult.model_validate_json(blob)
    assert restored.pe and restored.pe.machine == "amd64"
    assert restored.strings[0].value == "cmd.exe"
    assert restored.iocs.ipv4 == ["203.0.113.7"]
    assert restored.yara_hits[0].rule == "apt28_carberp"
    assert restored.cti_hits[0].confidence == "high"
    assert restored.errors == ["pdf: not a pdf"]
    # And dict round-trip
    assert AnalysisResult.model_validate(json.loads(blob)).sha256 == _FAKE_SHA


def test_filename_length_bounded():
    # Defends downstream code that uses filename for logging / display.
    with pytest.raises(ValidationError):
        _minimal_result(filename="x" * 1000)


def test_latency_ms_must_be_non_negative():
    with pytest.raises(ValidationError):
        _minimal_result(latency_ms=-1)


def test_pe_section_sizes_serialise_as_numbers_without_warnings():
    """The analyzer stores integer sizes; the schema used to declare str|float."""
    pe = PeInfo(sections=[{"name": ".text", "entropy": 6.5, "raw_size": 4096}])
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert pe.model_dump()["sections"][0]["raw_size"] == 4096
    assert type(PeInfo.model_validate_json(pe.model_dump_json()).sections[0]["raw_size"]) is int
