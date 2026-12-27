"""Route contract for POST /v1/analyze.

A happy path returns a fully shaped AnalysisResult, an empty upload is 400, an
oversized one 413, and hostile filenames and content types are sanitised.
"""

from __future__ import annotations

import hashlib
import io
import os

import pytest
from fastapi.testclient import TestClient

from verdict_api.main import app

client = TestClient(app)


def test_analyze_returns_full_envelope_shape():
    payload = b"hello, verdict - a tiny plaintext sample for the smoke test."
    expected = hashlib.sha256(payload).hexdigest()
    r = client.post(
        "/v1/analyze",
        files={"file": ("greeting.txt", io.BytesIO(payload), "text/plain")},
    )
    assert r.status_code == 200, r.text
    body = r.json()

    # Identity block
    assert body["sha256"] == expected
    assert body["size_bytes"] == len(payload)
    assert body["filename"] == "greeting.txt"
    assert body["content_type"] == "text/plain"
    assert "received_at" in body

    # File-type detector ran
    assert "file_type" in body
    assert body["file_type"]["detected"] in ("text", "unknown")

    # Sub-blocks default-empty (no PE/OLE/PDF in this payload)
    assert body["pe"] is None
    assert body["ole"] is None
    assert body["pdf"] is None

    # Cross-cutting blocks always present, shaped as lists / IocBundle dict
    assert isinstance(body["strings"], list)
    assert isinstance(body["yara_hits"], list)
    assert isinstance(body["cti_hits"], list)
    assert isinstance(body["iocs"], dict)
    for key in ("ipv4", "ipv6", "urls", "hashes", "domains", "emails"):
        assert key in body["iocs"]
        assert isinstance(body["iocs"][key], list)

    # Operational
    assert isinstance(body["latency_ms"], int)
    assert body["latency_ms"] >= 0
    assert isinstance(body["errors"], list)

    # #19 verdict block: ``None`` when no ANTHROPIC_API_KEY is set in the
    # test env (the common CI case), or a populated LlmVerdict shape when
    # a real-or-faked client is wired up. The route never raises and never
    # blocks on the LLM chain — both shapes are contract-compliant.
    assert body["verdict"] is None or isinstance(body["verdict"], dict)


def test_analyze_rejects_empty_upload():
    r = client.post(
        "/v1/analyze",
        files={"file": ("empty.bin", io.BytesIO(b""), "application/octet-stream")},
    )
    assert r.status_code == 400


def test_analyze_rejects_oversized_upload():
    payload = b"x" * (26 * 1024 * 1024)
    r = client.post(
        "/v1/analyze",
        files={"file": ("big.bin", io.BytesIO(payload), "application/octet-stream")},
    )
    assert r.status_code == 413


def test_analyze_sanitises_malformed_content_type():
    """L1 audit finding: a tampered multipart content-type must NOT be
    echoed back unsanitised. Schema validator rejects malformed shapes;
    the route drops them to None instead of bubbling a 400 — a tampered
    MIME header on an otherwise legitimate upload shouldn't refuse service.
    """
    payload = b"some bytes"

    r = client.post(
        "/v1/analyze",
        files={
            "file": (
                "x.bin",
                io.BytesIO(payload),
                "<script>alert(1)</script>",
            )
        },
    )
    assert r.status_code == 200, r.text
    body = r.json()
    # The tampered MIME must not appear in the response body anywhere.
    assert body["content_type"] is None
    # And the rest of the envelope still landed correctly.
    assert body["sha256"] == hashlib.sha256(payload).hexdigest()


def test_analyze_handles_missing_filename():
    """Some multipart clients omit the filename; the route must still 200."""
    r = client.post(
        "/v1/analyze",
        files={"file": ("", io.BytesIO(b"bytes-without-name"), "application/octet-stream")},
    )
    # FastAPI/starlette may or may not call this filename None vs. "".
    # Either way, we must not 500.
    assert r.status_code in (200, 422)


def test_analyze_sanitises_filename_in_response():
    """FIX #4 (route integration): an HTML-meta filename is defanged before it
    lands in the response body (and the analyses row / dashboard downstream).
    Angle brackets are stripped; the rest of the name survives."""
    payload = b"filename-sanitise-probe-" + os.urandom(8)
    r = client.post(
        "/v1/analyze",
        files={"file": ("<script>alert(1)</script>.txt", io.BytesIO(payload), "text/plain")},
    )
    assert r.status_code == 200, r.text
    name = r.json()["filename"]
    assert "<" not in name and ">" not in name
    assert name == "scriptalert(1)_script.txt"


def _content_type(length: int) -> str:
    """A well-formed media type of exactly ``length`` characters."""
    base = f"{'a' * 64}/{'b' * 64}; c={'d' * 64}; e={'f' * 40}"
    return base + "f" * (length - len(base))


@pytest.mark.parametrize("length,kept", [(241, True), (255, True), (256, False)])
def test_a_long_content_type_is_dropped_not_a_server_error(length, kept):
    value = _content_type(length)
    assert len(value) == length
    r = client.post("/v1/analyze", files={"file": ("a.txt", b"words", value)})
    assert r.status_code == 200, r.text
    assert r.json()["content_type"] == (value if kept else None)
