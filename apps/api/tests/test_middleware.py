"""Verify the server-level body size cap kicks in before routes."""

from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.responses import PlainTextResponse

from verdict_api.main import app
from verdict_api.middleware import StripFingerprintHeadersMiddleware

client = TestClient(app)


def test_oversized_content_length_rejected_before_route():
    # Spoof a huge Content-Length without actually sending the body.
    # The middleware should reject on the header alone.
    r = client.post(
        "/v1/analyze",
        headers={
            "content-length": str(31 * 1024 * 1024),
            "content-type": "application/octet-stream",
        },
        content=b"",
    )
    assert r.status_code == 413
    assert "exceeds" in r.json()["detail"]


def test_invalid_content_length_rejected():
    r = client.post(
        "/v1/analyze",
        headers={"content-length": "not-a-number", "content-type": "application/octet-stream"},
        content=b"",
    )
    assert r.status_code == 400


def _fingerprint_app():
    sub = FastAPI()
    sub.add_middleware(StripFingerprintHeadersMiddleware)

    @sub.get("/probe")
    def probe():
        return PlainTextResponse(
            "ok",
            headers={
                "server": "Fly/02244e829 (2026-06-11)",
                "x-powered-by": "FastAPI",
                "x-keep": "yes",
            },
        )

    return TestClient(sub)


def test_fingerprint_headers_stripped():
    r = _fingerprint_app().get("/probe")
    assert r.status_code == 200
    assert "server" not in r.headers
    assert "x-powered-by" not in r.headers
    # Non-fingerprint headers must survive untouched.
    assert r.headers["x-keep"] == "yes"
