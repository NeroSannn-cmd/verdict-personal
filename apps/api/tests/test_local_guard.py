"""The guard that keeps the API local: exact Host and Origin headers, no CORS,
and a body cap that also holds when no length is declared.

Most cases call the ASGI app directly, because an HTTP client will not send a
missing or repeated header.
"""

from __future__ import annotations

import asyncio
import runpy
import sys
import tempfile
from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from verdict_api import store
from verdict_api.config import Settings, settings
from verdict_api.main import app
from verdict_api.middleware import HARD_BODY_LIMIT, BodySizeLimitMiddleware

LOCAL = "http://127.0.0.1:8080"
HOST = (b"host", b"127.0.0.1:8080")
WEB = (b"origin", b"http://localhost:3000")
EVIL = (b"origin", b"https://evil.example.com")
BOUNDARY = b"xxBOUNDARYxx"
MULTIPART = (b"content-type", b"multipart/form-data; boundary=" + BOUNDARY)
MIB = 1024 * 1024


@pytest.fixture(autouse=True)
def _no_model(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)


def _call(headers, *, method="GET", path="/health", chunks=(b"",)):
    """One raw request. Returns (status, response headers, body chunks read)."""
    sent: list[dict] = []
    pending = list(chunks)
    read = 0

    async def receive():
        nonlocal read
        if not pending:
            return {"type": "http.disconnect"}
        read += 1
        body = pending.pop(0)
        return {"type": "http.request", "body": body, "more_body": bool(pending)}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": list(headers),
        "client": ("127.0.0.1", 50000),
        "server": ("127.0.0.1", 8080),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    return start["status"], dict(start["headers"]), read


def _multipart(size: int) -> list[bytes]:
    """A one-file upload of ``size`` bytes, cut into 1 MiB body chunks."""
    head = (
        b"--" + BOUNDARY + b"\r\n"
        b'Content-Disposition: form-data; name="file"; filename="a.txt"\r\n\r\n'
    )
    body = head + b"a" * size + b"\r\n--" + BOUNDARY + b"--\r\n"
    return [body[i : i + MIB] for i in range(0, len(body), MIB)]


# -- Host --------------------------------------------------------------------- #


@pytest.mark.parametrize("value", [b"127.0.0.1", b"localhost:8080", b"127.0.0.1:65535"])
def test_one_local_host_header_is_accepted(value):
    assert _call([(b"host", value)])[0] == 200


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [HOST, (b"host", b"evil.example.com")],
        [(b"host", b"evil.example.com"), HOST],
        [HOST, HOST],
        [(b"host", b"127.0.0.1:65536")],
        [(b"host", b"127.0.0.1\n")],
        [(b"host", b"127.0.0.1:")],
        [(b"host", b"[::1]:8080")],
        [(b"host", b"127.0.0.1.example.com:8080")],
        [(b"host", b"evil.example.com@127.0.0.1")],
        [(b"host", b"localhost.")],
    ],
    ids=[
        "missing", "good-then-evil", "evil-then-good", "twice", "port-too-big",
        "trailing-newline", "empty-port", "ipv6", "suffix", "userinfo", "trailing-dot",
    ],
)
def test_missing_repeated_or_odd_host_is_rejected(headers):
    assert _call(headers)[0] == 400


# -- Origin ------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "origins",
    [[], [WEB], [(b"origin", b"http://127.0.0.1:3000")]],
    ids=["none", "localhost", "loopback"],
)
def test_no_origin_or_the_web_app_origin_is_accepted(origins):
    assert _call([HOST, *origins])[0] == 200


@pytest.mark.parametrize(
    "origins",
    [
        [WEB, EVIL],
        [EVIL, WEB],
        [WEB, WEB],
        [(b"origin", b"")],
        [(b"origin", b"null")],
        [(b"origin", b"http://127.0.0.1:8080")],
        [(b"origin", b"http://localhost:3000/")],
        [(b"origin", b"http://localhost:30000")],
        [(b"origin", b"http://[::1]:3000")],
        [(b"origin", b"http://localhost.example.com:3000")],
        [(b"origin", b"http://127.0.0.1.example.com:3000")],
        [(b"origin", b"http://localhost:3000@evil.example.com")],
    ],
    ids=[
        "good-then-evil", "evil-then-good", "twice", "empty", "null", "api-itself",
        "trailing-slash", "longer-port", "ipv6", "suffix-name", "suffix-ip", "userinfo",
    ],
)
def test_foreign_repeated_or_odd_origin_is_rejected(origins):
    assert _call([HOST, *origins])[0] == 403


@pytest.mark.parametrize("path", ["/health", "/openapi.json", "/v1/reports/x", "/nope"])
def test_every_route_checks_host_and_origin(path):
    assert _call([HOST, EVIL], path=path)[0] == 403
    assert _call([(b"host", b"evil.example.com")], path=path)[0] == 400


def test_a_websocket_from_a_foreign_origin_is_closed():
    sent: list[dict] = []

    async def receive():
        return {"type": "websocket.connect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "websocket",
        "scheme": "ws",
        "path": "/health",
        "query_string": b"",
        "root_path": "",
        "headers": [HOST, EVIL],
        "subprotocols": [],
    }
    asyncio.run(app(scope, receive, send))
    assert sent == [{"type": "websocket.close", "code": 1008}]


# -- no CORS, no hosted docs -------------------------------------------------- #


@pytest.mark.parametrize("origin", ["http://localhost:3000", "https://evil.example.com"])
def test_no_cors_headers_are_ever_sent(origin):
    """The web app calls the API from its own server, so no page needs CORS."""
    client = TestClient(app, base_url=LOCAL)
    preflight = client.options(
        "/v1/analyze",
        headers={"origin": origin, "access-control-request-method": "POST"},
    )
    plain = client.get("/health", headers={"origin": origin})
    for r in (preflight, plain):
        assert not [h for h in r.headers if h.startswith("access-control-")]
    assert preflight.status_code != 200


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/docs/oauth2-redirect"])
def test_pages_that_load_third_party_scripts_are_off(path):
    assert TestClient(app, base_url=LOCAL).get(path).status_code == 404


# -- body size ---------------------------------------------------------------- #


def test_chunked_upload_under_the_cap_is_accepted():
    status, _, _ = _call(
        [HOST, MULTIPART], method="POST", path="/v1/analyze", chunks=_multipart(2 * MIB)
    )
    assert status == 200


def test_chunked_oversize_stops_being_read_at_the_cap(monkeypatch, tmp_path):
    """No Content-Length: without a count, all of it is spooled to disk first."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "spool"))
    (tmp_path / "spool").mkdir()
    chunks = _multipart(60 * MIB)
    status, _, read = _call([HOST, MULTIPART], method="POST", path="/v1/analyze", chunks=chunks)
    assert status == 413
    assert read == HARD_BODY_LIMIT // MIB + 1
    assert list((tmp_path / "spool").iterdir()) == []
    assert len(store.reports) == 0


@pytest.mark.parametrize("extra,expected", [(0, 200), (1, 413)])
def test_undeclared_body_boundary(extra, expected):
    probe = FastAPI()
    probe.add_middleware(BodySizeLimitMiddleware)

    @probe.post("/size")
    async def size(request: Request) -> int:
        return len(await request.body())

    def body():
        yield from [b"a" * MIB] * (HARD_BODY_LIMIT // MIB)
        if extra:
            yield b"a" * extra

    r = TestClient(probe).post("/size", content=body())
    assert "content-length" not in r.request.headers
    assert r.status_code == expected


@pytest.mark.parametrize("value", [b"-1", b"+5", b"1_000", b" 5", b""])
def test_content_length_must_be_plain_digits(value):
    assert _call([HOST, (b"content-length", value)])[0] == 400


# -- allowlist configuration -------------------------------------------------- #


def test_allowlist_defaults_are_narrow():
    defaults = Settings(_env_file=None)
    assert defaults.allowed_hosts == ["localhost", "127.0.0.1"]
    assert defaults.allowed_origins == ["http://localhost:3000", "http://127.0.0.1:3000"]


def test_allowlist_is_configurable_and_host_case_does_not_matter(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", '["Verdict.Test"]')
    monkeypatch.setenv("ALLOWED_ORIGINS", '["http://verdict.test:3000"]')
    configured = Settings(_env_file=None)
    assert configured.allowed_hosts == ["verdict.test"]
    assert configured.allowed_origins == ["http://verdict.test:3000"]


@pytest.mark.parametrize("origin", ["*", "null", "", "localhost:3000"])
def test_an_origin_that_is_not_a_web_address_cannot_be_allowed(origin):
    with pytest.raises(ValueError):
        Settings(_env_file=None, allowed_origins=[origin])


def test_an_empty_origin_list_refuses_every_browser(monkeypatch):
    monkeypatch.setattr(settings, "allowed_origins", [])
    assert _call([HOST, WEB])[0] == 403
    assert _call([HOST])[0] == 200


# -- bind --------------------------------------------------------------------- #


def test_run_py_binds_loopback_only(monkeypatch):
    seen: dict = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: seen.update(kw))
    # Run as __main__ it reads the command line, which here is pytest's.
    monkeypatch.setattr(sys, "argv", ["run.py"])
    runpy.run_path(str(Path(__file__).resolve().parents[1] / "run.py"), run_name="__main__")
    assert seen["host"] == "127.0.0.1"
    assert seen["proxy_headers"] is False
