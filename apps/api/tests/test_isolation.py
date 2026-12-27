"""Parsing runs apart, and only a few uploads are let in at once."""

from __future__ import annotations

import asyncio
import os
import sys

import httpx
import pytest
from fastapi.testclient import TestClient

from verdict_api import isolation
from verdict_api.analyzers import office
from verdict_api.main import app
from verdict_api.middleware import AdmissionMiddleware
from verdict_api.routes import analyze as analyze_mod

from . import _jobs


@pytest.fixture
def apart(monkeypatch):
    monkeypatch.setattr(isolation, "ENABLED", True)


def _upload(data: bytes, name: str = "a.txt") -> dict:
    response = TestClient(app).post("/v1/analyze", files={"file": (name, data)})
    assert response.status_code == 200, response.text
    return response.json()


def test_the_job_runs_in_another_process(apart):
    data, tag, pid = isolation.run(_jobs.echo, b"x" * (1 << 20), "t")
    assert (len(data), tag) == (1 << 20, "t")
    assert pid != os.getpid()


@pytest.mark.parametrize("job,reason", [
    (_jobs.die, "stopped"), (_jobs.fail, "ValueError"),
], ids=["exit", "raise"])
def test_a_job_that_dies_or_raises_is_reported(apart, job, reason):
    with pytest.raises(isolation.DidNotFinish, match=reason):
        isolation.run(job, b"x")


def test_the_deadline(apart, monkeypatch):
    monkeypatch.setattr(isolation, "DEADLINE_SECONDS", 3.0)
    with pytest.raises(isolation.DidNotFinish, match="too long"):
        isolation.run(_jobs.sleep, b"x")


@pytest.mark.skipif(sys.platform == "darwin", reason="macOS does not enforce RLIMIT_AS")
@pytest.mark.parametrize("mib,fits", [(64, True), (700, False)], ids=["under", "over"])
def test_the_memory_cap(apart, monkeypatch, mib, fits):
    monkeypatch.setattr(isolation, "MEMORY_LIMIT_BYTES", 512 * 1024 * 1024)
    if fits:
        assert isolation.run(_jobs.allocate, b"x", str(mib)) == mib * 1024 * 1024
    else:
        with pytest.raises(isolation.DidNotFinish):
            isolation.run(_jobs.allocate, b"x", str(mib))


def test_an_upload_gives_the_same_report_apart(monkeypatch):
    data = b"see http://files.example.com/a for the garden notes\n"
    together = _upload(data)
    monkeypatch.setattr(isolation, "ENABLED", True)
    separate = _upload(data)
    for key in ("file_type", "strings", "iocs", "yara_hits", "errors", "coverage"):
        assert separate[key] == together[key], key


@pytest.mark.parametrize("job", ["sleep_route", "die_route", "allocate_route"])
def test_a_parser_that_never_returns_leaves_an_answer(apart, monkeypatch, job):
    monkeypatch.setattr(analyze_mod, "_static_analysis", getattr(_jobs, job))
    monkeypatch.setattr(isolation, "DEADLINE_SECONDS", 8.0)
    report = _upload(b"words")
    assert any("did not finish" in e for e in report["errors"])
    assert not report["coverage"]["complete"]
    assert TestClient(app).get("/health").status_code == 200


def _admission_app(release: asyncio.Event):
    async def held(scope, receive, send):
        await receive()
        await release.wait()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    return AdmissionMiddleware(held)


async def test_the_seventh_upload_is_turned_away():
    release = asyncio.Event()
    gate = _admission_app(release)
    transport = httpx.ASGITransport(app=gate)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        first = [asyncio.create_task(client.post("/v1/analyze", content=b"x")) for _ in range(6)]
        while gate.held < 6:
            await asyncio.sleep(0.01)
        refused = await client.post("/v1/analyze", content=b"x")
        assert refused.status_code == 503
        assert refused.headers["retry-after"] == "10"
        release.set()
        assert [r.status_code for r in await asyncio.gather(*first)] == [200] * 6
        assert gate.held == 0
        assert (await client.post("/v1/analyze", content=b"x")).status_code == 200


async def test_an_abandoned_upload_frees_its_place():
    release = asyncio.Event()
    gate = _admission_app(release)
    transport = httpx.ASGITransport(app=gate)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        task = asyncio.create_task(client.post("/v1/analyze", content=b"x"))
        while gate.held < 1:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert gate.held == 0


async def test_a_body_that_stops_arriving_is_dropped(monkeypatch):
    monkeypatch.setattr(AdmissionMiddleware, "BODY_IDLE_SECONDS", 0.1)

    async def reads(scope, receive, send):
        await receive()

    async def silent():
        await asyncio.sleep(5)

    scope = {"type": "http", "method": "POST", "path": "/v1/analyze", "headers": []}
    gate = AdmissionMiddleware(reads)
    with pytest.raises(Exception, match="stalled"):
        await gate(scope, silent, None)
    assert gate.held == 0


@pytest.mark.parametrize("data", [
    b"PK\x03\x04\n[Content_Types].xml\nMIME-Version: 1.0\nContent-Type: multipart/related; "
    b"boundary=x\n\n--x\n\nhi\n--x--\n",
    b'PK\x03\x04\n[Content_Types].xml\nAttribute VB_Name = "a"\nSub AutoOpen()\nEnd Sub\n',
], ids=["mhtml", "vba-text"])
def test_olevba_is_not_left_to_guess_a_type(monkeypatch, data):
    olevba = pytest.importorskip("oletools.olevba")
    calls: list[int] = []
    monkeypatch.setattr(olevba, "VBA_Parser", lambda *a, **k: calls.append(1))
    _info, errors = office.analyze(data)
    assert calls == []
    assert any("macros were not checked" in e for e in errors)


@pytest.mark.parametrize("chunks,read", [(3, 3), (40, 31)], ids=["whole", "over-the-limit"])
async def test_a_refused_body_is_read_before_the_reply(chunks, read):
    gate = AdmissionMiddleware(None)
    gate.held = gate.RUNNING + gate.WAITING
    taken: list[int] = []
    sent: list[dict] = []

    async def receive():
        taken.append(1)
        return {"type": "http.request", "body": bytes(1024 * 1024),
                "more_body": len(taken) < chunks}

    async def send(message):
        sent.append({**message, "read": len(taken)})

    scope = {"type": "http", "method": "POST", "path": "/v1/analyze", "headers": []}
    await gate(scope, receive, send)
    assert sent[0]["status"] == 503
    assert sent[0]["read"] == read


@pytest.mark.parametrize("megabytes,status", [(30, 503), (31, 413)], ids=["at", "over"])
def test_a_busy_server_answers_a_chunked_body_over_the_limit(monkeypatch, megabytes, status):
    monkeypatch.setattr(AdmissionMiddleware, "RUNNING", 0)
    monkeypatch.setattr(AdmissionMiddleware, "WAITING", 0)

    def chunks():
        for _ in range(megabytes):
            yield bytes(1024 * 1024)

    response = TestClient(app, raise_server_exceptions=False).post(
        "/v1/analyze", content=chunks(),
        headers={"content-type": "multipart/form-data; boundary=b"},
    )
    assert response.status_code == status, response.text
