"""Tests for the global unhandled-exception handler + error sink.

Covers the three invariants from main._unhandled_exception_handler:
  1. positive — an unhandled exception yields a clean 500 JSON carrying an
     error_id, and no stack trace / internal detail leaks to the caller;
  2. fail-open — if the sink write itself raises, the handler swallows it and
     the caller STILL gets its 500 (an observability sink must never turn one
     500 into two);
  3. scope — a normal HTTPException (e.g. 404/401) is NOT treated as an
     unhandled error: it keeps its own status and does not get an error_id.
"""

from __future__ import annotations

import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient

from verdict_api.main import app

# A throwaway route that raises a non-HTTP exception, to drive the 500 path.
_BOOM_PATH = f"/__test_boom_{uuid.uuid4().hex}"
_HTTP_PATH = f"/__test_http_{uuid.uuid4().hex}"


@app.get(_BOOM_PATH)
async def _boom() -> None:  # pragma: no cover - body is the point
    raise RuntimeError("synthetic boom for error-sink test")


@app.get(_HTTP_PATH)
async def _http_boom() -> None:  # pragma: no cover - body is the point
    raise HTTPException(status_code=418, detail="teapot")


# raise_server_exceptions=False so the handler runs instead of the test
# harness re-raising the exception.
client = TestClient(app, raise_server_exceptions=False)


def test_unhandled_exception_returns_500_json_with_error_id() -> None:
    resp = client.get(_BOOM_PATH)
    assert resp.status_code == 500
    body = resp.json()
    assert body["detail"] == "internal server error"
    # 32-hex error_id present and well-formed.
    assert "error_id" in body
    assert len(body["error_id"]) == 32
    int(body["error_id"], 16)  # raises if not hex
    # No leak: the synthetic exception text must not reach the caller.
    assert "synthetic boom" not in resp.text


def test_sink_failure_is_swallowed_response_still_500(monkeypatch) -> None:
    async def _exploding_sink(**_kwargs):
        raise RuntimeError("sink is down")

    # Patch the symbol where the handler imports it from.
    import verdict_api.db.errors as errmod

    monkeypatch.setattr(errmod, "record_error_event", _exploding_sink)

    resp = client.get(_BOOM_PATH)
    assert resp.status_code == 500
    assert resp.json()["detail"] == "internal server error"
    assert "error_id" in resp.json()


def test_http_exception_is_not_treated_as_unhandled_error() -> None:
    resp = client.get(_HTTP_PATH)
    assert resp.status_code == 418
    # Normal HTTPException keeps its own shape — no error_id injected.
    assert "error_id" not in resp.json()
