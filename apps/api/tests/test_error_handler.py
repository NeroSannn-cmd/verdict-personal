"""The catch-all 500 handler leaks nothing, and HTTPException keeps its shape."""

from __future__ import annotations

import uuid

from fastapi import HTTPException
from fastapi.testclient import TestClient

from verdict_api.main import app

_BOOM = f"/__test_boom_{uuid.uuid4().hex}"
_TEAPOT = f"/__test_http_{uuid.uuid4().hex}"


@app.get(_BOOM)
async def _boom() -> None:
    raise RuntimeError("synthetic internal detail")


@app.get(_TEAPOT)
async def _teapot() -> None:
    raise HTTPException(status_code=418, detail="teapot")


client = TestClient(app, raise_server_exceptions=False)


def test_unhandled_exception_returns_generic_500_with_error_id() -> None:
    r = client.get(_BOOM)
    assert r.status_code == 500
    assert r.json()["detail"] == "internal server error"
    assert uuid.UUID(hex=r.json()["error_id"])
    assert "synthetic" not in r.text and "RuntimeError" not in r.text
    assert r.headers["cache-control"] == "no-store"


def test_http_exception_is_not_treated_as_unhandled() -> None:
    r = client.get(_TEAPOT)
    assert r.status_code == 418
    assert r.json() == {"detail": "teapot"}
