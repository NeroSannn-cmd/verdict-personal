"""The model client is built in a fresh interpreter, as in the running app.

In the test process other tests assign ``_anthropic_client``, which would hide a
missing declaration, so these run a new one.
"""

from __future__ import annotations

import os
import subprocess
import sys

from fastapi.testclient import TestClient

from verdict_api.main import app

_SCRIPT = (
    "from verdict_api.llm import analyze_chain as a; "
    "first = a._get_client(); "
    "assert first is not None and a._get_client() is first; print('ok')"
)


def test_client_is_built_and_reused_in_a_fresh_interpreter(tmp_path):
    env = {**os.environ, "ANTHROPIC_API_KEY": "sk-test-not-real"}
    done = subprocess.run(
        [sys.executable, "-c", _SCRIPT],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
    )
    assert done.stdout.strip() == "ok", done.stderr[-500:]


def test_a_failed_model_step_is_listed_in_errors(monkeypatch):
    async def boom(*_args, **_kwargs):
        raise NameError("secret text that must not be echoed")

    monkeypatch.setattr("verdict_api.routes.analyze.run_analyze_chain", boom)
    with TestClient(app, base_url="http://localhost") as client:
        body = client.post("/v1/analyze", files={"file": ("a.txt", b"hello world")}).json()
    assert body["verdict"] is None
    assert "verdict: NameError" in body["errors"]
    assert "secret text" not in str(body)


def test_no_key_adds_no_error():
    with TestClient(app, base_url="http://localhost") as client:
        body = client.post("/v1/analyze", files={"file": ("a.txt", b"hello world")}).json()
    assert body["verdict"] is None
    assert not [e for e in body["errors"] if e.startswith("verdict")]
