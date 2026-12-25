"""The route records every digest of the upload, which the deterministic
verdict overrides compare against."""

from __future__ import annotations

import hashlib

from fastapi.testclient import TestClient

from verdict_api.config import settings
from verdict_api.main import app


def test_route_records_the_files_other_digests(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    data = b"plain harmless text for digest test"
    body = TestClient(app).post("/v1/analyze", files={"file": ("a.txt", data)}).json()
    assert body["file_md5"] == hashlib.md5(data).hexdigest()
    assert body["file_sha1"] == hashlib.sha1(data).hexdigest()
