"""GET /v1/detections/{sha256}: the rule pack for a report held in memory."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from verdict_api import store
from verdict_api.main import app
from verdict_api.schemas.analysis import AnalysisResult, FileType, IocBundle, LlmVerdict

client = TestClient(app, base_url="http://127.0.0.1:8080")

_SHA = "b" * 64


@pytest.fixture(autouse=True)
def _clean():
    store.reports.clear()
    yield
    store.reports.clear()


def _result(label: str | None) -> AnalysisResult:
    return AnalysisResult(
        sha256=_SHA,
        size_bytes=10,
        filename="m.bin",
        received_at=datetime.now(UTC),
        file_type=FileType(detected="pe", magic_hex="4d5a", confidence="certain"),
        iocs=IocBundle(domains=["evil.example.com"], urls=["http://evil.example.com/x"]),
        verdict=LlmVerdict(label=label, confidence=0.9, summary="t") if label else None,
        latency_ms=1,
    )


def test_pack_for_a_malicious_report():
    store.reports.put(_result("likely_malicious"))
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 200
    assert r.json()["available"] is True
    assert r.json()["rules"]


@pytest.mark.parametrize("label", ["clean", None])
def test_no_rules_without_an_actionable_verdict(label):
    store.reports.put(_result(label))
    r = client.get(f"/v1/detections/{_SHA}")
    assert r.status_code == 200
    assert r.json()["available"] is False
    assert r.json()["rules"] == []


def test_unknown_hash_is_404():
    assert client.get(f"/v1/detections/{_SHA}").status_code == 404


def test_malformed_hash_is_422():
    assert client.get("/v1/detections/nope").status_code == 422


def test_without_a_verdict_the_reason_does_not_claim_one() -> None:
    """With no API key there is no verdict; that is not a clean bill of health."""
    store.reports.put(_result(None))
    reason = client.get(f"/v1/detections/{_SHA}").json()["reason"]
    assert "No verdict was produced" in reason
    assert "does not warrant" not in reason


def test_a_clean_verdict_keeps_its_reason():
    store.reports.put(_result("clean"))
    assert "does not warrant" in client.get(f"/v1/detections/{_SHA}").json()["reason"]
