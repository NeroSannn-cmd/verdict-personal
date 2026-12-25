"""GET /v1/detections/{analysis_id}: the rule pack for one stored analysis."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from verdict_api import store
from verdict_api.main import app
from verdict_api.schemas.analysis import AnalysisResult, FileType, IocBundle, LlmVerdict

client = TestClient(app, base_url="http://127.0.0.1:8080")

_SHA = "b" * 64


def _result(label: str | None, filename: str = "m.bin") -> AnalysisResult:
    return AnalysisResult(
        sha256=_SHA,
        size_bytes=10,
        filename=filename,
        received_at=datetime.now(UTC),
        file_type=FileType(detected="pe", magic_hex="4d5a", confidence="certain"),
        iocs=IocBundle(domains=["evil.example.com"], urls=["http://evil.example.com/x"]),
        verdict=LlmVerdict(label=label, confidence=0.9, summary="t") if label else None,
        latency_ms=1,
    )


def _pack(label: str | None):
    analysis_id = store.reports.add(_result(label)).analysis_id
    return client.get(f"/v1/detections/{analysis_id}")


def test_pack_for_a_malicious_report():
    r = _pack("likely_malicious")
    assert r.status_code == 200
    assert r.json()["available"] is True
    assert r.json()["rules"]


@pytest.mark.parametrize("label", ["clean", None])
def test_no_rules_without_an_actionable_verdict(label):
    r = _pack(label)
    assert r.status_code == 200
    assert r.json()["available"] is False
    assert r.json()["rules"] == []


def test_a_pack_names_only_its_own_upload():
    """Same bytes, two uploads: neither pack may carry the other's filename."""
    ids = [
        store.reports.add(_result("likely_malicious", name)).analysis_id
        for name in ("alpha-upload.bin", "bravo-upload.bin")
    ]
    first, second = (client.get(f"/v1/detections/{i}").text for i in ids)
    assert "alpha-upload.bin" in first and "bravo-upload.bin" not in first
    assert "bravo-upload.bin" in second and "alpha-upload.bin" not in second


def test_without_a_verdict_the_reason_does_not_claim_one() -> None:
    """With no API key there is no verdict; that is not a clean bill of health."""
    reason = _pack(None).json()["reason"]
    assert "No verdict was produced" in reason
    assert "does not warrant" not in reason


def test_a_clean_verdict_keeps_its_reason():
    assert "does not warrant" in _pack("clean").json()["reason"]
