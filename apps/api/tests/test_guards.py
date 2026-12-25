"""Protections that nothing else would notice losing."""

from __future__ import annotations

import io
import sqlite3
from contextlib import closing

import pytest
import uvicorn
from fastapi.testclient import TestClient

import run
from verdict_api.config import settings
from verdict_api.enrichment import known_good
from verdict_api.llm import analyze_chain as chain_mod
from verdict_api.main import app
from verdict_api.ratelimit import get_analyze_limiter
from verdict_api.routes import analyze as analyze_route
from verdict_api.schemas.analysis import OleInfo, PdfInfo
from verdict_api.store import ReportStore

from .test_analyze_llm_chain import _result
from .test_verdict_overrides import _community_hit, _signed_pe

client = TestClient(app)


def test_the_suite_cannot_reach_a_paid_or_external_service() -> None:
    assert settings.anthropic_api_key is None
    assert settings.analyze_reputation_enabled is False
    assert settings.abuseipdb_api_key is None
    assert settings.otx_api_key is None
    assert settings.abuse_ch_api_key is None
    assert settings.nvd_api_key is None


_AUTORUN = [
    pytest.param({"ole": OleInfo(has_macros=True, autoexec_triggers=["autoopen"])}, id="ole"),
    pytest.param({"pdf": PdfInfo(has_javascript=True)}, id="pdf"),
]
_INERT = [
    pytest.param({"ole": OleInfo(has_macros=True)}, id="macro-without-autoexec"),
    pytest.param({"pdf": PdfInfo(has_open_action=True)}, id="open-action-only"),
]


def _signed(**parts):
    return _result(pe=_signed_pe()).model_copy(update=parts)


@pytest.mark.parametrize("parts", _AUTORUN)
def test_auto_running_content_is_not_cleared_by_a_signature(parts) -> None:
    label, _, _ = chain_mod._clamp_for_signed_software(
        _signed(**parts), "likely_malicious", 0.9, "s"
    )
    assert label == "likely_malicious"


@pytest.mark.parametrize("parts", _INERT)
def test_inert_content_in_a_signed_file_is_cleared(parts) -> None:
    label, _, _ = chain_mod._clamp_for_signed_software(
        _signed(**parts), "likely_malicious", 0.9, "s"
    )
    assert label == "clean"


@pytest.mark.parametrize("parts", _AUTORUN)
def test_auto_running_content_corroborates_one_community_source(parts) -> None:
    result = _result(ioc_reputation=[_community_hit()]).model_copy(update=parts)
    label, _, _ = chain_mod._clamp_for_community_only(result, "likely_malicious", 0.9, "s")
    assert label == "likely_malicious"


@pytest.mark.parametrize("verified,exonerated", [(True, True), (False, False)])
def test_trusted_publisher_needs_a_verified_signature(verified, exonerated) -> None:
    pe = _signed_pe().model_copy(
        update={"publisher_trusted": True, "signature_verified": verified}
    )
    assert chain_mod._publisher_exonerated(_result(pe=pe)) is exonerated


def _upload(data: bytes):
    return client.post("/v1/analyze", files={"file": ("a.bin", io.BytesIO(data))})


@pytest.mark.parametrize("size,status", [(9, 200), (10, 200), (11, 413)])
def test_upload_limit_includes_the_boundary(monkeypatch, size, status) -> None:
    monkeypatch.setattr(analyze_route, "MAX_UPLOAD_BYTES", 10)
    assert _upload(b"a" * size).status_code == status


def test_upload_limit_is_25_mib() -> None:
    assert analyze_route.MAX_UPLOAD_BYTES == 25 * 1024 * 1024


def test_known_good_upload_is_clean_without_a_model(monkeypatch) -> None:
    entry = known_good.KnownGoodEntry(name="cmd.exe", os_build="test build")
    monkeypatch.setattr(known_good, "lookup", lambda sha: entry)
    body = _upload(b"harmless bytes").json()
    assert body["trusted_os_binary"] is True
    assert body["verdict"]["label"] == "clean"


def test_unknown_upload_is_not_trusted() -> None:
    body = _upload(b"harmless bytes").json()
    assert body["trusted_os_binary"] is False
    assert body["verdict"] is None


def test_server_starts_local_only_and_unbranded(monkeypatch) -> None:
    seen: dict = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: seen.update(kw))
    run.main()
    assert seen["host"] == "127.0.0.1"
    assert seen["server_header"] is False
    assert seen["proxy_headers"] is False


def test_new_database_returns_the_space_of_deleted_rows(tmp_path) -> None:
    path = tmp_path / "new.sqlite3"
    ReportStore(path).add(_result())
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 1


async def test_uploads_are_limited_to_30_a_minute() -> None:
    limiter = get_analyze_limiter()
    decisions = [await limiter.check("127.0.0.1") for _ in range(31)]
    assert [d.allowed for d in decisions] == [True] * 30 + [False]
