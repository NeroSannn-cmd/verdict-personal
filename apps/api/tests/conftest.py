"""Pytest fixtures shared across all test modules."""

from __future__ import annotations

import os

import pytest

from verdict_api import isolation
from verdict_api.config import settings
from verdict_api.llm import analyze_chain
from verdict_api.ratelimit import reset_analyze_limiter


@pytest.fixture(autouse=True)
def _local_client_defaults(monkeypatch, tmp_path):
    """TestClient calls itself "testserver", so allow that name, and give each
    test a fresh rate-limit window and its own report database."""
    monkeypatch.setattr(settings, "allowed_hosts", [*settings.allowed_hosts, "testserver"])
    monkeypatch.setattr(settings, "report_db_path", str(tmp_path / "reports.sqlite3"))
    reset_analyze_limiter()
    # In process, so that a test can patch a parser; test_isolation turns it on.
    monkeypatch.setattr(isolation, "ENABLED", False)
    yield
    reset_analyze_limiter()


@pytest.fixture(autouse=True)
def _no_paid_or_external_calls(monkeypatch):
    """A key in the environment or in .env must not turn a test run into real
    model or reputation traffic. The opt-in live eval keeps its keys."""
    if os.environ.get("RUN_EVAL_TESTS") == "1":
        return
    for name in (
        "anthropic_api_key",
        "abuseipdb_api_key",
        "otx_api_key",
        "abuse_ch_api_key",
        "nvd_api_key",
    ):
        monkeypatch.setattr(settings, name, None)
    monkeypatch.setattr(settings, "analyze_reputation_enabled", False)


@pytest.fixture(autouse=True)
def _reset_model_client(monkeypatch):
    """Drop the lazily built model client around each test. ``setattr`` fails if
    the module does not declare it, so a test cannot create it by accident."""
    monkeypatch.setattr(analyze_chain, "_anthropic_client", None)
