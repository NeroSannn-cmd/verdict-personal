"""Pytest fixtures shared across all test modules."""

from __future__ import annotations

import pytest

from verdict_api.config import settings
from verdict_api.llm import analyze_chain
from verdict_api.ratelimit import reset_analyze_limiter
from verdict_api.store import reports


@pytest.fixture(autouse=True)
def _local_client_defaults(monkeypatch):
    """TestClient calls itself "testserver", so allow that name, and give each
    test a fresh rate-limit window and report store."""
    monkeypatch.setattr(settings, "allowed_hosts", [*settings.allowed_hosts, "testserver"])
    reset_analyze_limiter()
    reports.clear()
    yield
    reset_analyze_limiter()
    reports.clear()


@pytest.fixture(autouse=True, scope="module")
def _reset_model_client():
    """Drop the lazily built model client between test modules."""
    analyze_chain._anthropic_client = None
    yield
    analyze_chain._anthropic_client = None
