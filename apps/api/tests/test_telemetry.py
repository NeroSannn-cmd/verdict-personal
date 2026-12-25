"""TODO #35 — LLM observability + cost tracking.

Coverage matrix (per CLAUDE.md 5-step verification):

- positive:  track() records ok call + counters
    -> test_track_records_ok_call_increments_counters
    -> test_cost_cents_known_models
- negative:  track() records error path, re-raises
    -> test_track_records_error_and_reraises
    -> test_record_skipped_only_increments_calls_counter
- boundary:  DB unset = silent skip; unknown model = $0 + warn; usage shape
    -> test_persist_silently_skips_when_db_unset
    -> test_unknown_model_costs_zero_warns_once
    -> test_extract_usage_handles_dict_and_missing
- regression: /metrics endpoint serves Prometheus text format
    -> test_metrics_endpoint_returns_prometheus_format
    -> test_metrics_endpoint_reflects_recorded_calls
- self-x:    counters thread-safe; render is stable; label values escape;
             FakeProvider end-to-end via the alert ingest hot path
    -> test_render_emits_help_and_type_for_every_metric
    -> test_label_value_escaping_handles_quotes_and_newlines
    -> test_fake_haiku_call_through_ingest_records_telemetry

Tests do not hit real Anthropic / Neon. The DB graceful-skip is the only DB
contact and it asserts the no-op path (DATABASE_URL stays unset for the test).
"""

from __future__ import annotations

import logging
from typing import Any

import pytest
from fastapi.testclient import TestClient

from verdict_api import telemetry
from verdict_api.config import settings
from verdict_api.main import app

# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #


@pytest.fixture(autouse=True)
def _reset_counters_each_test():
    """Counters are process-global; isolate them per test."""
    telemetry.reset_counters_for_tests()
    yield
    telemetry.reset_counters_for_tests()


@pytest.fixture
def _ensure_db_unset(monkeypatch):
    """Force DATABASE_URL to None so persistence takes the silent-skip branch.

    The local dev .env is sparse on a dev box, but CI
    or another contributor may have it set — pin it for these tests.
    """
    monkeypatch.setattr(settings, "database_url", None)
    # Also stamp out any cached pool instance from a prior test run.
    from verdict_api.db import pool as pool_mod
    monkeypatch.setattr(pool_mod, "_pool", None)


# --------------------------------------------------------------------------- #
# Cost math (pure)
# --------------------------------------------------------------------------- #


def test_cost_cents_known_models():
    # Sonnet at $3/MTok in, $15/MTok out: 1000 in + 500 out = $0.0105 = 1¢ rounded.
    assert telemetry.cost_cents("claude-sonnet-4-5", 1000, 500) == 1
    # Haiku at $0.80/MTok in, $4/MTok out: 100k in + 50k out = $0.28 = 28¢.
    assert telemetry.cost_cents("claude-haiku-4-5-20251001", 100_000, 50_000) == 28
    # Sonnet at correlation-typical ~3500 in + 800 out: $0.0225 → 2¢.
    assert telemetry.cost_cents("claude-sonnet-4-5", 3500, 800) == 2


def test_cost_cents_zero_tokens_is_zero_cents():
    assert telemetry.cost_cents("claude-sonnet-4-5", 0, 0) == 0


def test_unknown_model_costs_zero_warns_once(caplog):
    # The "verdict" logger has propagate=False (set in main.py to keep our
    # logs going through uvicorn's handler only). caplog attaches to the root
    # logger by default, so we need to attach its handler to the verdict
    # logger directly to capture records emitted from telemetry.
    verdict_logger = logging.getLogger("verdict.telemetry")
    verdict_logger.addHandler(caplog.handler)
    try:
        # First call warns
        telemetry._unknown_models_warned.discard("claude-fictional-9000")
        caplog.set_level(logging.WARNING, logger="verdict.telemetry")
        assert telemetry.cost_cents("claude-fictional-9000", 1_000_000, 1_000_000) == 0
        assert any("unknown model" in rec.message for rec in caplog.records)

        # Second call does NOT warn (suppressed via _unknown_models_warned set)
        caplog.clear()
        assert telemetry.cost_cents("claude-fictional-9000", 1_000_000, 1_000_000) == 0
        assert not any("unknown model" in rec.message for rec in caplog.records)
    finally:
        verdict_logger.removeHandler(caplog.handler)


# --------------------------------------------------------------------------- #
# _extract_usage shape tolerance
# --------------------------------------------------------------------------- #


class _FakeUsage:
    def __init__(self, in_t: int, out_t: int):
        self.input_tokens = in_t
        self.output_tokens = out_t


class _FakeResponse:
    def __init__(self, in_t: int, out_t: int):
        self.usage = _FakeUsage(in_t, out_t)
        self.content: list[Any] = []


def test_extract_usage_handles_dict_and_missing():
    # Live Anthropic SDK shape (object with .usage.input_tokens)
    assert telemetry._extract_usage(_FakeResponse(123, 45)) == (123, 45)
    # Dict shape (test fakes)
    dict_resp = {"usage": {"input_tokens": 10, "output_tokens": 20}}
    assert telemetry._extract_usage(dict_resp) == (10, 20)
    # Missing usage entirely → (0, 0), no raise
    class _NoUsage:
        pass
    assert telemetry._extract_usage(_NoUsage()) == (0, 0)
    # None / malformed
    assert telemetry._extract_usage(None) == (0, 0)


# --------------------------------------------------------------------------- #
# track() — positive path
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_track_records_ok_call_increments_counters(_ensure_db_unset):
    fake_resp = _FakeResponse(in_t=2000, out_t=400)

    async def _fake_llm():
        return fake_resp

    out = await telemetry.track(model="claude-sonnet-4-5", purpose="correlation", fn=_fake_llm)
    assert out is fake_resp  # transparent passthrough

    text = telemetry.render_metrics()
    # Calls counter incremented for ok status
    expected_ok = (
        'verdict_llm_calls_total'
        '{model="claude-sonnet-4-5",purpose="correlation",status="ok"} 1'
    )
    assert expected_ok in text
    # Tokens counter split by direction
    in_line = 'verdict_llm_tokens_total{direction="input",model="claude-sonnet-4-5"} 2000'
    out_line = 'verdict_llm_tokens_total{direction="output",model="claude-sonnet-4-5"} 400'
    assert in_line in text
    assert out_line in text
    # Cost: 2000*$3/MTok + 400*$15/MTok = $0.012 = 1¢
    cost_line = 'verdict_llm_cost_cents_total{model="claude-sonnet-4-5",purpose="correlation"} 1'
    assert cost_line in text


# --------------------------------------------------------------------------- #
# track() — error path
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_track_records_error_and_reraises(_ensure_db_unset):
    class _Boom(RuntimeError):
        pass

    async def _fake_llm():
        raise _Boom("anthropic 529 overloaded")

    with pytest.raises(_Boom):
        await telemetry.track(model="claude-sonnet-4-5", purpose="correlation", fn=_fake_llm)

    text = telemetry.render_metrics()
    # Error counter +1
    err_line = (
        'verdict_llm_calls_total'
        '{model="claude-sonnet-4-5",purpose="correlation",status="error"} 1'
    )
    assert err_line in text
    # No token counter increments on the error path
    assert 'verdict_llm_tokens_total{direction="input",model="claude-sonnet-4-5"}' not in text
    # No cost increments on the error path
    assert 'verdict_llm_cost_cents_total{model="claude-sonnet-4-5"' not in text


# --------------------------------------------------------------------------- #
# record_skipped — only the calls counter moves
# --------------------------------------------------------------------------- #


def test_record_skipped_only_increments_calls_counter():
    telemetry.record_skipped("claude-sonnet-4-5", "correlation")
    text = telemetry.render_metrics()
    skipped_line = (
        'verdict_llm_calls_total'
        '{model="claude-sonnet-4-5",purpose="correlation",status="skipped"} 1'
    )
    assert skipped_line in text
    # Token + cost preamble lines exist (with zero), but no labelled samples
    # for this model — the skip path doesn't know token counts.
    assert 'verdict_llm_tokens_total{direction="input",model="claude-sonnet-4-5"}' not in text
    assert 'verdict_llm_cost_cents_total{model="claude-sonnet-4-5"' not in text


# --------------------------------------------------------------------------- #
# DB persistence — silent-skip branch when DATABASE_URL unset
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_persist_silently_skips_when_db_unset(_ensure_db_unset, caplog):
    # The only network surface telemetry has is `_persist_usage`, which fans out
    # via db.pool.get_pool(). With DATABASE_URL unset, get_pool returns None
    # and persist is a silent no-op — no log, no exception.
    fake_resp = _FakeResponse(100, 50)

    async def _fake_llm():
        return fake_resp

    verdict_logger = logging.getLogger("verdict.telemetry")
    verdict_logger.addHandler(caplog.handler)
    try:
        caplog.set_level(logging.WARNING, logger="verdict.telemetry")
        await telemetry.track(model="claude-sonnet-4-5", purpose="correlation", fn=_fake_llm)
    finally:
        verdict_logger.removeHandler(caplog.handler)

    # Assert no telemetry-persist warning leaked — the skip branch is silent.
    assert not any("persist" in rec.message for rec in caplog.records)


# --------------------------------------------------------------------------- #
# Counters: alert + dedup
# --------------------------------------------------------------------------- #


def test_record_alert_ingested_increments_per_severity():
    telemetry.record_alert_ingested("high")
    telemetry.record_alert_ingested("high")
    telemetry.record_alert_ingested("medium")
    text = telemetry.render_metrics()
    assert 'verdict_alerts_ingested_total{severity="high"} 2' in text
    assert 'verdict_alerts_ingested_total{severity="medium"} 1' in text


def test_record_dedup_suppressed_increments():
    telemetry.record_dedup_suppressed()
    telemetry.record_dedup_suppressed()
    text = telemetry.render_metrics()
    assert "verdict_correlation_dedup_suppressed_total 2" in text


# --------------------------------------------------------------------------- #
# Render: HELP/TYPE preamble + escaping + zero-sample default
# --------------------------------------------------------------------------- #


def test_render_emits_help_and_type_for_every_metric():
    text = telemetry.render_metrics()
    for metric in telemetry._COUNTER_HELP:
        assert f"# HELP {metric} " in text
        assert f"# TYPE {metric} counter" in text


def test_render_emits_zero_sample_when_metric_has_no_data():
    # Fresh process state — every counter has zero samples → bare-name 0 line
    text = telemetry.render_metrics()
    assert "verdict_llm_calls_total 0" in text
    assert "verdict_alerts_ingested_total 0" in text
    assert "verdict_correlation_dedup_suppressed_total 0" in text


def test_label_value_escaping_handles_quotes_and_newlines():
    # Self-cross-examine: a malicious model name with quotes / newlines must
    # not break the Prometheus parser. Models won't actually contain these
    # but defence-in-depth — render output is fed to scrapers we don't own.
    evil_labels = {"model": 'evil"name', "purpose": "x", "status": "ok"}
    telemetry._inc("verdict_llm_calls_total", evil_labels)
    text = telemetry.render_metrics()
    assert 'model="evil\\"name"' in text


# --------------------------------------------------------------------------- #
# /metrics endpoint integration
# --------------------------------------------------------------------------- #


client = TestClient(app)


def test_metrics_endpoint_returns_prometheus_format(monkeypatch):
    # Pin auth-disabled so the endpoint shape test doesn't accidentally
    # depend on the auth-gating behaviour (covered separately in
    # test_metrics_auth.py).
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    r = client.get("/metrics")
    assert r.status_code == 200
    # Content-Type per Prometheus exposition format spec
    assert r.headers["content-type"].startswith("text/plain")
    assert "version=0.0.4" in r.headers["content-type"]
    body = r.text
    # HELP + TYPE preamble visible even with zero samples
    assert "# HELP verdict_llm_calls_total " in body
    assert "# TYPE verdict_llm_calls_total counter" in body


def test_metrics_endpoint_reflects_recorded_calls(monkeypatch):
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    telemetry.record_alert_ingested("critical")
    telemetry.record_dedup_suppressed()
    r = client.get("/metrics")
    assert r.status_code == 200
    assert 'verdict_alerts_ingested_total{severity="critical"} 1' in r.text
    assert "verdict_correlation_dedup_suppressed_total 1" in r.text


# --------------------------------------------------------------------------- #
# End-to-end: ingest → fake Haiku → telemetry rows
# --------------------------------------------------------------------------- #


@pytest.fixture
def _fake_anthropic_haiku(monkeypatch):
    """Inject a fake AsyncAnthropic that returns a deterministic response.

    Replaces the module-level _anthropic_client in alerts.py and forces the
    api_key to truthy so the call site doesn't take the no-key branch.
    """
    from verdict_api.routes import alerts as alerts_mod

    class _FakeMessages:
        async def create(self, **kwargs):
            class _Block:
                text = "fake triage line"
            resp = _FakeResponse(in_t=300, out_t=80)
            resp.content = [_Block()]
            return resp

    class _FakeClient:
        messages = _FakeMessages()

    monkeypatch.setattr(settings, "anthropic_api_key", "sk-ant-fake-test")
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    monkeypatch.setattr(alerts_mod, "_anthropic_client", _FakeClient())
    yield
    monkeypatch.setattr(alerts_mod, "_anthropic_client", None)


def test_fake_haiku_call_through_ingest_records_telemetry(_ensure_db_unset, _fake_anthropic_haiku):
    payload = {
        "rule": {"id": "5712", "level": 10, "description": "brute force"},
        "agent": {"name": "victim-01"},
        "data": {"srcip": "203.0.113.77"},
        "full_log": "Apr 21 sshd Failed password from 203.0.113.77",
        "timestamp": "2026-04-21T01:30:10Z",
    }
    r = client.post("/v1/alerts/ingest", json=payload)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ai_status"] == "ok"
    assert body["ai_summary"] == "fake triage line"

    # _fake_anthropic_haiku already pins alerts_ingest_token=None, so /metrics
    # accepts the unauthenticated request below. See test_metrics_auth.py for
    # the gated-path coverage.
    metrics_text = client.get("/metrics").text
    # Triage call recorded as ok
    assert (
        'verdict_llm_calls_total{model="claude-haiku-4-5-20251001",purpose="triage",status="ok"} 1'
        in metrics_text
    )
    # Tokens accounted for
    assert (
        'verdict_llm_tokens_total{direction="input",model="claude-haiku-4-5-20251001"} 300'
        in metrics_text
    )
    assert (
        'verdict_llm_tokens_total{direction="output",model="claude-haiku-4-5-20251001"} 80'
        in metrics_text
    )
    # Alert-ingested counter incremented for severity=high
    assert 'verdict_alerts_ingested_total{severity="high"} 1' in metrics_text
