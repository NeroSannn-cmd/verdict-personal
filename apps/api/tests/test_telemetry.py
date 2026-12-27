"""Cost accounting and the `track()` wrapper around model calls."""

from __future__ import annotations

import logging
from typing import Any

import pytest

from verdict_api import telemetry
from verdict_api.config import settings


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


@pytest.fixture
def telemetry_log(caplog):
    # The "verdict" logger does not propagate, so attach caplog's handler here.
    log = logging.getLogger("verdict.telemetry")
    log.addHandler(caplog.handler)
    caplog.set_level(logging.INFO, logger="verdict.telemetry")
    yield caplog
    log.removeHandler(caplog.handler)


async def test_track_returns_the_response_and_logs_usage(telemetry_log):
    resp = _FakeResponse(in_t=2000, out_t=400)

    async def call():
        return resp

    assert await telemetry.track(model="claude-sonnet-4-5", purpose="report", fn=call) is resp
    assert "input_tokens=2000 output_tokens=400 cost_cents=1" in telemetry_log.text


async def test_track_reraises_and_logs_only_the_error_class(telemetry_log):
    async def call():
        raise RuntimeError("secret-looking detail")

    with pytest.raises(RuntimeError):
        await telemetry.track(model="claude-sonnet-4-5", purpose="report", fn=call)
    assert "error=RuntimeError" in telemetry_log.text
    assert "secret-looking detail" not in telemetry_log.text


def test_report_model_has_a_price():
    assert settings.report_model in telemetry.MODEL_PRICES_USD_PER_MTOK
