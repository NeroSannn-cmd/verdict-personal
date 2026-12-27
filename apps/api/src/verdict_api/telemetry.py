"""Token and cost accounting for LLM calls.

`track()` wraps every model call, logs model, purpose, tokens, estimated cost
and latency, and returns whatever the call returned. Prompts and responses are
never logged.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

logger = logging.getLogger("verdict.telemetry")

# USD per million tokens, (input, output). Unknown models count as $0 and warn
# once, so unmapped spend is visible rather than silently wrong.
MODEL_PRICES_USD_PER_MTOK: dict[str, tuple[float, float]] = {
    # Haiku 4.5 — triage + enrichment
    "claude-haiku-4-5-20251001": (0.80, 4.00),
    # Opus 5.6 — long-form reports
    "claude-opus-5-6": (4.00, 20.00),
    "claude-sonnet-5-6": (2.00, 10.00),
    "claude-sonnet-4-5": (3.00, 15.00),
    # Older snapshots kept for backwards compat / fallback testing
    "claude-3-5-sonnet-20241022": (3.00, 15.00),
    "claude-3-5-haiku-20241022": (0.80, 4.00),
}

_unknown_models_warned: set[str] = set()


def cost_cents(model: str, input_tokens: int, output_tokens: int) -> int:
    """Convert (model, in_toks, out_toks) → integer cost in US cents.

    Returns 0 for unknown models (with a one-time WARN per unmapped name).
    Rounding: half-up to the nearest cent. Per-call calls below ~$0.005 round
    to 0¢; aggregated over many calls the rounding error is bounded by N/2¢.
    """
    prices = MODEL_PRICES_USD_PER_MTOK.get(model)
    if prices is None:
        if model not in _unknown_models_warned:
            _unknown_models_warned.add(model)
            logger.warning(
                "telemetry: unknown model %r — spend will report as $0. "
                "Add it to MODEL_PRICES_USD_PER_MTOK.",
                model,
            )
        return 0
    in_price, out_price = prices
    cost_usd = (input_tokens * in_price + output_tokens * out_price) / 1_000_000.0
    return int(round(cost_usd * 100))


def _extract_usage(resp: Any) -> tuple[int, int]:
    """Pull (input_tokens, output_tokens) out of an Anthropic SDK response.

    Defensively handles:
      - `resp.usage.input_tokens` / `.output_tokens` (live SDK shape)
      - `resp.usage["input_tokens"]` (test fakes that hand back dicts)
      - Missing usage entirely (returns 0,0 — telemetry NEVER raises)
    """
    usage = getattr(resp, "usage", None)
    if usage is None and isinstance(resp, dict):
        usage = resp.get("usage")
    if usage is None:
        return 0, 0
    in_toks = getattr(usage, "input_tokens", None)
    out_toks = getattr(usage, "output_tokens", None)
    if in_toks is None and isinstance(usage, dict):
        in_toks = usage.get("input_tokens")
        out_toks = usage.get("output_tokens")
    return int(in_toks or 0), int(out_toks or 0)


async def track[T](*, model: str, purpose: str, fn: Callable[[], Awaitable[T]]) -> T:
    """Run ``fn``, log its usage, and return its result. Errors are re-raised."""
    t0 = time.monotonic()
    try:
        resp = await fn()
    except Exception as e:
        logger.info(
            "llm call failed model=%s purpose=%s latency_ms=%d error=%s",
            model, purpose, int((time.monotonic() - t0) * 1000), type(e).__name__,
        )
        raise
    in_toks, out_toks = _extract_usage(resp)
    logger.info(
        "llm call model=%s purpose=%s input_tokens=%d output_tokens=%d cost_cents=%d latency_ms=%d",
        model, purpose, in_toks, out_toks, cost_cents(model, in_toks, out_toks),
        int((time.monotonic() - t0) * 1000),
    )
    return resp
