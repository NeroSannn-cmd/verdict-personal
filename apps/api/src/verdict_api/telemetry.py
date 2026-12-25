"""LLM observability + cost tracking.

Wraps every LLM call site through `track()`, which:

1. Times the call.
2. Extracts (input_tokens, output_tokens) from the provider response.
3. Computes USD cost via a hard-coded price table per million tokens.
4. Increments in-process Prometheus counters surfaced by `GET /metrics`.
5. Best-effort persists a row to `llm_usage` (Neon) for per-report attribution.

Why this exists
---------------
Today our only window into LLM spend is Anthropic's console — a 24h-lagged
dashboard. A bug that retries the Sonnet call inside a loop could burn real
money before either of us notices. This module gives us:

- **Live cost counter** scrape-able by Prometheus / curl-grep, so a "spend
  in last 5 min" alert is one PromQL query away.
- **Per-report cost attribution** (via the optional `report_id` FK to
  `correlation_reports`) so we can answer "which alert cost us $X" without
  having to reconstruct anything.

This was the explicit gate set against the airllm self-host proposal
on 2026-05-04: cost tripwires solve the runaway-loop concern without an
infra change. See TODO #35 + the 2026-05-04 CHANGELOG entry.

Design
------
Zero external dependencies for the metrics surface. We do NOT pull in
`prometheus_client`: five counters plus a text-format renderer is ~30 lines
and avoids one more pinned dep with its own release cadence. If we ever need
histograms / gauges / a process collector, swap in `prometheus_client` then.

`track()` is transparent — it returns whatever the wrapped function returns,
so existing call sites only need to wrap their `await client.messages.create(...)`
in `await track(model, purpose, lambda: client.messages.create(...))`.

The DB write goes through the same sync-pool-via-to_thread plumbing as
`db/reports.py` (Windows ProactorEventLoop incompatibility — see `db/pool.py`).
A failed insert is logged at WARN and swallowed — telemetry must NEVER bring
down a real LLM call.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable
from threading import Lock
from typing import Any

logger = logging.getLogger("verdict.telemetry")

# --------------------------------------------------------------------------- #
# Cost table (USD per million tokens, (input, output))                         #
# --------------------------------------------------------------------------- #
#
# Source: https://www.anthropic.com/pricing#api  (snapshot 2026-05-04)
# Update when pricing moves OR when we add a new model. Unknown models fall
# back to (0.0, 0.0) and emit a one-time WARN — so spend on an unmapped model
# becomes visible as "$0 with a warning" rather than silently right.

MODEL_PRICES_USD_PER_MTOK: dict[str, tuple[float, float]] = {
    # Haiku 4.5 — per-IOC enrichment + alert triage
    "claude-haiku-4-5-20251001": (0.80, 4.00),
    # Sonnet 4.5 — correlation reports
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


# --------------------------------------------------------------------------- #
# In-process Prometheus counters                                              #
# --------------------------------------------------------------------------- #
#
# Counter key = (metric_name, frozenset(label_items)). Value = float
# (Prometheus counters are conventionally floats so cost-cents fits cleanly).
# All access goes through `_lock` because asyncio.gather can interleave with
# threadpool workers (db writes); cheap and correct.

_lock = Lock()
_counters: dict[tuple[str, frozenset], float] = {}

_COUNTER_HELP: dict[str, str] = {
    "verdict_llm_calls_total": (
        "Total LLM calls by model, purpose, and outcome status (ok/error/skipped)."
    ),
    "verdict_llm_tokens_total": (
        "Total LLM tokens billed, split by direction (input/output)."
    ),
    "verdict_llm_cost_cents_total": (
        "Total LLM cost in US cents, by model and purpose."
    ),
    "verdict_llm_latency_ms_sum": (
        "Sum of LLM call wall-clock latency in milliseconds, by model and purpose."
    ),
    "verdict_alerts_ingested_total": (
        "Total alerts accepted by /v1/alerts/ingest, by severity."
    ),
    "verdict_correlation_dedup_suppressed_total": (
        "Correlation runs suppressed by the (agent, srcip) sliding-window dedup."
    ),
}


def _inc(metric: str, labels: dict[str, str] | None = None, value: float = 1.0) -> None:
    """Increment a counter atomically. Internal — call sites use `record_*` wrappers."""
    key = (metric, frozenset((labels or {}).items()))
    with _lock:
        _counters[key] = _counters.get(key, 0.0) + value


def reset_counters_for_tests() -> None:
    """Test-only: zero all in-process counters between tests.

    Production code MUST NOT call this — Prometheus counters are
    monotonically-increasing by contract; resetting them mid-run breaks rate()
    queries. Pytest fixtures use it to keep tests independent.
    """
    with _lock:
        _counters.clear()


# --------------------------------------------------------------------------- #
# Public recording API                                                         #
# --------------------------------------------------------------------------- #


def record_alert_ingested(severity: str) -> None:
    _inc("verdict_alerts_ingested_total", {"severity": severity})


def record_dedup_suppressed() -> None:
    _inc("verdict_correlation_dedup_suppressed_total", {})


# --------------------------------------------------------------------------- #
# track() — the wrapper around every LLM call                                  #
# --------------------------------------------------------------------------- #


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


async def track[T](
    *,
    model: str,
    purpose: str,
    fn: Callable[[], Awaitable[T]],
    report_id: int | None = None,
) -> T:
    """Run `fn`, record metrics + DB row, and return whatever fn returned.

    `purpose` is a free-form short tag — current vocab:
      - `triage`         (Haiku one-liner on /v1/alerts/ingest)
      - `correlation`    (Sonnet incident report on background pipeline)
      - `enrichment`     (future: per-IOC Haiku on /v1/analyze)
    Keep it stable across calls — it becomes a Prometheus label and a column
    in `llm_usage`.

    `report_id` is optional. If provided (e.g. after a correlation report has
    been persisted), the `llm_usage` row joins back via FK. None for
    pre-correlation calls (triage) — the FK is nullable.

    Telemetry never raises. If the wrapped call raises, we record a `status=error`
    counter increment (latency only — no token counts) and re-raise.
    """
    t0 = time.monotonic()
    try:
        resp = await fn()
    except Exception:
        latency_ms = int((time.monotonic() - t0) * 1000)
        _inc("verdict_llm_calls_total", {"model": model, "purpose": purpose, "status": "error"})
        _inc("verdict_llm_latency_ms_sum", {"model": model, "purpose": purpose}, value=latency_ms)
        # Best-effort persist of the failed-call row — useful for debugging
        # spikes in error rate against the cost dashboard. Skipped if DB unset.
        try:
            await _persist_usage(
                report_id=report_id, model=model, purpose=purpose,
                input_tokens=0, output_tokens=0,
                latency_ms=latency_ms, cost_cents=0, status="error",
            )
        except Exception as e:  # noqa: BLE001 — telemetry never propagates
            logger.warning("telemetry persist (error path) failed: %s", e)
        raise

    latency_ms = int((time.monotonic() - t0) * 1000)
    in_toks, out_toks = _extract_usage(resp)
    cost = cost_cents(model, in_toks, out_toks)

    _inc("verdict_llm_calls_total", {"model": model, "purpose": purpose, "status": "ok"})
    _inc("verdict_llm_tokens_total", {"model": model, "direction": "input"}, value=in_toks)
    _inc("verdict_llm_tokens_total", {"model": model, "direction": "output"}, value=out_toks)
    _inc("verdict_llm_cost_cents_total", {"model": model, "purpose": purpose}, value=cost)
    _inc("verdict_llm_latency_ms_sum", {"model": model, "purpose": purpose}, value=latency_ms)

    try:
        await _persist_usage(
            report_id=report_id, model=model, purpose=purpose,
            input_tokens=in_toks, output_tokens=out_toks,
            latency_ms=latency_ms, cost_cents=cost, status="ok",
        )
    except Exception as e:  # noqa: BLE001 — telemetry never propagates
        logger.warning("telemetry persist failed: %s", e)

    return resp


def record_skipped(model: str, purpose: str) -> None:
    """Tag a call site that took the no-key / no-sdk early-return branch.

    These calls don't run, so latency / token / cost counters are untouched —
    only the calls counter increments with status=skipped, so rate() over
    skipped tells us "is the API key still set" without false-flagging real
    errors.
    """
    _inc("verdict_llm_calls_total", {"model": model, "purpose": purpose, "status": "skipped"})


# --------------------------------------------------------------------------- #
# Persistence                                                                  #
# --------------------------------------------------------------------------- #


_INSERT_SQL = """
INSERT INTO llm_usage (
  report_id, model, purpose, input_tokens, output_tokens,
  latency_ms, cost_cents, status
) VALUES (
  %(report_id)s, %(model)s, %(purpose)s, %(input_tokens)s, %(output_tokens)s,
  %(latency_ms)s, %(cost_cents)s, %(status)s
)
"""


def _sync_insert_usage(pool, params: dict) -> None:
    # Same one-retry pattern as db/reports.py — Neon's serverless tier may
    # 57P01 on an idle conn between check_connection and execute.
    last_exc: Exception | None = None
    for _ in range(2):
        try:
            with pool.connection() as conn, conn.cursor() as cur:
                cur.execute(_INSERT_SQL, params)
                return
        except Exception as e:  # noqa: BLE001
            last_exc = e
    if last_exc:
        raise last_exc


async def _persist_usage(
    *,
    report_id: int | None,
    model: str,
    purpose: str,
    input_tokens: int,
    output_tokens: int,
    latency_ms: int,
    cost_cents: int,
    status: str,
) -> None:
    # Local import to avoid a circular dependency at module import time
    # (db.pool imports config; telemetry must be importable from anywhere).
    from verdict_api.db.pool import get_pool, run_db

    pool = await get_pool()
    if pool is None:
        return  # DATABASE_URL unset — counters still work, DB row is the optional half
    params = {
        "report_id": report_id,
        "model": model,
        "purpose": purpose,
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "latency_ms": latency_ms,
        "cost_cents": cost_cents,
        "status": status,
    }
    await run_db(_sync_insert_usage, pool, params)


# --------------------------------------------------------------------------- #
# Prometheus text-format renderer                                              #
# --------------------------------------------------------------------------- #
#
# Spec: https://github.com/prometheus/docs/blob/main/content/docs/instrumenting/exposition_formats.md
# We emit `# HELP` + `# TYPE` for every metric we know about (even if zero
# samples have been recorded), so a Prometheus scrape always sees the schema —
# avoids the "metric vanished after restart" problem when an alerting query
# references a counter that hasn't yet been incremented.


def _format_labels(labels: frozenset) -> str:
    if not labels:
        return ""
    # Sort for stable output (eases test assertions and human grepping).
    pairs = sorted(labels)
    rendered = ",".join(f'{k}="{_escape_label_value(str(v))}"' for k, v in pairs)
    return "{" + rendered + "}"


def _escape_label_value(v: str) -> str:
    # Prometheus exposition format requires escaping \, ", and \n in label values.
    return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_metrics() -> str:
    """Render all in-process counters as Prometheus text format.

    Output is grouped by metric name with HELP/TYPE preamble lines. Always
    emits the preamble for every registered metric, even if no samples exist.
    """
    lines: list[str] = []
    # Group samples by metric name
    by_metric: dict[str, list[tuple[frozenset, float]]] = {}
    with _lock:
        snapshot = list(_counters.items())
    for (metric, labels), value in snapshot:
        by_metric.setdefault(metric, []).append((labels, value))

    for metric, help_text in _COUNTER_HELP.items():
        lines.append(f"# HELP {metric} {help_text}")
        lines.append(f"# TYPE {metric} counter")
        samples = by_metric.get(metric, [])
        if not samples:
            # Emit a single zero-sample so scrapers don't error on missing-metric
            # while keeping the schema visible. No labels = bare metric name.
            lines.append(f"{metric} 0")
            continue
        for labels, value in sorted(samples, key=lambda kv: sorted(kv[0])):
            label_str = _format_labels(labels)
            # Render integers without trailing .0 for readability
            v_str = str(int(value)) if value == int(value) else f"{value:g}"
            lines.append(f"{metric}{label_str} {v_str}")

    return "\n".join(lines) + "\n"
