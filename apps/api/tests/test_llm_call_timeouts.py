"""Pins a per-call ``timeout=`` on every Anthropic ``messages.create`` site.

Why pin this in a test:
   Each Anthropic client in this codebase is constructed with
   ``max_retries=8`` (bumped from the SDK default of 2 on 2026-05-15 to ride
   out 529 OverloadedError bursts). The SDK's *default* per-attempt request
   timeout is ~600s. 8 retries x 600s means a single hung Anthropic call can
   keep an asyncio task pending — and pin its HTTPX connection — for the
   better part of an hour. On a multi-user deployment that connection
   exhaustion cascades into stalled requests for *other* users.

   ``analyze_chain.py`` bounded this from the start (8s Haiku / 40s Sonnet),
   but ``correlation/pipeline.py`` defined ``_SONNET_TIMEOUT_SECS`` and never
   wired it into the call, and ``routes/alerts.py`` had no timeout at all.
   Both were closed 2026-05-30 (Agent 3 pre-push finding). This test fails
   loud if any future ``messages.create`` site forgets the timeout again.

These tests inspect the module source symbolically (parse the AST) rather
than executing any LLM call — no Anthropic key, no network, no live SDK
needed to run them.
"""

from __future__ import annotations

import ast
import inspect
from types import ModuleType

from verdict_api.correlation import pipeline as pipeline_module
from verdict_api.llm import analyze_chain as analyze_chain_module
from verdict_api.routes import alerts as alerts_module

# Upper bound for any per-call timeout. A request that legitimately needs
# longer than this is a design smell — split it or stream it. 60s is well
# above the live values (8s / 40s) but tight enough to bound worst-case stall.
_MAX_ACCEPTABLE_TIMEOUT_SECS = 60

# Modules that issue Anthropic `*.messages.create(...)` calls. Every such
# call must carry a bounded `timeout=` kwarg.
_LLM_MODULES: list[ModuleType] = [
    analyze_chain_module,
    pipeline_module,
    alerts_module,
]


def _messages_create_calls(module: ModuleType) -> list[ast.Call]:
    """Return every `*.messages.create(...)` Call node in the module source.

    Matches the attribute chain ``<anything>.messages.create`` so it catches
    both the module-level client (`_anthropic_client.messages.create`) and the
    local-alias form (`client.messages.create`) used in analyze_chain.
    """
    src = inspect.getsource(module)
    tree = ast.parse(src)
    calls: list[ast.Call] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "create"
            and isinstance(node.func.value, ast.Attribute)
            and node.func.value.attr == "messages"
        ):
            calls.append(node)
    return calls


def _timeout_kwarg(call: ast.Call) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg == "timeout":
            return kw.value
    return None


def test_every_module_has_at_least_one_create_call() -> None:
    """Guard against the matcher silently going stale (e.g. SDK rename) and
    making the timeout assertions below vacuously pass."""
    for module in _LLM_MODULES:
        calls = _messages_create_calls(module)
        assert calls, (
            f"No `*.messages.create(...)` call found in {module.__name__}. "
            "If the Anthropic SDK call shape changed, update the matcher in "
            "test_llm_call_timeouts.py — do not let the timeout checks become "
            "vacuous."
        )


def test_all_create_calls_set_timeout() -> None:
    """Every Anthropic `messages.create` call must pass an explicit
    `timeout=`. Without it the SDK default (~600s/attempt) x max_retries=8
    can pin a connection for ~80 minutes on a degraded Anthropic."""
    missing: list[str] = []
    for module in _LLM_MODULES:
        for call in _messages_create_calls(module):
            if _timeout_kwarg(call) is None:
                missing.append(f"{module.__name__}:{call.lineno}")
    assert not missing, (
        "These Anthropic messages.create() calls have no explicit timeout= "
        "(SDK default ~600s/attempt x max_retries=8 = ~80min worst-case "
        "stall): " + ", ".join(missing) + ". Add a bounded timeout= kwarg "
        "mirroring analyze_chain.py (8s Haiku / 40s Sonnet)."
    )


def test_timeout_values_are_bounded() -> None:
    """A `timeout=` that resolves to a literal number must be sane (>0 and
    <= 60s). Calls that reference a module constant (an `ast.Name`, e.g.
    `_HAIKU_TIMEOUT_SECS`) are accepted here and bounded by
    ``test_module_timeout_constants_are_bounded`` below."""
    for module in _LLM_MODULES:
        for call in _messages_create_calls(module):
            value = _timeout_kwarg(call)
            if value is None:
                continue  # covered by test_all_create_calls_set_timeout
            if isinstance(value, ast.Constant) and isinstance(
                value.value, (int, float)
            ):
                assert 0 < value.value <= _MAX_ACCEPTABLE_TIMEOUT_SECS, (
                    f"{module.__name__}:{call.lineno} timeout literal "
                    f"{value.value!r} is out of the (0, "
                    f"{_MAX_ACCEPTABLE_TIMEOUT_SECS}] bound."
                )


def test_module_timeout_constants_are_bounded() -> None:
    """The named timeout constants the call sites reference must themselves be
    bounded. Imports the live values so a constant edit (not just the call
    site) is also caught."""
    bounded = {
        "analyze_chain._HAIKU_TIMEOUT_SECS": analyze_chain_module._HAIKU_TIMEOUT_SECS,
        "analyze_chain._SONNET_TIMEOUT_SECS": analyze_chain_module._SONNET_TIMEOUT_SECS,
        "pipeline._SONNET_TIMEOUT_SECS": pipeline_module._SONNET_TIMEOUT_SECS,
        "alerts._HAIKU_TIMEOUT_SECS": alerts_module._HAIKU_TIMEOUT_SECS,
    }
    for name, value in bounded.items():
        assert isinstance(value, (int, float)), f"{name} must be numeric"
        assert 0 < value <= _MAX_ACCEPTABLE_TIMEOUT_SECS, (
            f"{name} = {value!r} is outside the (0, "
            f"{_MAX_ACCEPTABLE_TIMEOUT_SECS}] bound. A timeout this large "
            "defeats the purpose — a hung call x max_retries=8 stalls a "
            "worker. See the rationale comment at each call site."
        )
