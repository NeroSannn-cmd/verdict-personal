"""Coverage for `verdict_api.notify.dispatch` — the fan-out to email,
Discord, and Shuffle SOAR.

Why these tests exist (closing the gap from TODO #26 / #42 retrospective):
the notifier is the *one* part of the alert pipeline that talks to external
networks on the happy path, so the failure modes are the most expensive
ones to discover in production:
  1. Sending to a channel that the operator wanted disabled (noise + cost).
  2. Failing to send to a channel that the operator wanted enabled
     (silent miss — the worst kind for a security tool).
  3. A transient send failure crashing the request that triggered the
     dispatch (this would 500 `/v1/alerts/ingest` for callers on a
     totally orthogonal failure).

We assert the three gating dimensions (configured-or-not, level vs
threshold, channel-specific payload shape), and we assert that send
failures are absorbed — never raised — so a flaky webhook can't take
down the ingest path.

We patch the *private* `_send_email` / `_send_discord` / `_send_shuffle`
helpers rather than reaching into `aiosmtplib`/`httpx` internals — that
keeps the tests resilient to library upgrades while still proving
"dispatch built the right payload and handed it to the right sender".
"""

from __future__ import annotations

import pytest

from verdict_api import notify as notify_module
from verdict_api.config import settings
from verdict_api.correlation.pipeline import CorrelationReport

# --------------------------------------------------------------------------- #
# Fixtures: scrub all channel config + flags so each test starts clean.
# --------------------------------------------------------------------------- #

@pytest.fixture(autouse=True)
def reset_settings(monkeypatch):
    """Force every channel OFF by default. Each test opts in to what it needs.

    Without this, a developer's local `.env` (which often has a real
    Discord webhook for the testbed) would cause tests to fire actual
    HTTP requests to Discord during the suite run.
    """
    # Email — clear all four required fields.
    monkeypatch.setattr(settings, "smtp_host", "")
    monkeypatch.setattr(settings, "smtp_user", None)
    monkeypatch.setattr(settings, "smtp_password", None)
    monkeypatch.setattr(settings, "email_to", None)
    monkeypatch.setattr(settings, "smtp_from", None)
    monkeypatch.setattr(settings, "email_min_level", 6)
    # Discord
    monkeypatch.setattr(settings, "discord_webhook_url", None)
    monkeypatch.setattr(settings, "discord_min_level", 6)
    # Shuffle
    monkeypatch.setattr(settings, "shuffle_webhook_url", None)
    monkeypatch.setattr(settings, "shuffle_min_level", 6)


@pytest.fixture
def capture_sends(monkeypatch):
    """Replace each channel's send function with a recorder.

    Returns a dict with three lists — `email`, `discord`, `shuffle` —
    each appended to per call. Tests inspect these to assert payload
    shape and call count.
    """
    captured: dict[str, list] = {"email": [], "discord": [], "shuffle": []}

    async def _fake_email(message):
        captured["email"].append(message)

    async def _fake_discord(payload):
        captured["discord"].append(payload)

    async def _fake_shuffle(payload):
        captured["shuffle"].append(payload)

    monkeypatch.setattr(notify_module, "_send_email", _fake_email)
    monkeypatch.setattr(notify_module, "_send_discord", _fake_discord)
    monkeypatch.setattr(notify_module, "_send_shuffle", _fake_shuffle)
    return captured


def _correlation(**overrides) -> CorrelationReport:
    """Build a CorrelationReport with sensible defaults; override per-test."""
    base = {
        "ran_llm": True,
        "suppressed_count": 0,
        "related_count": 3,
        "cti_match_count": 1,
        "historical_iocs_checked": 2,
        "novel_iocs_count": 1,
        "sections": {
            "Summary": "Suspicious sshd brute force from 1.2.3.4.",
            "Evidence": "10 failed logins in 60s.",
            "Recommended Actions": "Block 1.2.3.4 at the edge.",
            "MITRE ATT&CK": "T1110.001",
            # An empty / 'no data' section should be filtered from Discord fields.
            "Threat Intel": "No data.",
        },
        "raw_markdown": "# Summary\nSuspicious sshd brute force.",
        "model": "claude-sonnet-4-5",
        "latency_ms": 1234,
    }
    base.update(overrides)
    return CorrelationReport(**base)


# Common kwargs for dispatch — every test reuses these and overrides what
# it needs. Keyword-only on dispatch protects us from positional drift.
def _kw(**overrides) -> dict:
    base = {
        "rule_id": "5710",
        "rule_level": 10,
        "rule_description": "sshd: Multiple authentication failures",
        "agent_name": "wazuh-agent-01",
        "severity": "high",
        "iocs": {"ipv4": ["1.2.3.4"], "hashes": [], "urls": [], "domains": []},
        "ai_summary": "10 failed sshd auths from 1.2.3.4 in 60s.",
        "ai_status": "ok",
        "correlation": _correlation(),
    }
    base.update(overrides)
    return base


# --------------------------------------------------------------------------- #
# 1. "Channel unconfigured" — silent skip on all three.
# --------------------------------------------------------------------------- #

async def test_dispatch_with_no_channels_configured_does_nothing(capture_sends):
    """Default state (autouse fixture clears all config) → zero sends.

    Critical because Verdict is shipped with all notifier env vars
    optional. A regression that defaulted any channel ON would be a
    privacy/spam incident the moment someone deployed without reading
    the docs.
    """
    await notify_module.dispatch(**_kw())
    assert capture_sends["email"] == []
    assert capture_sends["discord"] == []
    assert capture_sends["shuffle"] == []


async def test_email_skipped_when_partially_configured(monkeypatch, capture_sends):
    """All four of host/user/password/to are required. Missing any one →
    the channel must skip silently — not raise, not half-send.

    We cycle through "missing one field at a time" because a regression
    could plausibly drop just one of the gates from `_email_configured()`
    and the missing-everything test would still pass.
    """
    base = {
        "smtp_host": "smtp.gmail.com",
        "smtp_user": "user@example.com",
        "smtp_password": "pw",
        "email_to": "to@example.com",
    }
    for missing in base:
        for k, v in base.items():
            monkeypatch.setattr(settings, k, "" if k == missing else v)
        capture_sends["email"].clear()
        await notify_module.dispatch(**_kw())
        assert capture_sends["email"] == [], (
            f"email sent with {missing} blanked — _email_configured() leaked"
        )


# --------------------------------------------------------------------------- #
# 2. Threshold gating per channel.
# --------------------------------------------------------------------------- #

async def test_email_skipped_when_level_below_threshold(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "u")
    monkeypatch.setattr(settings, "smtp_password", "p")
    monkeypatch.setattr(settings, "email_to", "to@example.com")
    monkeypatch.setattr(settings, "email_min_level", 10)

    await notify_module.dispatch(**_kw(rule_level=5))
    assert capture_sends["email"] == []


async def test_discord_skipped_when_level_below_threshold(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")
    monkeypatch.setattr(settings, "discord_min_level", 10)

    await notify_module.dispatch(**_kw(rule_level=5))
    assert capture_sends["discord"] == []


async def test_shuffle_skipped_when_level_below_threshold(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "shuffle_webhook_url", "https://example.invalid/wh")
    monkeypatch.setattr(settings, "shuffle_min_level", 10)

    await notify_module.dispatch(**_kw(rule_level=5))
    assert capture_sends["shuffle"] == []


async def test_dispatch_handles_missing_rule_level_without_send(monkeypatch, capture_sends):
    """Wazuh occasionally hands us alerts with no `rule.level` (test events,
    custom rules without a level field). The notifier must NOT crash on
    `None >= int` comparison; it must skip every channel cleanly.
    """
    # Configure all three channels so we'd get sends if the gate were missing.
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "u")
    monkeypatch.setattr(settings, "smtp_password", "p")
    monkeypatch.setattr(settings, "email_to", "to@example.com")
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")
    monkeypatch.setattr(settings, "shuffle_webhook_url", "https://example.invalid/wh")

    await notify_module.dispatch(**_kw(rule_level=None))
    assert capture_sends["email"] == []
    assert capture_sends["discord"] == []
    assert capture_sends["shuffle"] == []


# --------------------------------------------------------------------------- #
# 3. Happy-path payload shape per channel.
# --------------------------------------------------------------------------- #

async def test_email_payload_shape(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "verdict@example.com")
    monkeypatch.setattr(settings, "smtp_password", "pw")
    monkeypatch.setattr(settings, "email_to", "soc@example.com")
    monkeypatch.setattr(settings, "smtp_from", "alerts@example.com")

    await notify_module.dispatch(**_kw())

    assert len(capture_sends["email"]) == 1
    msg = capture_sends["email"][0]
    assert msg["From"] == "alerts@example.com"
    assert msg["To"] == "soc@example.com"
    # Subject must encode severity + level + rule blurb so an analyst can
    # triage from the inbox preview without opening the mail.
    assert "[Verdict]" in msg["Subject"]
    assert "HIGH" in msg["Subject"]
    assert "L10" in msg["Subject"]
    body = msg.get_content()
    assert "1.2.3.4" in body            # IOC propagated
    assert "wazuh-agent-01" in body     # agent propagated
    assert "Suspicious sshd" in body    # correlation report block included


async def test_email_falls_back_to_smtp_user_when_from_unset(monkeypatch, capture_sends):
    """SMTP_FROM is optional — the From: header should fall back to
    SMTP_USER. A blank From: header would be silently dropped or rejected
    as spam by most receivers."""
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "verdict@example.com")
    monkeypatch.setattr(settings, "smtp_password", "pw")
    monkeypatch.setattr(settings, "email_to", "soc@example.com")
    monkeypatch.setattr(settings, "smtp_from", None)

    await notify_module.dispatch(**_kw())

    msg = capture_sends["email"][0]
    assert msg["From"] == "verdict@example.com"


async def test_discord_payload_shape(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")

    await notify_module.dispatch(**_kw())

    assert len(capture_sends["discord"]) == 1
    payload = capture_sends["discord"][0]
    assert payload["username"] == "Verdict"
    assert len(payload["embeds"]) == 1
    embed = payload["embeds"][0]
    # Severity tag in the title is the first thing analysts read in Discord.
    assert "[HIGH]" in embed["title"]
    # Colour comes from the severity-keyed table.
    assert embed["color"] == 0xE67E22  # "high"
    # Description should be the correlation summary, not the ai_summary
    # (the correlation summary is more context-rich; this preference is
    # documented in `_build_discord_payload`).
    assert "Suspicious sshd brute force" in embed["description"]
    fields = embed["fields"]
    field_names = [f["name"] for f in fields]
    # Header row must exist
    for required in ("Rule", "Agent", "Severity"):
        assert required in field_names
    # IPv4 IOC should be rendered as its own field
    assert "IPV4" in field_names
    # 'No data.' section must be filtered out (analyst noise reduction).
    assert "Threat Intel" not in field_names
    # Real sections survive.
    assert "Summary" in field_names
    assert "Recommended Actions" in field_names


async def test_discord_truncates_long_field_value(monkeypatch, capture_sends):
    """Discord rejects field values >1024 chars with a 400. _truncate must
    keep us strictly under the cap (we use 1020 + '...' = 1023, safe)."""
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")

    huge_evidence = "X" * 5000
    corr = _correlation(sections={"Summary": "ok", "Evidence": huge_evidence})

    await notify_module.dispatch(**_kw(correlation=corr))

    embed = capture_sends["discord"][0]["embeds"][0]
    for f in embed["fields"]:
        assert len(f["value"]) <= 1024, (
            f"field {f['name']} = {len(f['value'])} chars exceeds Discord cap"
        )


async def test_shuffle_payload_shape(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "shuffle_webhook_url", "https://shuffle.invalid/wh")

    await notify_module.dispatch(**_kw())

    assert len(capture_sends["shuffle"]) == 1
    payload = capture_sends["shuffle"][0]
    # Flat top-level keys — a Shuffle workflow author should be able to
    # branch on `payload.severity` or `payload.rule_level` without
    # diving through nested objects.
    assert payload["source"] == "verdict"
    assert payload["rule_id"] == "5710"
    assert payload["rule_level"] == 10
    assert payload["severity"] == "high"
    assert payload["agent_name"] == "wazuh-agent-01"
    assert payload["iocs"]["ipv4"] == ["1.2.3.4"]
    # Correlation block is nested but flat at depth 2 — Shuffle can read
    # `correlation.related_count` directly.
    corr = payload["correlation"]
    assert corr["ran_llm"] is True
    assert corr["related_count"] == 3
    assert corr["cti_match_count"] == 1
    assert corr["model"] == "claude-sonnet-4-5"


# --------------------------------------------------------------------------- #
# 4. All three channels fire when all three are configured + over threshold.
# --------------------------------------------------------------------------- #

async def test_all_channels_fire_when_all_configured(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "u")
    monkeypatch.setattr(settings, "smtp_password", "p")
    monkeypatch.setattr(settings, "email_to", "to@example.com")
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")
    monkeypatch.setattr(settings, "shuffle_webhook_url", "https://example.invalid/wh")

    await notify_module.dispatch(**_kw())

    assert len(capture_sends["email"]) == 1
    assert len(capture_sends["discord"]) == 1
    assert len(capture_sends["shuffle"]) == 1


# --------------------------------------------------------------------------- #
# 5. Failure absorption — one bad channel must not break the others or raise.
# --------------------------------------------------------------------------- #

async def test_discord_failure_does_not_break_email(monkeypatch, capture_sends):
    """If Discord 503s mid-dispatch, the email still goes out and the
    function returns normally. A regression here would mean a flaky
    Discord webhook 500s `/v1/alerts/ingest` — a clear case of one
    integration's failure dragging down an unrelated one.
    """
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "u")
    monkeypatch.setattr(settings, "smtp_password", "p")
    monkeypatch.setattr(settings, "email_to", "to@example.com")
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")

    async def _boom(_payload):
        raise RuntimeError("simulated 503 from Discord")

    monkeypatch.setattr(notify_module, "_send_discord", _boom)

    # Must NOT raise.
    await notify_module.dispatch(**_kw())

    # Email path still went through.
    assert len(capture_sends["email"]) == 1


async def test_email_failure_does_not_break_discord(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "u")
    monkeypatch.setattr(settings, "smtp_password", "p")
    monkeypatch.setattr(settings, "email_to", "to@example.com")
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")

    async def _boom(_msg):
        raise OSError("simulated SMTP timeout")

    monkeypatch.setattr(notify_module, "_send_email", _boom)

    await notify_module.dispatch(**_kw())

    assert len(capture_sends["discord"]) == 1


async def test_shuffle_failure_does_not_break_other_channels(monkeypatch, capture_sends):
    monkeypatch.setattr(settings, "smtp_host", "smtp.gmail.com")
    monkeypatch.setattr(settings, "smtp_user", "u")
    monkeypatch.setattr(settings, "smtp_password", "p")
    monkeypatch.setattr(settings, "email_to", "to@example.com")
    monkeypatch.setattr(settings, "discord_webhook_url", "https://example.invalid/wh")
    monkeypatch.setattr(settings, "shuffle_webhook_url", "https://example.invalid/wh")

    async def _boom(_payload):
        raise RuntimeError("simulated Shuffle outage")

    monkeypatch.setattr(notify_module, "_send_shuffle", _boom)

    await notify_module.dispatch(**_kw())

    assert len(capture_sends["email"]) == 1
    assert len(capture_sends["discord"]) == 1
