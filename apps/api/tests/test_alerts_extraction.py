"""Coverage for the pure functions inside the /v1/alerts/ingest pipeline:
- IOC extraction (the regex + filter logic in `_extract_iocs`)
- Severity rollup (`_severity_from_level`)

Plus one TestClient integration test with a realistic Wazuh sshd 5712
payload, asserting the full response envelope shape. The LLM call skips
gracefully when `ANTHROPIC_API_KEY` is unset (which the test ensures).
"""
from __future__ import annotations

from fastapi.testclient import TestClient

from verdict_api.config import settings
from verdict_api.main import app
from verdict_api.routes.alerts import _extract_iocs, _severity_from_level

client = TestClient(app)


# --------------------------------------------------------------------------- #
# _severity_from_level — table-driven
# --------------------------------------------------------------------------- #

def test_severity_rollup_thresholds():
    cases = [
        (None, "informational"),
        (0,    "informational"),
        (2,    "informational"),
        (3,    "low"),
        (5,    "low"),
        (6,    "medium"),
        (8,    "medium"),
        (9,    "high"),
        (11,   "high"),
        (12,   "critical"),
        (15,   "critical"),
    ]
    for level, expected in cases:
        assert _severity_from_level(level) == expected, f"level={level}"


# --------------------------------------------------------------------------- #
# _extract_iocs — regex + filter behaviour
# --------------------------------------------------------------------------- #

def test_ioc_extraction_public_ipv4_kept_private_dropped():
    alert = {
        "data": {"srcip": "203.0.113.10", "other_ip": "10.0.0.1"},
        "log": "traffic from 198.51.100.42 via 127.0.0.1 and 192.168.1.5 plus 172.16.9.9",
    }
    out = _extract_iocs(alert)
    # Public TEST-NET-3/TEST-NET-2 kept
    assert "203.0.113.10" in out["ipv4"]
    assert "198.51.100.42" in out["ipv4"]
    # RFC1918 / loopback dropped
    for bad in ["10.0.0.1", "127.0.0.1", "192.168.1.5", "172.16.9.9"]:
        assert bad not in out["ipv4"], f"{bad} should have been filtered"


def test_ioc_extraction_ipv4_deduplicates_and_sorts():
    alert = {"x": "10x 203.0.113.5 203.0.113.5 203.0.113.1"}
    out = _extract_iocs(alert)
    assert out["ipv4"] == ["203.0.113.1", "203.0.113.5"]


def test_ioc_extraction_hashes_all_three_sizes():
    alert = {
        "full_log": (
            "md5=d41d8cd98f00b204e9800998ecf8427e "
            "sha1=da39a3ee5e6b4b0d3255bfef95601890afd80709 "
            "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
    }
    out = _extract_iocs(alert)
    assert len(out["hashes"]) == 3
    for h in [
        "d41d8cd98f00b204e9800998ecf8427e",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ]:
        assert h in out["hashes"]


def test_ioc_extraction_urls_captured():
    alert = {
        "log": "clicked http://evil.example.com/x.exe and https://c2.example.net/beacon"
    }
    out = _extract_iocs(alert)
    assert "http://evil.example.com/x.exe" in out["urls"]
    assert "https://c2.example.net/beacon" in out["urls"]


def test_ioc_extraction_domains_filter_noise():
    alert = {
        "msg": "evil.example.com was contacted by victim-01, wazuh.manager agent running",
    }
    out = _extract_iocs(alert)
    assert "evil.example.com" in out["domains"]
    # wazuh.manager is noise — filtered
    assert "wazuh.manager" not in out["domains"]


def test_ioc_extraction_ip_strings_are_not_counted_as_domains():
    alert = {"x": "1.2.3.4"}
    out = _extract_iocs(alert)
    assert out["ipv4"] == ["1.2.3.4"]
    assert "1.2.3.4" not in out["domains"]


def test_ioc_extraction_caps_apply():
    # Generate 40 public IPs; cap is 32.
    ips = " ".join(f"203.0.113.{i}" for i in range(10, 50))
    alert = {"log": ips}
    out = _extract_iocs(alert)
    assert len(out["ipv4"]) == 32


def test_ioc_extraction_walks_nested_structures():
    alert = {
        "rule": {"description": "beacon to 203.0.113.8"},
        "nested": {"deeper": [{"host": "bad.example.net"}]},
    }
    out = _extract_iocs(alert)
    assert "203.0.113.8" in out["ipv4"]
    assert "bad.example.net" in out["domains"]


def test_ioc_extraction_handles_non_string_values():
    # Integers, None, booleans — shouldn't raise.
    alert = {"level": 10, "active": True, "note": None, "srcip": "203.0.113.99"}
    out = _extract_iocs(alert)
    assert "203.0.113.99" in out["ipv4"]


# --------------------------------------------------------------------------- #
# TestClient integration — realistic SSHD brute-force payload
# --------------------------------------------------------------------------- #

_SSHD_5712_PAYLOAD = {
    "rule": {
        "id": "5712",
        "level": 10,
        "description": "sshd: brute force trying to get access to the system.",
        "groups": ["syslog", "sshd", "authentication_failures"],
        "mitre": {
            "id": ["T1110.001"],
            "tactic": ["Credential Access"],
            "technique": ["Password Guessing"],
        },
    },
    "agent": {"name": "victim-01", "id": "001"},
    "data": {"srcip": "203.0.113.77", "srcuser": "root"},
    "full_log": (
        "Apr 21 01:30:10 victim-01 sshd[12345]: Failed password for root from "
        "203.0.113.77 port 49812 ssh2"
    ),
    "timestamp": "2026-04-21T01:30:10.123Z",
}


def test_ingest_sshd_5712_returns_full_envelope(monkeypatch):
    # Ensure the LLM path takes the no-key branch deterministically.
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(settings, "alerts_ingest_token", None)

    r = client.post("/v1/alerts/ingest", json=_SSHD_5712_PAYLOAD)
    assert r.status_code == 200, r.text
    body = r.json()

    # Core identity
    assert body["rule_id"] == "5712"
    assert body["rule_level"] == 10
    assert body["agent_name"] == "victim-01"
    assert body["severity"] == "high"  # level 10 → high
    assert body["rule_description"].startswith("sshd: brute force")

    # IOC extraction picked up the public srcip
    assert "203.0.113.77" in body["iocs"]["ipv4"]
    # Private / none expected in this payload
    assert body["iocs"]["hashes"] == []

    # LLM path was skipped gracefully (no API key)
    assert body["ai_status"] in {"skipped_no_key", "skipped_no_sdk"}
    assert body["ai_summary"] is None

    # Background pipeline was queued for this severity (level >= 6)
    assert body["correlation_queued"] is True

    # No hard errors
    assert isinstance(body["errors"], list)
    # errors is allowed to be non-empty (e.g. if DB persist fails in a test
    # environment without DATABASE_URL), but nothing in the HOT path should
    # have raised — ai + ioc must be clean.
    assert not any(e.startswith("ioc_extract") for e in body["errors"])
    assert not any(e.startswith("haiku") for e in body["errors"])


def test_ingest_envelope_variant_wrapped_alert(monkeypatch):
    """Wazuh integrations sometimes POST as {"alert": {...}} — we accept both."""
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(settings, "alerts_ingest_token", None)

    wrapped = {"alert": _SSHD_5712_PAYLOAD}
    r = client.post("/v1/alerts/ingest", json=wrapped)
    assert r.status_code == 200
    assert r.json()["rule_id"] == "5712"


# --------------------------------------------------------------------------- #
# Body-size cap on /v1/alerts/ingest — cost-DoS defense
# --------------------------------------------------------------------------- #
# Sanity audit 2026-05-11 follow-up. Probe 16 in the production pen-test
# accepted a 5 MB alert because the only ceiling was the 30 MiB global cap
# (BodySizeLimitMiddleware, sized for /v1/analyze uploads). A 30 MiB Wazuh
# alert posted in a loop with a leaked ingest token = cost-DoS on Haiku.
# Per-route cap is now 256 KiB — generous vs. real alerts (1-10 KB typical,
# <100 KB even with a full process tree dump).

def test_ingest_rejects_oversize_body_with_413(monkeypatch):
    # 300 KB > 256 KiB cap → 413 before any handler logic runs.
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(settings, "alerts_ingest_token", None)

    fat = {
        "rule": {"id": "5712", "level": 10, "description": "x" * 300_000},
        "agent": {"name": "victim-01"},
        "data": {"srcip": "203.0.113.10"},
    }
    r = client.post("/v1/alerts/ingest", json=fat)
    assert r.status_code == 413, r.text
    detail = r.json()["detail"]
    assert "exceeds" in detail
    assert "262144" in detail  # 256 * 1024 — surfaces the cap so operators know


def test_ingest_accepts_realistic_alert_under_cap(monkeypatch):
    # ~50 KB alert with a chunky full_log (legitimate — Wazuh sometimes ships
    # multi-line stack traces or process-tree dumps). Must still 200.
    #
    # Uses rule.level=3 deliberately — anything >= correlation_min_level (6)
    # queues a background correlation task which, with a body this size, has
    # enough wall-clock to reach `persist_report` and insert a row into the
    # dev DB before TestClient teardown. That row then breaks
    # test_dashboard_summary's "no rows" assertion. Level 3 short-circuits the
    # queue (see ingest_alert: `if level >= correlation_min_level`) so the
    # body-cap behaviour we care about is exercised without DB side effects.
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(settings, "alerts_ingest_token", None)

    big_log = "Apr 21 01:30:10 victim-01 sshd[12345]: Failed password\n" * 800
    chunky = {
        "rule": {"id": "5712", "level": 3, "description": "sshd brute force (test fixture)"},
        "agent": {"name": "victim-01", "id": "001"},
        "data": {"srcip": "203.0.113.77"},
        "full_log": big_log,
    }
    # Sanity: this payload must actually exceed "trivial" but stay under cap.
    import json as _json
    assert 30_000 < len(_json.dumps(chunky)) < 256 * 1024

    r = client.post("/v1/alerts/ingest", json=chunky)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rule_id"] == "5712"
    # Confirm the no-DB-pollution invariant the docstring promises.
    assert body["correlation_queued"] is False


def test_ingest_low_level_does_not_queue_correlation(monkeypatch):
    monkeypatch.setattr(settings, "anthropic_api_key", None)
    monkeypatch.setattr(settings, "alerts_ingest_token", None)
    low = {
        "rule": {"id": "100", "level": 3, "description": "informational"},
        "agent": {"name": "dev-01"},
        "data": {"srcip": "203.0.113.99"},
    }
    r = client.post("/v1/alerts/ingest", json=low)
    assert r.status_code == 200
    body = r.json()
    assert body["severity"] == "low"
    # Handler gates background-task creation on `level >= correlation_min_level`
    # (default 6), so low-level alerts don't even queue — cheaper than queuing
    # and letting run_correlation return early with "below threshold".
    assert body["correlation_queued"] is False
